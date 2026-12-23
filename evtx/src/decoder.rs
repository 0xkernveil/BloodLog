use crate::windows::normalize;
use evtx::err::{ChunkError, EvtxError};
use evtx::{EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE, EvtxChunkData, EvtxParser, ParserSettings};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::mpsc::SyncSender;

pub(crate) const BATCH: usize = 1 << 20;
pub(crate) const MAX_RECORD: usize = 8 << 20;
const HEADER: u64 = EVTX_FILE_HEADER_SIZE as u64;
const CHUNK: u64 = EVTX_CHUNK_SIZE as u64;

// In evtx 0.17 num_threads controls the number of queued chunks (2 * N),
// not the size of the Rayon pool that executes them. Each BloodLog CLI
// invocation uses a single value of -j for all files. Initialize the
// resident module's pool once, even for a directory of small exports.
fn configure_workers(threads: usize) -> Result<(), String> {
    if threads == 1 {
        return Ok(()); // The EVTX producer parses each chunk inline.
    }
    static WORKERS: OnceLock<Result<usize, String>> = OnceLock::new();
    let active = WORKERS.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("evtx-chunk-{i}"))
            .build_global()
            .map(|()| rayon::current_num_threads())
            .map_err(|e| format!("cannot start EVTX workers ({e})"))
    });
    match active {
        Ok(n) if *n == threads => Ok(()),
        Ok(n) => Err(format!(
            "EVTX worker pool has {n} threads, requested {threads}"
        )),
        Err(e) => Err(e.clone()),
    }
}

// Some Windows exports end with a preallocated, completely empty chunk.
// Its data CRC is the sentinel 0xffffffff, not the CRC of zero bytes. Accept
// only this exact layout with an intact header CRC. Never retry a damaged
// file with checksums disabled and never change bytes in the original file.
fn empty_tail(data: Vec<u8>) -> bool {
    if data.len() != EVTX_CHUNK_SIZE
        || data[16..40] != [0xff; 24]
        || data[56..120] != [0; 64]
        || data[128..].iter().any(|b| *b != 0)
    {
        return false;
    }
    let Ok(chunk) = EvtxChunkData::new(data, false) else {
        return false;
    };
    let h = &chunk.header;
    h.header_size == 128
        && h.last_event_record_data_offset == 0
        && h.free_space_offset == 512
        && h.events_checksum == u32::MAX
        && h.flags.bits() == 1
        && chunk.validate_header_checksum()
}

fn is_preallocated(file: &File, count: u64, err: &EvtxError) -> bool {
    let EvtxError::FailedToParseChunk { chunk_id, source } = err else {
        return false;
    };
    if chunk_id.checked_add(1) != Some(count)
        || !matches!(
            **source,
            ChunkError::InvalidChunkChecksum {
                expected: u32::MAX,
                found: 0
            }
        )
    {
        return false;
    }
    let mut raw = vec![0; EVTX_CHUNK_SIZE];
    file.read_exact_at(&mut raw, HEADER + *chunk_id * CHUNK)
        .is_ok()
        && empty_tail(raw)
}

pub(crate) fn decode(
    path: &Path,
    threads: usize,
    output: SyncSender<Vec<u8>>,
) -> Result<(), String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    let len = metadata.len();
    if !metadata.is_file() || len < HEADER || !(len - HEADER).is_multiple_of(CHUNK) {
        return Err("expected a complete, seekable EVTX file with 64 KiB chunks".into());
    }
    let count = (len - HEADER) / CHUNK;
    configure_workers(threads)?;
    let settings = ParserSettings::default()
        .num_threads(threads)
        .separate_json_attributes(true)
        .validate_checksums(true)
        .indent(false);
    // Keep an independent handle for a positional read on a sentinel error.
    let mut parser = EvtxParser::from_read_seek(file.try_clone().map_err(|e| e.to_string())?)
        .map_err(|e| format!("invalid EVTX header ({e})"))?
        .with_configuration(settings);
    let h = parser.header();
    if !h.validate_checksum()
        || h.header_size != 128
        || h.major_version != 3
        || u64::from(h.header_block_size) != HEADER
        || u64::from(h.chunk_count) > count
    {
        return Err("invalid EVTX header, checksum or chunk count".into());
    }
    let mut batch = Vec::with_capacity(BATCH);
    let mut row = Vec::new();
    for record in parser.records_json_value() {
        let record = match record {
            Ok(event) => event,
            Err(e) if is_preallocated(&file, count, &e) => continue,
            Err(EvtxError::FailedToParseChunk { chunk_id, source }) => {
                return Err(format!("chunk {chunk_id} ({source})"));
            }
            Err(e) => return Err(e.to_string()),
        };
        let id = record.event_record_id;
        let event = normalize(record).map_err(|e| format!("record {id} ({e})"))?;
        row.clear();
        serde_json::to_writer(&mut row, &event).map_err(|e| e.to_string())?;
        if row.len() > MAX_RECORD {
            return Err(format!("record {id} exceeds 8 MiB"));
        }
        row.push(b'\n');
        if !batch.is_empty() && batch.len() + row.len() > BATCH {
            if output.send(batch).is_err() {
                return Ok(());
            }
            batch = Vec::with_capacity(BATCH);
        }
        if row.len() > BATCH {
            if output.send(std::mem::take(&mut row)).is_err() {
                return Ok(());
            }
        } else {
            batch.extend_from_slice(&row);
        }
    }
    if file.metadata().map_err(|e| e.to_string())?.len() != len {
        return Err("file size changed during decoding".into());
    }
    if !batch.is_empty() {
        let _ = output.send(batch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_chunk_workers_and_reuses_the_pool_across_files() {
        configure_workers(1).unwrap();
        configure_workers(3).unwrap();
        let names = || rayon::broadcast(|_| std::thread::current().name().unwrap().to_owned());
        let mut actual = names();
        actual.sort();
        assert_eq!(actual, ["evtx-chunk-0", "evtx-chunk-1", "evtx-chunk-2"]);
        configure_workers(3).unwrap();
        assert_eq!(rayon::current_num_threads(), 3);
        assert!(configure_workers(2).is_err());
        configure_workers(1).unwrap();
    }
}
