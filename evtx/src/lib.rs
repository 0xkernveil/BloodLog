//! The ABI carries only owned handles and borrowed buffers. One bounded
//! producer keeps record order. No input pointer outlives its call.
mod decoder;
mod windows;

use std::ffi::{CStr, c_char};
use std::os::unix::ffi::OsStrExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::{Builder, JoinHandle};

type Producer = JoinHandle<Result<(), String>>;

struct Reader {
    input: Option<Receiver<Vec<u8>>>,
    producer: Option<Producer>,
    pending: Vec<u8>,
}

impl Reader {
    fn new(path: &Path, jobs: usize) -> Option<Self> {
        let path = path.to_path_buf();
        let (sender, receiver) = sync_channel(2);
        let thread = Builder::new()
            .name("bloodlog-evtx".to_owned())
            .spawn(move || decoder::decode(&path, jobs, sender))
            .ok()?;
        Some(Self {
            input: Some(receiver),
            producer: Some(thread),
            pending: Vec::new(),
        })
    }

    fn read(&mut self, dst: &mut [u8]) -> Result<usize, String> {
        if self.pending.is_empty() {
            if let Some(data) = self.input.as_ref().and_then(|q| q.recv().ok()) {
                self.pending = data;
            } else {
                if let Some(worker) = self.producer.take() {
                    worker.join().map_err(|_| "EVTX worker panicked")??;
                }
                return Ok(0);
            }
        }
        let need = self.pending.len();
        if need <= dst.len() {
            dst[..need].copy_from_slice(&self.pending);
            self.pending = Vec::new();
        }
        Ok(need)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        // An early Blood error can leave the producer blocked on a full queue.
        // Disconnect before joining, even when a short read is pending.
        drop(self.input.take());
        if let Some(worker) = self.producer.take() {
            let _ = worker.join();
        }
    }
}

/// # Safety
/// `path` must point to a readable NUL-terminated native file name for this call.
/// Free the returned handle once with `bloodlog_evtx_v1_free`.
#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_evtx_v1_open(path: *const c_char, jobs: u64) -> *mut Reader {
    if path.is_null() || !(1..=256).contains(&jobs) {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let path = unsafe { CStr::from_ptr(path) };
        let name = Path::new(std::ffi::OsStr::from_bytes(path.to_bytes()));
        Reader::new(name, jobs as usize)
            .map(|h| Box::into_raw(Box::new(h)))
            .unwrap_or_default()
    })
    .unwrap_or_default()
}

/// # Safety
/// `handle` is live and exclusively owned during the call. `dst`/`size` must
/// be disjoint, writable for `cap` bytes and one usize respectively. A length
/// greater than `cap` requests a retry. On error the bytes hold a diagnostic.
#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_evtx_v1_read(
    handle: *mut Reader,
    dst: *mut u8,
    cap: usize,
    size: *mut usize,
) -> i32 {
    if handle.is_null() || dst.is_null() || size.is_null() || cap > isize::MAX as usize {
        return 2;
    }
    let output = unsafe { std::slice::from_raw_parts_mut(dst, cap) };
    let reader = unsafe { &mut *handle };
    match catch_unwind(AssertUnwindSafe(|| reader.read(output))) {
        Ok(Ok(n)) => {
            unsafe {
                *size = n;
            }
            0
        }
        Ok(Err(message)) => {
            let n = message.len().min(cap);
            output[..n].copy_from_slice(&message.as_bytes()[..n]);
            unsafe {
                *size = n;
            }
            1
        }
        Err(_) => 2,
    }
}

/// # Safety
/// Pass a live handle exactly once, with no pending reads.
#[unsafe(no_mangle)]
unsafe extern "C" fn bloodlog_evtx_v1_free(handle: *mut Reader) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(handle) })));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn short_reads_keep_the_batch_and_eof() {
        let (tx, rx) = sync_channel(1);
        let mut reader = Reader {
            input: Some(rx),
            pending: Vec::new(),
            producer: Some(thread::spawn(move || {
                tx.send(b"abc\n".to_vec()).unwrap();
                Ok(())
            })),
        };
        let mut small = [0; 2];
        assert_eq!(reader.read(&mut small).unwrap(), 4);
        assert_eq!(small, [0; 2]);
        let mut out = [0; 4];
        assert_eq!(reader.read(&mut out).unwrap(), 4);
        assert_eq!(&out, b"abc\n");
        assert_eq!(reader.read(&mut out).unwrap(), 0);
        assert_eq!(reader.read(&mut out).unwrap(), 0);
    }

    #[test]
    fn dropping_a_full_queue_unblocks_sender() {
        let (tx, rx) = sync_channel(1);
        tx.send(vec![1]).unwrap();
        let reader = Reader {
            input: Some(rx),
            pending: Vec::new(),
            producer: Some(thread::spawn(move || {
                assert!(tx.send(vec![2]).is_err());
                Ok(())
            })),
        };
        drop(reader);
    }

    #[test]
    fn late_errors_reach_consumer() {
        let (tx, rx) = sync_channel(1);
        let mut reader = Reader {
            input: Some(rx),
            pending: Vec::new(),
            producer: Some(thread::spawn(move || {
                tx.send(vec![1]).unwrap();
                Err("bad chunk".into())
            })),
        };
        assert_eq!(reader.read(&mut [0]).unwrap(), 1);
        assert_eq!(reader.read(&mut [0]).unwrap_err(), "bad chunk");
    }
}
