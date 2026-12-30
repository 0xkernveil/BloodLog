# Compare rule packs with BloodDB

Replay the same immutable log against two rule revisions. Stable document IDs make added, removed and changed hits visible in a branch diff.

## Stream detections into BloodDB

The `./bloodlog` launcher uses Python 3.10+ and the local BloodDB CLI. Set `BLOODDB_BIN` to override the sibling executable. Initialize an empty database or choose an existing branch you intend to update.

```sh
export BLOODDB_BIN=../blooddb/build/blooddb
"$BLOODDB_BIN" init reports.bdb
./bloodlog export-blooddb reports.bdb --branch main --batch-size 256 --checkpoint reports.progress -- \
  sigma --strict-source -r examples/correlation/auth.yml examples/auth.ndjson
```

After `--`, supply a normal `sigma`, `vrl` or `correlate` invocation without output flags. The launcher pipes native `blooddb-batch` operations into `batch --atomic --if-head` and waits for each commit before reading the next batch. It verifies acknowledgment IDs and the resulting commit. Batches default to 512 documents, accept 1–4,096 and also close at 24 MiB. Atomicity applies per batch. A later parsing or database failure leaves earlier batches committed.

Repeat the command from the same directory to resume. The checkpoint binds the database file identity, branch, producer command and branch head. The producer replays from the beginning and the sink checks a SHA-256 digest of the committed operation prefix before appending. Use immutable inputs or replay the same stdin prefix. The checkpoint contains hashes and progress, without event bodies. The summary reports total documents, resumed documents, new batches and the resulting head.

A changed prefix, shorter stream or unexpected branch head stops the export. A crash between database commit and checkpoint replacement can also leave a head mismatch. Inspect the branch before replaying with a new checkpoint. Stable IDs preserve document identity on replay, but writes can add revision history. Use a new empty branch to avoid retaining detections from a previous run.

## One command

Build BloodLog and [BloodDB](https://github.com/0xkernveil/BloodDB). The helper looks for `../blooddb/build/blooddb` or `BLOODDB_BIN`. The original measurements used blooddb 0.4.1-experimental.

```sh
scripts/diff-rules sigma examples/correlation/auth.yml examples/blooddb/revised.yml \
  --strict-source -- examples/auth.ndjson
```

The [original](../examples/correlation/auth.yml) and [revised](../examples/blooddb/revised.yml) packs each produce six hits. Five differences include a removal and an addition at record 3 and severity changes at records 1, 2 and 4. Two hits stay unchanged. Compare `changes[].before.doc.source` and `changes[].after.doc.source`. One side is null for additions and removals.

```sh
make vrl
scripts/diff-rules vrl examples/vrl/rules examples/vrl/rules \
  -i raw --vrl examples/vrl/auth.vrl -- examples/vrl/auth.log
```

Identical packs yield `count=0`. The helper creates disposable branches before loading either side, verifies the database and runs `diff --values`. Project only the fields needed with `--select`.

Supply replayable files after `--`. The script checks metadata for common rotations or writes. Use immutable snapshots because metadata checks cannot guarantee identical content.

## Retain the database

```sh
set -eu
b=../blooddb/build/blooddb
store=$(mktemp -d)
db=$store/detections.bdb
"$b" init "$db"
"$b" branch "$db" create before
"$b" branch "$db" create after

./bloodlog sigma -r examples/correlation/auth.yml --strict-source \
  -f blooddb -o "$store/before.jsonl" examples/auth.ndjson
"$b" import "$db" "$store/before.jsonl" --id-field id --branch before

./bloodlog sigma -r examples/blooddb/revised.yml --strict-source \
  -f blooddb-batch -o "$store/after.jsonl" examples/auth.ndjson
"$b" batch "$db" --branch after --atomic < "$store/after.jsonl"
"$b" verify "$db"
"$b" diff "$db" before after --values
printf '%s\n' "$store"
```

These commands retain the database and both exports in the printed directory.

- `-f blooddb` emits one document per line. Import with `--id-field id` into a fresh branch.
- `-f blooddb-batch` emits `{"op":"put","id":"bl1_…","doc":{…}}`. BloodDB 0.4.1 caps atomic groups at 65,536 operations and 32 MiB encoded. Check every batch response.
- `-o` publishes only on success and refuses replacement. A pipe may deliver partial results before a late error. Use a completed export and a fresh branch for large imports.
- BloodLog checks duplicate keys, depth up to 64, document size up to 16 MiB, signed 64-bit integers and finite floating-point values. Project or convert outliers. BloodDB also applies its own limits.

## Version 1 contract

| Field | Meaning |
|---|---|
| `schema` | `bloodlog.detection.v1` for single hits and `bloodlog.correlation.v1` for windows |
| `type` | `sigma`, `vrl`, `sequence`, `event_count`, `value_count` or `temporal_ordered` |
| `rule_id` | Sigma uses ID, name or title. Give rules an explicit stable ID |
| `source` | Exact operand path, local record and global row |
| `event` | Original or transformed event after projection for individual hits |
| `first_source` | Opening record of a correlation. Longer ordered sequences include `sources` |
| `id` | `bl1_` followed by 64 lowercase BLAKE3 hex digits |

[ID construction](../src/blooddb.blood) hashes UTF-8 `bloodlog/v1` followed by length-prefixed `kind`, `rule_id` and `source.path`, then `record`. Byte lengths and record are little-endian u64. Kinds include `sigma`, `vrl`, `correlate` and `sigma-correlation`.

Use `--rule-id demo.login` for a stable ad hoc correlation identity across revisions. Otherwise the query determines its identity.

Preserve filenames, order and framing. A changed global row can produce a modified document. Stdin always has the path `-`, so different streams can collide.

Run `make verify-blooddb` for the [real integration test](../bench/blooddb_diff.py).
