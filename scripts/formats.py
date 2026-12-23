"""Optional Parquet decoder. Predicates, windows and output live in Blood."""
from __future__ import annotations

import base64
import datetime as dt
import decimal
import json
import sys
import uuid
from pathlib import Path


def json_value(value):
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, (decimal.Decimal, uuid.UUID)):
        return str(value)
    if isinstance(value, bytes):
        return {"$binary": base64.b64encode(value).decode("ascii")}
    if isinstance(value, dt.timedelta):
        return {"$duration_us": value // dt.timedelta(microseconds=1)}
    raise TypeError(f"unrepresentable Parquet type {type(value).__name__}")


def parquet_rows(path, threads):
    import pyarrow as pa
    import pyarrow.parquet as pq

    pa.set_cpu_count(threads)
    with pq.ParquetFile(path, pre_buffer=False, page_checksum_verification=True) as f:
        names = f.schema_arrow.names
        if len(set(names)) != len(names):
            raise ValueError("duplicate Parquet columns")
        for batch in f.iter_batches(batch_size=4096, use_threads=threads > 1):
            yield from batch.to_pylist()


def main():
    kind, path, threads = sys.argv[1:]
    try:
        if kind != "parquet":
            raise ValueError("expected Parquet input")
        rows = parquet_rows(Path(path), int(threads))
        output = sys.stdout.buffer
        for row in rows:
            text = json.dumps(row, ensure_ascii=False, allow_nan=False,
                              separators=(",", ":"), default=json_value)
            output.write(text.encode("utf-8") + b"\n")
        output.flush()
        return 0
    except ImportError as exc:
        print(f"bloodlog: {exc}; run make formats", file=sys.stderr)
    except BrokenPipeError:
        return 1
    except Exception as exc:
        print(f"bloodlog: cannot decode {path!r}: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
