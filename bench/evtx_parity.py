#!/usr/bin/env python3
"""Compare every decoded field and source position with the previous Python mapping."""
from __future__ import annotations

import argparse
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import tempfile

from evtx_reference import evtx_rows
from evtx_throughput import DIGEST, compatible_copy, digest
from sigma_regression import PIN, ROOT, test_cases


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def compare(paths, reference=None):
    # Keep memory bounded for a real Security export. The reference decodes
    # just one record at a time and the temporary output never enters Git.
    reference = paths if reference is None else reference
    for jobs in (1, 4):
        checksum = hashlib.sha256()
        n = 0
        with tempfile.TemporaryFile() as output:
            proc = subprocess.run([ROOT / "bloodlog", "scan", "--with-source", "--stats", "-j", str(jobs), "--", *paths],
                                  stdout=output, stderr=subprocess.PIPE, check=True, timeout=180)
            output.seek(0)
            for path, ref in zip(paths, reference, strict=True):
                for record, event in enumerate(evtx_rows(ref, 1), 1):
                    n += 1
                    actual = json.loads(output.readline())
                    wanted = canonical(event)
                    checksum.update(wanted + b"\n")
                    if actual["source"] != {"path": str(path), "record": record, "row": n}:
                        raise AssertionError((n, "source positions differ"))
                    if canonical(actual["event"]) != wanted:
                        keys = set(actual["event"]) | set(event)
                        diff = [k for k in sorted(keys) if k not in actual["event"] or k not in event
                                or canonical(actual["event"][k]) != canonical(event[k])]
                        raise AssertionError((n, "different decoded fields", diff))
            stats = json.loads(proc.stderr)
            if (not n or output.read(1) or stats["rows"] != n or stats["invalid"] or
                    stats["native_evtx_files"] != len(paths) or stats["evtx_worker_limit"] != jobs
                    or stats["adapter_files"]):
                raise AssertionError((stats, n))
    return {"files": len(paths), "rows": n, "jobs": [1, 4], "all_fields_equal": True,
            "source_positions_equal": True, "canonical_rows_sha256": checksum.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sigma", type=Path)
    parser.add_argument("--security", type=Path, help="also check every field in security_big_sample.evtx")
    args = parser.parse_args()
    root = args.sigma.resolve(strict=True)
    if subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip() != PIN:
        raise SystemExit(f"requires SigmaHQ/sigma {PIN}")
    paths = [path for _, path, _, _ in test_cases(root, "rules")]
    result = compare(paths)
    if (result["files"], result["rows"]) != (447, 477):
        raise AssertionError("different public fixture set")
    result.update(sigma_revision=PIN, python_evtx=version("evtx"), rust_evtx="0.17.0")
    if args.security:
        original = args.security.resolve(strict=True)
        with tempfile.TemporaryDirectory() as work:
            copy = Path(work) / "tail-crc.evtx"
            compatible_copy(original, copy)
            big = compare([original], [copy])
            if big["rows"] != 62031:
                raise AssertionError("different Security sample count")
            result["security"] = dict(big, native_input_sha256=DIGEST, reference_input_sha256=digest(copy))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
