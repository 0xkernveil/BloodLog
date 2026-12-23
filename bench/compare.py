#!/usr/bin/env python3
"""Warm-file NDJSON filter/count or grouped count. Refuse to time a wrong answer."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def dataset(path, rows):
    digest = hashlib.sha256()
    expected = 0
    counts = Counter()
    with path.open("wb") as target:
        for i in range(rows):
            event_id = 4688 if i % 8 == 3 else 4624 + i % 3
            expected += event_id == 4688
            if event_id == 4688 and i % 65534 + 1 >= 10000:
                counts[f"lab-{i % 100:03d}"] += 1
            row = (f'{{"seq":{i},"host":"lab-{i % 100:03d}","event_id":{event_id},'
                   f'"user":"user-{i % 1024}","pid":{i % 65534 + 1},'
                   f'"timestamp":"2026-03-01T10:{i // 60 % 60:02d}:{i % 60:02d}Z",'
                   f'"message":"Synthetic application log record {i}"}}\n').encode()
            target.write(row)
            digest.update(row)
    return digest.hexdigest(), expected, dict(sorted(counts.items()))


def output(*argv):
    return subprocess.check_output(argv, text=True, env={**os.environ, "LC_ALL": "C"}).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=1_000_000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--workload", choices=["count", "group"], default="count")
    args = parser.parse_args()
    if args.rows < 8 or args.runs < 1 or not 1 <= args.threads <= 32:
        parser.error("use at least eight rows, one run and 1..32 threads")
    os.environ["POLARS_MAX_THREADS"] = str(args.threads)
    import duckdb
    import polars as pl

    binary = ROOT / "build/bloodlog"
    con = duckdb.connect(config={"threads": args.threads})
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "events.ndjson"
        digest, matches, groups = dataset(path, args.rows)
        grouped = args.workload == "group"
        expected = groups if grouped else matches
        size = path.stat().st_size

        def bloodlog(n):
            if grouped:
                sql = ("SELECT host, count(*) FROM logs WHERE event_id=4688 AND pid>=10000 "
                       "GROUP BY host")
                result = output(binary, "query", sql, "--threads", str(n), path, "--format", "json")
                rows = json.loads(result)
                answer = {row["host"]: row["count"] for row in rows}
                if len(rows) != len(answer):
                    raise ValueError("duplicate groups")
                return answer
            return json.loads(output(binary, "count", "--where", "event_id=4688",
                                     "--threads", str(n), path))["count"]

        def duck():
            if grouped:
                sql = ("SELECT host, count(*) FROM read_ndjson(?, columns={'host':'VARCHAR', "
                       "'event_id':'BIGINT', 'pid':'BIGINT'}) "
                       "WHERE event_id=4688 AND pid>=10000 GROUP BY host")
                return dict(con.execute(sql, [str(path)]).fetchall())
            sql = ("SELECT count(*) FROM read_ndjson(?, columns={'event_id':'BIGINT'}) "
                   "WHERE event_id=4688")
            return con.execute(sql, [str(path)]).fetchone()[0]

        def polars():
            if grouped:
                frame = (pl.scan_ndjson(path, schema_overrides={"event_id": pl.Int64, "pid": pl.Int64,
                                                                 "host": pl.String})
                         .filter((pl.col("event_id") == 4688) & (pl.col("pid") >= 10000))
                         .group_by("host").len().collect(engine="streaming"))
                return dict(frame.rows())
            return (pl.scan_ndjson(path, schema_overrides={"event_id": pl.Int64})
                    .filter(pl.col("event_id") == 4688).select(pl.len())
                    .collect(engine="streaming").item())

        cases = {"bloodlog-1": lambda: bloodlog(1),
                 f"bloodlog-{args.threads}": lambda: bloodlog(args.threads),
                 "duckdb": duck, "polars": polars}
        versions = {"bloodlog": output(binary, "--version"),
                    "duckdb": duckdb.__version__, "polars": pl.__version__}
        if shutil.which("jq"):
            if grouped:
                cases["jq"] = lambda: json.loads(output("jq", "-nc",
                    "reduce inputs as $r ({}; if $r.event_id == 4688 and $r.pid >= 10000 "
                    "then .[$r.host] += 1 else . end)", path))
            else:
                cases["jq"] = lambda: int(output("jq", "-n",
                    "reduce inputs as $r (0; if $r.event_id == 4688 then . + 1 else . end)", path))
            versions["jq"] = output("jq", "--version")
        if not grouped and shutil.which("rg"):
            cases["rg-literal"] = lambda: int(output("rg", "--no-config", "-c", "-F",
                                                     '"event_id":4688,', path))
            versions["rg"] = output("rg", "--version").splitlines()[0]

        samples = {key: [] for key in cases}
        rng = random.Random(37)
        for iteration in range(args.runs + 1):
            order = list(cases)
            rng.shuffle(order)
            for name in order:
                start = time.perf_counter_ns()
                got = cases[name]()
                elapsed = (time.perf_counter_ns() - start) / 1e9
                if got != expected:
                    raise SystemExit(f"{name}: got {got}, expected {expected}")
                if iteration:
                    samples[name].append(round(elapsed, 6))

        summary = {k: {"samples_seconds": samples[k], "median_ms": round(statistics.median(samples[k]) * 1000, 3),
                       "median_mib_s": round(size / (1 << 20) / statistics.median(samples[k]), 2)}
                   for k in samples}
        print(json.dumps({"platform": platform.system(), "machine": platform.machine(),
                          "workload": args.workload, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                          "rows": args.rows, "input_bytes": size, "input_sha256": digest,
                          "matches": sum(groups.values()) if grouped else matches,
                          "groups": groups if grouped else None, "warmups_per_tool": 1,
                          "threads": args.threads,
                          "versions": versions, "results": summary}, indent=2))


if __name__ == "__main__":
    main()
