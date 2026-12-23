#!/usr/bin/env python3
"""Compare the same typed VRL predicate through Blood and the pinned VRL runtime."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = '.code == "405" && exists(.name)\n'
MODES = ("auto", "runtime")


def generate(path, count):
    expected = 0
    digest = hashlib.sha256()
    with path.open("wb") as file:
        for i in range(count):
            code = 400 + i % 10
            person = "Alice" if i % 2 else "Григорий"
            named = i % 101 != 0
            name = f',"name":"{person}"' if named else ""
            row = (f'{{"id":{i}{name},"code":"{code}"}}\n').encode()
            file.write(row)
            digest.update(row)
            expected += int(named and code == 405)
    return expected, digest.hexdigest()


def measure(binary, path, program, jobs, mode, count, expected):
    cmd = [binary, "count", "--vrl-filter", program, "--vrl-mode", mode, "--stats", "-j", str(jobs), path]
    env = {**os.environ, "BLOODLOG_ROOT": str(ROOT)}
    start = time.perf_counter_ns()
    run = subprocess.run(cmd, capture_output=True, check=True, env=env)
    ms = (time.perf_counter_ns() - start) / 1e6
    stats = json.loads(run.stderr)
    if json.loads(run.stdout) != {"count": expected} or stats["rows"] != count or stats["invalid"]:
        raise AssertionError(f"unexpected result for {mode}, {jobs} threads")
    if stats["vrl_input"] != count or stats["vrl_native"] != (count if mode == "auto" else 0):
        raise AssertionError(f"wrong execution path for {mode}, {jobs} threads")
    if stats["vrl_filtered"] != count - expected:
        raise AssertionError("incorrect filtered count")
    return ms


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=1_000_000)
    parser.add_argument("--runs", type=int, default=5)
    opts = parser.parse_args()
    if opts.rows < 1 or opts.runs < 1:
        raise SystemExit("positive rows and runs required")
    binary = ROOT / "build/bloodlog"
    plugin = ROOT / "build/libbloodlog_vrl"
    if not binary.is_file() or not plugin.is_file():
        raise SystemExit("run make vrl first")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "events.ndjson"
        program = Path(work) / "filter.vrl"
        program.write_text(PROGRAM)
        expected, sha = generate(path, opts.rows)
        size = path.stat().st_size
        samples = {(jobs, mode): [] for jobs in (1, 4) for mode in MODES}
        order = list(samples)
        rng = random.Random(4901)
        for rep in range(opts.runs + 1):
            rng.shuffle(order)
            for jobs, mode in order:
                ms = measure(binary, path, program, jobs, mode, opts.rows, expected)
                if rep:
                    samples[jobs, mode].append(round(ms, 4))
    measurements = []
    for (jobs, mode), ms in samples.items():
        median = statistics.median(ms)
        measurements.append(dict(mode=mode, threads=jobs, samples_ms=ms, median_ms=round(median, 4),
                                 mib_per_second=round(size * 1000 / median / 2**20, 2)))
    print(json.dumps(dict(system=platform.system(), machine=platform.machine(),
                          bloodlog_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                          plugin_sha256=hashlib.sha256(plugin.read_bytes()).hexdigest(),
                          program=PROGRAM, rows=opts.rows, matches=expected, bytes=size,
                          input_sha256=sha, order_seed=4901, warmups=1, runs=opts.runs,
                          measurements=measurements), indent=2))


if __name__ == "__main__":
    main()
