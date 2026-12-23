#!/usr/bin/env python3
"""Check the EVTX worker limit on a running Linux child using /proc."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import time

from evtx_throughput import DIGEST, ROOT, digest


def measure(sample, jobs, override):
    env = {**os.environ, "RAYON_NUM_THREADS": str(override)}
    names = set()
    producer = False
    reads = 0
    with subprocess.Popen([ROOT / "bloodlog", "count", "--stats", "-j", str(jobs), sample],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
        tasks = Path("/proc") / str(proc.pid) / "task"
        deadline = time.monotonic() + 180
        try:
            while proc.poll() is None:
                if time.monotonic() >= deadline:
                    raise TimeoutError("EVTX scan timed out")
                for comm in tasks.glob("*/comm"):
                    try:
                        name = comm.read_text().strip()
                    except (FileNotFoundError, ProcessLookupError):
                        continue
                    if name.startswith("evtx-chunk-"):
                        names.add(name)
                    if name == "bloodlog-evtx":
                        producer = True
                reads += 1
                try:
                    proc.wait(timeout=0.01)
                except subprocess.TimeoutExpired:
                    pass
            out, err = proc.communicate()
        finally:
            if proc.poll() is None:
                proc.kill()
    if proc.returncode:
        raise RuntimeError(err[:500])
    stats = json.loads(err)
    if (json.loads(out) != {"count": 62031} or stats["rows"] != 62031 or stats["invalid"]
            or stats["native_evtx_files"] != 1 or stats["evtx_worker_limit"] != jobs):
        raise AssertionError(stats)
    expected = {f"evtx-chunk-{i}" for i in range(jobs)} if jobs > 1 else set()
    if names != expected or not producer:
        raise AssertionError((jobs, sorted(names), producer, reads))
    return dict(jobs=jobs, producer_seen=producer, observed_chunk_workers=sorted(names),
                rows=stats["rows"], max_partitions=stats["max_partitions"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    args = parser.parse_args()
    if platform.system() != "Linux" or not Path("/proc/self/task").is_dir():
        raise SystemExit("requires Linux with /proc")
    if digest(args.sample) != DIGEST:
        raise SystemExit("use the pinned Security EVTX sample")
    override = 9
    result = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                  rayon_num_threads=override, input_sha256=DIGEST,
                  binary_sha256=digest(ROOT / "build/bloodlog"),
                  module_sha256=digest(ROOT / "build/libbloodlog_evtx"),
                  cases=[measure(args.sample, jobs, override) for jobs in (1, 2, 4)])
    print(json.dumps(result, indent=2))
