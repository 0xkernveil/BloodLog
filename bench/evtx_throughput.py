#!/usr/bin/env python3
"""Compare event-ID histograms on a pinned Windows Security EVTX export.

BloodLog groups by EventID, Hayabusa writes eid-metrics, Chainsaw searches
for EventID > 0 and emits JSONL. The latter requires a separate count. Record
both process time and process + result reduction to avoid hiding that cost.
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import resource
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
URL = ("https://raw.githubusercontent.com/omerbenamram/evtx/"
       "397a868cfbf49baddd23c166e5f085c3bca0dcee/samples/security_big_sample.evtx")
DIGEST = "b3f8498d8a99740f7381518fd332cbb67c0bfed0a5b4320d407e485b3ee682fb"
CHUNK = 65536


def host_info():
    cpu = platform.processor()
    if platform.system() == "Linux":
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            key, _, value = line.partition(":")
            if key.strip() == "model name":
                cpu = value.strip()
                break
    return {"kernel": platform.release(), "cpu": cpu, "logical_cpus": os.cpu_count(),
            "python": platform.python_version()}


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def compatible_copy(original, destination):
    """Only for timing the old reader. Do not repair or rewrite a user's file."""
    if digest(original) != DIGEST:
        raise ValueError(f"requires pinned sample from {URL}")
    data = original.read_bytes()
    tail = bytearray(data[-CHUNK:])
    if (tail[:8] != b"ElfChnk\0" or tail[16:40] != b"\xff" * 24 or any(tail[128:])
            or struct.unpack_from("<IIII", tail, 40) != (128, 0, 512, 0xffffffff)
            or struct.unpack_from("<I", tail, 124)[0] != zlib.crc32(tail[:120] + tail[128:512])):
        raise AssertionError("different preallocated tail")
    struct.pack_into("<I", tail, 52, 0)
    struct.pack_into("<I", tail, 124, zlib.crc32(tail[:120] + tail[128:512]))
    with destination.open("xb") as f:
        f.write(data[:-CHUNK])
        f.write(tail)
    if destination.read_bytes()[:-CHUNK] != data[:-CHUNK]:
        raise AssertionError("changed event-bearing chunks")


def histogram(name, result):
    counts = Counter()
    if name == "hayabusa":
        with result.open(encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                counts[int(row["ID"])] += int(row["Total"].replace(",", ""))
    elif name == "chainsaw":
        with result.open("rb") as f:
            for line in f:
                event_id = json.loads(line)["Event"]["System"]["EventID"]
                if isinstance(event_id, dict):
                    event_id = event_id.get("#text", event_id.get("$text"))
                counts[int(event_id)] += 1
    else:
        with result.open("rb") as f:
            for line in f:
                row = json.loads(line)
                counts[int(row["group"]["EventID"])] += row["count"]
    return counts


def child_cpu():
    # This driver launches exactly one tool at a time. Children waited for
    # by the tool (including the old Python adapter) count towards its CPU.
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def measure(name, tool, sample, work, jobs):
    path = work / "output.jsonl"
    if name == "hayabusa":
        path = work / "events.csv"
        cmd = [tool, "eid-metrics", "--threads", jobs, "-q", "-Q", "-K", "-V", "-f", sample, "-o", path]
    elif name == "chainsaw":
        cmd = [tool, "--num-threads", jobs, "search", "--jsonl", "-q", "-t", "Event.System.EventID: >0", sample]
    else:
        cmd = [tool, "--stats", "-j", jobs, "--group-by", "EventID", sample]
    path.unlink(missing_ok=True)
    sink = work / "summary" if name == "hayabusa" else path
    with sink.open("wb") as stream:
        before = child_cpu()
        start = time.perf_counter()
        proc = subprocess.run(cmd, stdout=stream, stderr=subprocess.PIPE, cwd=work, timeout=180, check=True)
        elapsed = time.perf_counter() - start
        process_cpu = child_cpu() - before
    reduce_start = time.process_time()
    counts = histogram(name, path)
    total = time.perf_counter() - start
    total_cpu = process_cpu + time.process_time() - reduce_start
    info = {"process_seconds": round(elapsed, 6), "with_reduction_seconds": round(total, 6),
            "process_cpu_seconds": round(process_cpu, 6), "with_reduction_cpu_seconds": round(total_cpu, 6),
            "output_bytes": path.stat().st_size}
    if name == "hayabusa":
        text = re.sub(r"\x1b\[[\d;]*m", "", sink.read_text())
        if summary := re.search(r"Total Event Records\s*:\s*([\d,]+)", text):
            info["console_records"] = int(summary.group(1).replace(",", ""))
    if name in ("native", "baseline"):
        stats = json.loads(proc.stderr)
        if (stats["rows"] != 62031 or stats["invalid"] or stats["adapter_files"] != int(name == "baseline")
                or (name == "native" and stats["evtx_worker_limit"] != int(jobs))
                or stats.get("native_evtx_files", 0) != int(name == "native")):
            raise AssertionError(stats)
    return info, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", required=True, type=Path)
    parser.add_argument("--chainsaw", required=True, type=Path)
    parser.add_argument("--hayabusa", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    sample = args.sample.resolve(strict=True)
    if min(args.runs, args.threads) < 1 or digest(sample) != DIGEST:
        raise SystemExit(f"positive counts and pinned sample required from {URL}")
    tools = {"native": ROOT / "bloodlog", "hayabusa": args.hayabusa.resolve(strict=True),
             "chainsaw": args.chainsaw.resolve(strict=True)}
    meta = {"host": host_info(), "system": platform.system(), "machine": platform.machine(), "source": URL,
            "original_sha256": DIGEST, "bytes": sample.stat().st_size, "runs": args.runs,
            "threads": args.threads, "seed": 402, "module_sha256": digest(ROOT / "build/libbloodlog_evtx"),
            "tool_versions": {}, "binary_sha256": {}, "workloads": {}}
    expected = None
    rng = random.Random(meta["seed"])
    jobs = str(args.threads)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        scenarios = {"original": (sample, list(tools))}
        if args.baseline:
            tools["baseline"] = args.baseline.resolve(strict=True)
            copy = work / "empty-tail-crc.evtx"
            compatible_copy(sample, copy)
            meta["copy_sha256"] = digest(copy)
            scenarios["empty_tail_crc_copy"] = (copy, ["native", "baseline"])
            probe = subprocess.run([tools["baseline"], "count", "-j", jobs, sample],
                                   capture_output=True, timeout=180, cwd=work)
            if probe.returncode == 0 or b"chunk data CRC32 invalid" not in probe.stderr:
                raise ValueError("the baseline no longer reports the expected empty chunk CRC error")
            meta["baseline_original"] = "exit 2 on preallocated empty chunk 480, no timing used"
        for name, tool in tools.items():
            meta["binary_sha256"][name] = digest(tool.parent / "build/bloodlog" if name in ("native", "baseline") else tool)
            cmd = [tool, "help" if name == "hayabusa" else "--version"]
            meta["tool_versions"][name] = subprocess.check_output(cmd, cwd=work, text=True).splitlines()[0]
        for label, (file, names) in scenarios.items():
            workload = {key: {"samples": []} for key in names}
            ordered_runs = []
            for run in range(args.runs):
                order = rng.sample(names, len(names))
                ordered_runs.append(order)
                for name in order:
                    timing, counts = measure(name, tools[name], file, work, jobs)
                    if len(counts) != 36 or sum(counts.values()) != 62031 or counts[5156] != 22517:
                        raise AssertionError((name, counts))
                    if expected is not None and counts != expected:
                        raise AssertionError((name, counts - expected, expected - counts))
                    expected = counts
                    workload[name]["samples"].append(timing)
                    print(label, run + 1, name, timing["process_seconds"], file=sys.stderr, flush=True)
            for info in workload.values():
                for field in ("process_seconds", "with_reduction_seconds",
                              "process_cpu_seconds", "with_reduction_cpu_seconds"):
                    info["median_" + field] = statistics.median(v[field] for v in info["samples"])
                info["rows_per_second_including_reduction"] = round(62031 / info["median_with_reduction_seconds"], 2)
            meta["workloads"][label] = workload
            meta.setdefault("order", {})[label] = ordered_runs
        meta["event_id_histogram"] = dict(sorted(expected.items()))
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
