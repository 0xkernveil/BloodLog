#!/usr/bin/env python3
"""Read one actual NDJSON file larger than physical memory. Deletes it afterwards."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
GIB = 1 << 30
REMAP = ".hit = .event_id == 1\n.host = upcase!(.host)\ndel(.message)\n"


def data_block():
    # Fixed 256-byte records, 4096 records per MiB, exactly 512 matches.
    block = bytearray()
    for i in range(4096):
        attrs = {"host": f"lab-{i % 80:02d}", "event_id": 1 if i % 8 == 0 else 2,
                 "pid": 1000 + i, "user": f"u-{i % 13}", "image": "/lab/collector"}
        prefix = json.dumps(attrs, separators=(",", ":"))[:-1].encode() + b',"message":"'
        block.extend(prefix + b"x" * (253 - len(prefix)) + b'"}\n')
    assert len(block) == 1 << 20
    return bytes(block)


def physical_memory():
    if sys.platform == "darwin":
        return int(subprocess.check_output(["sysctl", "-n", "hw.memsize"]))
    return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")


def measure(root, path, program, threads):
    where = "hit=true and host startswith LAB-" if program else "event_id=1"
    binary = root / "build/bloodlog"
    cmd = [binary, "count", "--where", where, "--threads", str(threads), "--stats", path]
    if program:
        cmd.extend(["--vrl", program])
    # Using files also lets us recover diagnostics if a build emits more
    # stderr than will fit in a pipe. Only the measured child's rusage counts.
    with tempfile.TemporaryFile(dir=path.parent) as out, tempfile.TemporaryFile(dir=path.parent) as err:
        before = time.perf_counter()
        proc = subprocess.Popen(cmd, stdout=out, stderr=err, env={**os.environ, "BLOODLOG_ROOT": str(root)})
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        seconds = time.perf_counter() - before
        err.seek(0)
        if proc.returncode:
            raise SystemExit(err.read(4096).decode(errors="replace"))
        stats = json.load(err)
        out.seek(0)
        hits = json.load(out)["count"]
    size = path.stat().st_size
    rows = size // 256
    if hits != rows // 8 or stats["rows"] != rows or stats["matched"] != hits or stats["invalid"]:
        raise SystemExit("count mismatch")
    rss = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    result = dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  rows=stats["rows"], matches=hits, max_rss_bytes=rss, seconds=round(seconds, 4),
                  cpu_seconds=round(usage.ru_utime + usage.ru_stime, 4),
                  mib_per_second=round(size / 2**20 / seconds, 2))
    if program:
        if stats["vrl_input"] != rows or any(stats.get("vrl_" + key, -1) != 0
                                             for key in ("native", "errors", "aborted", "filtered")):
            raise SystemExit("expected every record to pass through the VRL runtime")
        plugin = root / "build/libbloodlog_vrl"
        result.update(plugin_sha256=hashlib.sha256(plugin.read_bytes()).hexdigest(),
                      vrl=REMAP, where=where, stats=stats)
    return result


def compare(roots, path, program, threads, runs):
    samples = [[] for _ in roots]
    builds = [{} for _ in roots]
    order = []
    for r in range(runs):
        # Rotate the first/last positions across repeated passes on one file.
        for pos in range(len(roots)):
            i = (pos + r) % len(roots)
            result = measure(roots[i], path, program, threads)
            timing = {k: result.pop(k) for k in ("seconds", "cpu_seconds", "mib_per_second", "max_rss_bytes")}
            if builds[i] and builds[i] != result:
                raise SystemExit(f"binary or counters changed for build {i}")
            builds[i] = result
            samples[i].append(timing)
            order.append(i)
            print(f"pass {r+1}, build {i}, {timing['seconds']} s", file=sys.stderr, flush=True)
    for build, group in zip(builds, samples):
        build.update(samples=group, median_seconds=statistics.median(s["seconds"] for s in group))
    return dict(order=order, runs_per_build=runs, builds=builds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gib", type=int, required=True, help="size of the temporary input")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--vrl", action="store_true", help="remap every event before counting")
    parser.add_argument("--dir", type=Path, default=ROOT / ".local")
    parser.add_argument("--compare-root", action="append", type=Path, default=[],
                        help="additional BloodLog checkout containing build/ (repeatable, current is index 0)")
    parser.add_argument("--runs", type=int, default=1, help="timed passes per build on the same input")
    opt = parser.parse_args()
    size = opt.gib * GIB
    if size <= 0 or not 1 <= opt.threads <= 32:
        raise SystemExit("positive size and 1..32 threads required")
    ram = physical_memory()
    if opt.runs < 1:
        raise SystemExit("positive runs required")
    roots = [ROOT, *(p.resolve() for p in opt.compare_root)]
    for root in roots:
        if not (root / "build/bloodlog").is_file() or (opt.vrl and not (root / "build/libbloodlog_vrl").is_file()):
            raise SystemExit(f"missing executable or VRL module under {root}/build")
    opt.dir.mkdir(exist_ok=True, parents=True)
    if shutil.disk_usage(opt.dir).free < size + 12 * GIB:
        raise SystemExit("insufficient free space including 12 GiB reserve")
    block = data_block()
    nblocks = size // len(block)
    with tempfile.TemporaryDirectory(dir=opt.dir, prefix="large-") as work:
        path = Path(work) / "stream.ndjson"
        with path.open("xb", buffering=0) as f:
            for i in range(nblocks):
                if i % 256 == 0 and shutil.disk_usage(work).free < 10 * GIB:
                    raise SystemExit("stopping to preserve free space")
                if f.write(block) != len(block):
                    raise OSError("short write")
            os.fsync(f.fileno())
        assert path.stat().st_size == size
        program = None
        if opt.vrl:
            program = Path(work) / "normalize.vrl"
            program.write_text(REMAP)
        result = dict(platform=platform.system(), machine=platform.machine(),
                      input_bytes=size, physical_ram_bytes=ram, larger_than_ram=size > ram,
                      repeated_block_bytes=len(block), block_sha256=hashlib.sha256(block).hexdigest(),
                      threads=opt.threads)
        if len(roots) == opt.runs == 1:
            result.update(measure(ROOT, path, program, opt.threads))
        else:
            result.update(compare(roots, path, program, opt.threads, opt.runs))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
