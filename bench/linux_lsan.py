#!/usr/bin/env python3
"""Unsuppressed Linux diagnostic for the Blood 0.0.19 scheduler.

This reproducer records leak reports. It does not declare ASan success.
The separate check-sanitizers.sh gate uses its caller's sanitizer settings.
"""
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BLOOD = ROOT / ".local/toolchain/blood"
POOL = """namespace pooldemo
pub fn main() -> u8 {
    provide { std.tasks.Tasks = std.tasks.PoolTasks } {
        let v: Vec<u64> = [2, 4, 6]
        for _ in 0..1000 {
            let out = std.tasks.par_map(v.view_of()) { value => value * 2 }
            if out[2] != 12 { return 1 }
        }
        0
    }
}
"""
SITES = ("std.rt.pool_init_slot_with", "std.rt.pool_start_init_body", "std.sys.telemetry_read_small")


def measure(command, env):
    proc = subprocess.run(command, env=env, capture_output=True, timeout=180, text=True)
    total = re.search(r"SUMMARY: AddressSanitizer: (\d+) byte\(s\) leaked in (\d+) allocation", proc.stderr)
    sites = Counter()
    if total:
        for report in re.split(r"(?=^(?:Direct|Indirect) leak of )", proc.stderr, flags=re.MULTILINE)[1:]:
            size, count = map(int, re.match(r"\w+ leak of (\d+) byte\(s\) in (\d+) object", report).groups())
            site = next((name for name in SITES if f"blood${name}$" in report), None)
            if not site or size != count * (4104 if "telemetry" in site else 73728):
                raise AssertionError(f"unattributed leak\n{report[:2000]}")
            sites[site] += size
        if sum(sites.values()) != int(total.group(1)) or "ERROR: AddressSanitizer:" in proc.stderr:
            raise AssertionError(proc.stderr[:1000])
    elif proc.returncode:
        raise RuntimeError(proc.stderr[:1500])
    return {"exit": proc.returncode, "reported_bytes": sum(sites.values()), "sites": dict(sites)}, proc


def main():
    if platform.system() != "Linux":
        raise SystemExit("use a disposable Linux host with Clang's ASan runtime and llvm-symbolizer")
    exe = (os.environ.get("ASAN_SYMBOLIZER_PATH") or shutil.which("llvm-symbolizer")
           or shutil.which("llvm-symbolizer-18"))
    if not exe:
        raise SystemExit("set ASAN_SYMBOLIZER_PATH to llvm-symbolizer")
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1", "ASAN_SYMBOLIZER_PATH": exe,
           "LSAN_OPTIONS": "exitcode=23"}
    result = {"system": platform.system(), "kernel": platform.release(), "machine": platform.machine(),
              "blood": subprocess.check_output([BLOOD, "--version"], text=True).strip(),
              "suppressions": [], "cli": []}
    with tempfile.TemporaryDirectory() as work:
        w = Path(work)
        (w / "package.blood").write_text('Package { name: "pooldemo", entry: "pooldemo.main" }\n')
        (w / "src").mkdir()
        (w / "src/main.blood").write_text(POOL)
        for cwd, target, binary in ((w, "pooldemo.main", "pooldemo"), (ROOT, "bloodlog.main", "app")):
            build = subprocess.run([BLOOD, "build", target, "--asan", "--symbols", "-o", w / binary],
                                   cwd=cwd, env=env, capture_output=True, text=True, timeout=600)
            if build.returncode:
                raise RuntimeError((build.stdout + build.stderr)[-1500:])
        result["standalone_par_map_1000"] = measure([w / "pooldemo"], env)[0]
        block = b'{"a":1}\n' * 131072
        assert len(block) == 1 << 20
        path = w / "events.ndjson"
        for mib, jobs in ((1, 1), (1, 3), (32, 3), (128, 3)):
            with path.open("wb") as stream:
                for _ in range(mib):
                    stream.write(block)
            r, proc = measure([w / "app", "count", "--stats", "-j", str(jobs), path], env)
            rows = json.loads(proc.stdout)["count"]
            stats = json.loads(proc.stderr.splitlines()[0])
            if rows != 131072 * mib or stats["rows"] != rows or stats["invalid"]:
                raise AssertionError(stats)
            result["cli"].append(dict(r, rows=rows, jobs=jobs, input_mib=mib, batches=stats["batches"]))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
