#!/usr/bin/env python3
"""Exercise the auditd assembler on isolated Linux arm64 traces.

Run the stimulus as an unprivileged account in the guest under an existing
execve/execveat audit policy. This script never changes audit policy. See
bench/README.md for the capture procedure. Only aggregates go to stdout.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

CLI = Path(__file__).resolve().parents[1] / "bloodlog"
ENCODED = [["true", arg, "tail"] for arg in ("z" * 10111, "пример" * 954, "ABCDE " * 1800, "31" * 5200)]
QUOTED = [["true", arg, "4142" * 950, "tail"] for arg in ("1234" * 1800, "q" * 6201)]
ENRICHED = [["true", "C:\\", "\\", "tail", 'a"b', "arg=1", "", "пример"]]


def stimulus(long_argv=None):
    if platform.system() != "Linux" or os.geteuid() == 0:
        raise SystemExit("use an unprivileged Linux guest account")
    if long_argv:
        for argv in long_argv:
            pid = os.fork()
            if not pid:
                os.execve("/usr/bin/true", argv, {})
            if os.waitpid(pid, 0)[1] != 0:
                raise RuntimeError("failed to collect split argument")
        return
    for mode in ("path", "fd", "missing"):
        pid = os.fork()
        if not pid:
            if mode == "path":
                os.execve("/usr/bin/echo", ["echo", "one two", "пример"], {})
            if mode == "fd":
                os.execve(os.open("/usr/bin/echo", os.O_RDONLY), ["echo", "via fd"], {})
            try:
                os.execve("/tmp/bl-does-not-exist", ["missing"], {})
            except FileNotFoundError:
                os._exit(0)
        if os.waitpid(pid, 0)[1] != 0:
            raise RuntimeError(f"failed to collect {mode} stimulus")


def collect(path, *args):
    proc = subprocess.run([CLI, *args, "-i", "auditd", "--stats", path],
                          capture_output=True, check=True, timeout=20)
    return list(map(json.loads, proc.stdout.splitlines())), json.loads(proc.stderr)


def check(path):
    raw = path.read_bytes()
    kinds = Counter(line.split()[0].decode().removeprefix("type=") for line in raw.splitlines() if line)
    calls, stats = collect(path, "--select", "arch,syscall,success,pid,ppid,exe,argv,audit_end")
    tree, metrics = collect(path, "tree")
    if len(calls) != 4 or stats["invalid"] or stats["audit_lines"] != sum(kinds.values()):
        raise AssertionError("expected four complete syscalls from the selected audit serials")
    if [(c["arch"], c["syscall"], c["success"]) for c in calls] != [
            ("c00000b7", "221", "yes"), ("c00000b7", "221", "yes"),
            ("c00000b7", "281", "yes"), ("c00000b7", "221", "no")]:
        raise AssertionError("incorrect architecture, order, syscall or status")
    if calls[1]["argv"] != ["echo", "one two", "пример"] or calls[2]["argv"] != ["echo", "via fd"]:
        raise AssertionError("decoded argv differs from the original arguments")
    if (len(tree) != 3 or metrics["orphans"] != 1 or tree[0]["parent"] is not None
            or [n["pid"] for n in tree] != [c["pid"] for c in calls[:3]]
            or any(n["depth"] != 1 or n["parent"] != tree[0]["node"] or n["image"] != "/usr/bin/echo"
                   for n in tree[1:])):
        raise AssertionError("failed exec entered the tree or parentage changed")
    return {"system": platform.system(), "kernel": platform.release(), "machine": platform.machine(),
            "trace_sha256": hashlib.sha256(raw).hexdigest(), "input_bytes": len(raw), "record_types": kinds,
            "logical_events": stats["rows"], "end_reasons": Counter(c["audit_end"] for c in calls),
            "calls": Counter(c["syscall"] for c in calls), "failed": 1, "decoded_argv_verified": True,
            "tree_nodes": len(tree), "tree_links": len(tree) - metrics["orphans"]}


def split_trace(path, expected):
    rows, stats = collect(path, "--select", "arch,syscall,exe,argv")
    actual = [r["argv"] for r in rows if r["exe"] == "/usr/bin/true"]
    if (actual != expected or stats["invalid"] or len(rows) != len(expected) + 1
            or any(r["arch"] != "c00000b7" or r["syscall"] != "221" for r in rows)):
        raise AssertionError("split argv differs from the original argument bytes")
    raw = path.read_bytes()
    return {"trace_sha256": hashlib.sha256(raw).hexdigest(), "input_bytes": len(raw),
            "input_records": stats["audit_lines"], "logical_events": stats["rows"],
            "verified_arguments_bytes": [[len(arg.encode()) for arg in argv] for argv in actual]}


def enriched_trace(path):
    result = split_trace(path, ENRICHED)
    lines, stats = collect(path, "--audit-mode", "line")
    raw = path.read_bytes().splitlines()
    if stats["invalid"] or [r["raw"].encode() for r in lines] != raw:
        raise AssertionError("a physical record changed")
    fields = Counter()
    for row in lines:
        if "\x1d" not in row["raw"]:
            continue
        if any("\x1d" in key or "\x1d" in str(val) for key, val in row.items() if key != "raw"):
            raise AssertionError("enriched columns were not separated")
        for key in ("ARCH", "SYSCALL", "UID", "OUID"):
            fields[key] += int(key in row)
        if row["type"] == "SYSCALL" and (row.get("ARCH"), row.get("SYSCALL")) != ("aarch64", "execve"):
            raise AssertionError("incorrect names in the enriched syscall")
    if fields["ARCH"] != 2 or fields["SYSCALL"] != 2 or fields["UID"] < 2:
        raise AssertionError("need ENRICHED auditd output for both syscalls")
    return dict(result, enriched_fields=fields, raw_preserved=True)


def verify_positions(path):
    raw = path.read_bytes().splitlines()
    if not any(b"\x1d" in line for line in raw):
        raise AssertionError("the ENRICHED suite requires a separator in each input")
    physical, _ = collect(path, "--audit-mode", "line")
    joined, _ = collect(path, "-j", "1", "--with-source")
    parallel, _ = collect(path, "-j", "3", "--with-source")
    if parallel != joined or [r["raw"].encode() for r in physical] != raw:
        raise AssertionError("parallel order or raw bytes differ")
    lines = []
    for row, doc in enumerate(joined, 1):
        event = doc["event"]
        if doc["source"] != {"path": str(path), "row": row, "record": event["audit_lines"][0]}:
            raise AssertionError("wrong source position")
        if event["raw"] != "\n".join(r["raw"] for r in event["audit_records"]):
            raise AssertionError("assembled event lost raw evidence")
        for line, nested in zip(event["audit_lines"], event["audit_records"], strict=True):
            if nested != physical[line - 1]:
                raise AssertionError("normalized record changed during assembly")
            lines.append(line)
    if sorted(lines) != list(range(1, len(raw) + 1)):
        raise AssertionError("duplicate or missing evidence positions")
    return len(raw), len(joined)


def suite(normal, encoded, quoted, enriched):
    result = {"format": "ENRICHED", "exec": check(normal),
              "split": {"encoded": split_trace(encoded, ENCODED), "quoted": split_trace(quoted, QUOTED)},
              "arguments": enriched_trace(enriched)}
    sizes = [verify_positions(p) for p in (normal, encoded, quoted, enriched)]
    return dict(result, physical_records=sum(n for n, _ in sizes), assembled_events=sum(n for _, n in sizes),
                argv_verified=True, every_raw_line_and_position_verified=True, jobs=[1, 3])


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--suite":
        print(json.dumps(suite(*map(Path, sys.argv[2:])), indent=2))
    elif len(sys.argv) == 4 and sys.argv[1] == "--split":
        print(json.dumps({"encoded": split_trace(Path(sys.argv[2]), ENCODED),
                          "quoted": split_trace(Path(sys.argv[3]), QUOTED)}, indent=2))
    elif len(sys.argv) == 3 and sys.argv[1] == "--enriched":
        print(json.dumps(enriched_trace(Path(sys.argv[2])), indent=2))
    elif len(sys.argv) != 2:
        raise SystemExit("usage: audit_arm64.py --stimulus[-hex|-quoted|-enriched] | TRACE | "
                         "--split HEX_TRACE QUOTED_TRACE | --enriched TRACE | --suite NORMAL HEX QUOTED ENRICHED")
    elif sys.argv[1] in ("--stimulus", "--stimulus-hex", "--stimulus-quoted", "--stimulus-enriched"):
        stimulus({"--stimulus-hex": ENCODED, "--stimulus-quoted": QUOTED,
                  "--stimulus-enriched": ENRICHED}.get(sys.argv[1]))
    else:
        print(json.dumps(check(Path(sys.argv[1])), indent=2, sort_keys=True))
