#!/usr/bin/env python3
"""Compare typed, ordered results with a separate Vector process on public synthetic data."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples/vrl"


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def encode(row):
    # Comparing canonical JSON also distinguishes true from 1 and 1 from 1.0.
    return json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def lines(rows):
    return "".join(encode(r) + "\n" for r in rows).encode()


def cases():
    login = [{"message": v} for v in (DEMO / "auth.log").read_text().splitlines()]
    auth = (DEMO / "auth.vrl").read_text()
    yield "logfmt", login, [auth], None, "UTC"
    yield "remap-filter", login, [auth], (DEMO / "failures.vrl").read_text(), "UTC"
    yield "windows-envelope", list(map(json.loads, (DEMO / "process.ndjson").read_text().splitlines())), [
        (DEMO / "process.vrl").read_text()], None, "UTC"
    yield "regex", [{"message": f"user={name} code={code}"} for name in ("eve", "Mia", "René")
                    for code in (200, 201, 404, 503)], [r'''
        m = parse_regex!(.message, r'^user=(?P<user>\S+) code=(?P<code>\d+)$')
        .name = downcase!(m.user)
        .code = to_int!(m.code)
        del(.message)
    '''], None, "UTC"
    yield "syslog", [{"message": "<165>1 2026-03-01T10:12:07Z box app 42 ID - one"},
                     {"message": "<34>1 2026-03-01T12:14:00+02:00 client sshd 123 - - two"}], [
        ". = parse_syslog!(.message)"], None, "UTC"
    yield "ip-and-arrays", [{"ip": ip, "extra": ["a", "B", "a", "中"]} for ip in
                           ("192.0.2.1", "198.51.100.1", "bad", "::1")], ['''
        .local = ip_cidr_contains("192.0.2.0/24", .ip) ?? false
        .labels = map_values(array!(.extra)) -> |v| { upcase!(v) }
        .last = .labels[-1]
    '''], None, "UTC"
    yield "fallible-and-null", [{"n": n} for n in ("12", "bad", None, True, 5, " 3", [],
                                                  {"n": 2}, 1.25, -2)] + [{}], ['''
        .n2 = to_int(.n) ?? -1
        .present = exists(.n)
        .null = is_null(.n)
        .bool, err = to_bool(.n)
        if err != null { .bool = null }
    '''], None, "UTC"
    yield "time-zone", [{"time": f"2026-12-01 08:15:00.{fraction}"} for fraction in
                        ("0", "001", "123456", "000000042", "123456789")], [
        '.ts = parse_timestamp!(.time, format: "%F %T%.f")',
        '.epoch = to_unix_timestamp!(.ts, unit: "nanoseconds")'], None, "Europe/Moscow"
    yield "integer-and-escaping", [{"msg": v, "id": i} for i in
                                  (-(2**63), 2**53 + 1, 2**63 - 1) for v in
                                  ('a \t b\nc', '"quoted"\\tail', 'μ💾', '\0\b', '</pre><script>')], [
        '.message = del(.msg)\n.id_str = to_string!(.id)\n.hash = sha2!(.message)'], None, "UTC"
    yield "grok", [{"message": f"{word} {i}"} for i, word in enumerate(["alpha", "beta"])], [
        """. = parse_grok!(.message, "%{WORD:label} %{INT:n}")"""], None, "UTC"
    yield "read-only", [{"id": i, "pass": i % 3 == 0, "data": {"kind": "auth" if i % 5 else "skip"}}
                        for i in range(5000)], [], '.pass == true && .data.kind == "auth"', "UTC"
    values = [None, False, True, 1, 1.0, 0, -7, [1], "1", "Zoë", {"a": "x"}]
    typed = [{"id": i, "n.x": True, "n": {"x": v}, "v": v} for i, v in enumerate(values)] + [
        {"id": 11, "n.x": True}, {"id": 12, "v": 1, "n": []}]
    yield "typed-null", typed, [], '(.v == null && exists(.v)) || .n.x == 1 || !exists(.n.x)', "UTC"
    yield "typed-dotted", typed, [], '."n.x" == true && .n.x != false && .v != "1"', "UTC"
    yield "ordered-chain", [{"i": i, "s": str(i % 17) if i % 7 else "x", "drop": i % 11 == 0}
                            for i in range(25000)], [
        'if .drop == true { abort }\n.n = to_int!(del(.s))',
        '.key = int!(.n) * 2\ndel(.drop)'], 'int!(.key) >= 14', "UTC"


def run(cmd, payload, cwd):
    # Isolate test runs from the caller's Vector options, source files and runtime environment.
    proc = subprocess.run(cmd, input=payload, cwd=cwd, capture_output=True, timeout=90,
                          env={"PATH": os.defpath, "HOME": str(cwd), "TZ": "UTC"})
    if proc.returncode:
        raise RuntimeError(f"{cmd[0]} exited {proc.returncode}: {proc.stderr[:1500]!r}")
    return list(map(json.loads, proc.stdout.splitlines())), proc.stderr


def reference(exe, directory, rows, scripts, condition, tz):
    # Suppress fields that Vector's stdin source adds. Every remap is a
    # separate component, just as each --vrl has its own local variables.
    transforms = {}
    last = "input"
    for i, src in enumerate([". = .envelope", *scripts]):
        name = f"stage{i}"
        transforms[name] = dict(type="remap", inputs=[last], source=src,
                                drop_on_error=True, drop_on_abort=True)
        last = name
    if condition:
        transforms["predicate"] = dict(type="filter", inputs=[last],
                                       condition={"type": "vrl", "source": condition})
        last = "predicate"
    config = dict(data_dir=str(directory), timezone=tz, transforms=transforms,
                  sources={"input": {"type": "stdin", "decoding": {"codec": "json"}}},
                  sinks={"output": {"type": "console", "inputs": [last],
                                    "target": "stdout", "encoding": {"codec": "json"}}})
    path = directory / "vector.json"
    path.write_text(encode(config))
    out, _ = run([exe, "--threads", "1", "--quiet", "--config", path],
                 lines({"envelope": row} for row in rows), directory)
    return list(map(encode, out))


def compare(vector, directory):
    report = []
    for name, rows, programs, condition, timezone in cases():
        expected = reference(vector, directory, rows, programs, condition, timezone)
        if not expected:
            raise AssertionError(f"{name}: empty reference result")
        opts = ["--vrl-timezone", timezone, "--skip-invalid", "--stats"]
        for i, code in enumerate(programs):
            path = directory / f"{i}.vrl"
            path.write_text(code)
            opts += ["--vrl", path]
        if condition:
            path = directory / "filter.vrl"
            path.write_text(condition)
            opts += ["--vrl-filter", path]
        data = lines(rows)
        for jobs in (1, 4):
            got, log = run([ROOT / "bloodlog", "-j", str(jobs), *opts], data, directory)
            actual = list(map(encode, got))
            if actual != expected:
                first = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b),
                             min(len(actual), len(expected)))
                raise AssertionError(f"{name} -j {jobs}: mismatch at {first}, "
                                     f"got {actual[first:first+1]}, expected {expected[first:first+1]}")
            s = json.loads(log)
            if s["vrl_input"] != len(rows) or s["invalid"] != s["vrl_errors"] or (
                    s["vrl_aborted"] + s["vrl_filtered"] + s["vrl_errors"] + len(got)) != len(rows):
                raise AssertionError(f"{name}: inconsistent counters")
        report.append({"case": name, "input": len(rows), "output": len(expected), "native": s["vrl_native"],
                       "aborted": s["vrl_aborted"], "filtered": s["vrl_filtered"], "errors": s["vrl_errors"],
                       "canonical_output_sha256": hashlib.sha256("\n".join(expected).encode()).hexdigest()})
    return report


def compare_rules(vector, directory):
    """Reassemble the output of one independent Vector filter per rule in source order."""
    examples = sorted((DEMO / "rules").glob("*.vrl"))
    rules = {p.name: p.read_text() for p in examples}
    small = list(map(json.loads, (ROOT / "examples/auth.ndjson").read_text().splitlines()))
    rows = [dict(small[i % len(small)], id=i, seq=str(i % 11)) for i in range(12000)]
    raw = [{"id": i, "message": f"code={i % 7} service=DEMO"} for i in range(5000)]
    report = []
    for name, data, scripts, checks in [
        ("native-pack", rows, [], rules),
        ("mixed-pack", rows, [], {**rules, "sequence.vrl": 'to_int!(.seq) >= 9'}),
        ("normalized-pack", raw, [
            'd = parse_logfmt!(del(.message))\n.code = to_int!(d.code)\n.service = downcase!(d.service)'
        ], {
            "first.vrl": '.service == "demo" && .code == 1',
            "second.vrl": 'includes([1, 3, 5], .code)',
            "third.vrl": '.code != 0',
        }),
    ]:
        folder = directory / name
        folder.mkdir()
        expected = []
        for rule, condition in sorted(checks.items()):
            (folder / rule).write_text(condition)
            output = reference(vector, directory, data, scripts, condition, "UTC")
            if not output:
                raise AssertionError(f"{name}/{rule}: empty reference result")
            expected.extend((json.loads(v)["id"] + 1, rule, v) for v in output)
        expected.sort()
        matched = len({v[0] for v in expected})
        opts = ["vrl", "-r", folder, "--with-source", "--stats"]
        for script in scripts:
            opts += ["--vrl-expr", script]
        payload = lines(data)
        for jobs in (1, 4):
            got, log = run([ROOT / "bloodlog", *opts, "-j", str(jobs)], payload, directory)
            actual = [(m["source"]["row"], Path(m["rule_id"]).name, encode(m["event"])) for m in got]
            if actual != expected or any(m["source"]["record"] != m["source"]["row"] for m in got):
                raise AssertionError(f"{name} -j {jobs}: different order, source, rule or event")
            s = json.loads(log)
            counts = {k: s[k] for k in ("vrl_input", "matched", "detections", "invalid", "vrl_rules", "vrl_native")}
            if counts != dict(vrl_input=len(data), matched=matched, detections=len(expected), invalid=0,
                              vrl_rules=len(checks), vrl_native=len(data) if name == "native-pack" else 0):
                raise AssertionError(f"{name} -j {jobs}: inconsistent counters {counts}")
        report.append({"case": name, **counts,
                       "ordered_hits_sha256": hashlib.sha256(lines(expected)).hexdigest()})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vector", type=Path, help="path to an installed official Vector binary")
    args = parser.parse_args()
    vector = args.vector.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        report = compare(vector, Path(work))
        detectors = compare_rules(vector, Path(work))
    print(json.dumps({
        "reference": subprocess.check_output([vector, "--version"], text=True).strip(),
        "reference_sha256": digest(vector),
        "bloodlog_sha256": digest(ROOT / "build/bloodlog"),
        "plugin_sha256": digest(ROOT / "build/libbloodlog_vrl"),
        "threads": [1, 4], "cases": report,
        "inputs_per_run": sum(c["input"] for c in report),
        "outputs_per_run": sum(c["output"] for c in report),
        "rule_packs": detectors,
    }, indent=2))


if __name__ == "__main__":
    main()
