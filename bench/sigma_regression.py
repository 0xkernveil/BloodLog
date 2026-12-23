#!/usr/bin/env python3
"""Compare BloodLog with the per-rule EVTX expectations published by SigmaHQ.

Run real files through the launcher. No events, hostnames or command lines go
into the report. A positive fixture is not a false-positive or coverage test.
"""
from __future__ import annotations

import argparse
from collections import Counter
import concurrent.futures
import json
from pathlib import Path
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
PIN = "7e5653f48a85fd2e12f79f2ead7451776e49dce0"
REMAP = """code = to_string!(del(.EventID))
.EventID = to_int!(code)
.vrl_test_ok = is_integer(.EventID) && .logsource.product == "windows"
"""
PREDICATE = ".vrl_test_ok == true"


def read_yaml(path):
    return yaml.load(path.read_text(encoding="utf-8-sig"),
                     Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))


def local_path(root, value):
    path = (root / value).resolve(strict=True)
    if not path.is_relative_to(root / "regression_data") or not path.is_file():
        raise ValueError(f"invalid regression path {value!r}")
    return path


def test_cases(root, folder):
    for rule in sorted((root / folder).rglob("*.yml")):
        if "regression_tests_path:" not in rule.read_text(encoding="utf-8-sig"):
            continue
        spec = read_yaml(rule)
        if not spec.get("regression_tests_path"):
            continue
        info = read_yaml(local_path(root, spec["regression_tests_path"]))
        rule_id = spec["id"]
        if rule_id not in {r["id"] for r in info["rule_metadata"]}:
            raise ValueError(f"wrong rule id in metadata for {rule_id}")
        for test in info["regression_tests_info"]:
            if test["type"] != "evtx":
                continue
            path = local_path(root, test["path"])
            if path.stem != rule_id or path.suffix != ".evtx":
                raise ValueError(f"fixture ID mismatch for {rule_id}")
            yield rule, path, rule_id, test.get("match_count")


def run_case(case, strict):
    rule, path, rule_id, expected = case
    cmd = [ROOT / "bloodlog", "sigma", "-j", "1", "--stats", "--with-source", "-r", rule, "-s", "EventID"]
    if strict:
        cmd.append("--strict-source")
    proc = subprocess.run([*cmd, "--", path], capture_output=True, timeout=30)
    info = {"id": rule_id, "expected": expected}
    if proc.returncode:
        return {**info, "reason": f"exit_{proc.returncode}"}
    output = [json.loads(line) for line in proc.stdout.splitlines()]
    stats = json.loads(proc.stderr)
    info.update(rows=stats["rows"], hits=len(output), records=[hit["source"]["record"] for hit in output],
                verified=sum(hit["source_verified"] for hit in output))
    if any(hit["rule_id"] != rule_id for hit in output):
        info["reason"] = "rule_id"
    elif any(hit["source"]["path"] != str(path) or hit["source"]["row"] != hit["source"]["record"]
             or not 1 <= hit["source"]["record"] <= stats["rows"] for hit in output):
        info["reason"] = "unexpected_position"
    elif stats["invalid"] or stats["adapter_files"] or stats.get("native_evtx_files") != 1 or stats["detections"] != len(output):
        info["reason"] = "decoder_or_counts"
    elif expected is not None and len(output) != expected:
        info["reason"] = "count_mismatch"
    elif expected is None and not output:
        info["reason"] = "no_hit"
    elif strict and info["verified"] != len(output):
        info["reason"] = "unverified"
    return info


def parent_user_controls(root):
    """Isolate one field on two synthetic event types, keeping the rule unchanged."""
    rule_id = "d2b7a134-9c3e-4f8a-b56d-e0c1f8a29b47"
    variants = {"same": {"ParentUser": "demo"}, "absent": {}, "null": {"ParentUser": None},
                "empty": {"ParentUser": ""}, "dash": {"ParentUser": "-"}, "different": {"ParentUser": "other"}}
    rows = []
    for event_id, service in ((1, "sysmon"), (4688, "security")):
        for label, attributes in variants.items():
            rows.append({"EventID": event_id, "case": label, "User": "demo", "Image": r"C:\Windows\notepad.exe",
                         "logsource": {"category": "process_creation", "product": "windows", "service": service},
                         **attributes})
    payload = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    expected = [(i, row["EventID"], row["case"]) for i, row in enumerate(rows, 1)
                if row["case"] in ("absent", "different")]
    for mode in ("linear", "auto"):
        proc = subprocess.run([ROOT / "bloodlog", "sigma", "-r", root / "rules", "--strict-source",
                               "--sigma-mode", mode, "--with-source", "--stats", "-s", "EventID,case"],
                              input=payload, capture_output=True, check=True, timeout=90)
        stats = json.loads(proc.stderr)
        matched = [(h["source"]["record"], h["event"]["EventID"], h["event"]["case"])
                   for h in map(json.loads, proc.stdout.splitlines()) if h["rule_id"] == rule_id]
        if matched != expected or stats["invalid"] or stats["rows"] != len(rows):
            raise AssertionError((mode, matched, stats))
    return {"rule_id": rule_id, "inputs": len(rows), "event_ids": [1, 4688],
            "matched_per_type": ["absent", "different"], "excluded_per_type": ["same", "null", "empty", "dash"]}


def verify_whole_pack(root, cases, results, replay):
    """Compare every fixture's own rule with its individual CLI run."""
    targets = {str(path): rule_id for _, path, rule_id, _ in cases}
    if len(targets) != len(cases):
        raise ValueError("the pack check requires one target rule per fixture")
    args = [ROOT / "bloodlog", "sigma", "-r", root / "rules", "--strict-source",
            "--with-source", "--select", "EventID", "-j", "4", "--stats"]
    run = subprocess.run([*args, "--", *targets], capture_output=True, timeout=300)
    if run.returncode:
        raise SystemExit(f"whole-pack run failed with exit {run.returncode}")
    stats = json.loads(run.stderr)
    hits = Counter()
    positions = {path: [] for path in targets}
    offsets = {}
    offset = 0
    for path, result in zip(targets, results, strict=True):
        offsets[path] = offset
        offset += result["rows"]
    extra = 0
    for line in run.stdout.splitlines():
        event = json.loads(line)
        path = event["source"]["path"]
        if not event["source_verified"] or path not in targets:
            raise ValueError("unverified source or unknown file in whole-pack output")
        if event["source"]["row"] != offsets[path] + event["source"]["record"]:
            raise ValueError("source row disagrees with cumulative file offsets")
        if event["rule_id"] == targets[path]:
            hits[path] += 1
            positions[path].append(event["source"]["record"])
        else:
            extra += 1
    if (stats["rows"] != sum(r["rows"] for r in results)
            or stats["adapter_files"] or stats.get("native_evtx_files") != len(cases) or stats["invalid"]
            or stats["detections"] != sum(hits.values()) + extra):
        raise ValueError("whole-pack reader counters disagree with individual fixtures")
    disagreements = [rule_id for (_, path, rule_id, _), result in zip(cases, results)
                     if hits[str(path)] != result["hits"]]
    moved = [rule_id for (_, path, rule_id, _), result in zip(cases, results)
             if positions[str(path)] != result["records"]]
    report = {"files": len(targets), "rows": stats["rows"], "expected_rule_hits": sum(hits.values()),
              "other_rule_hits": extra, "different_counts": disagreements, "different_records": moved,
              "parent_user_controls": parent_user_controls(root)}
    if replay:
        # Reconstruct the event code from text, then require a typed integer
        # and a Windows source on every record. Compare the full ordered match
        # stream, including non-target rules, without storing any raw logs.
        mapped = subprocess.run([*args, "--vrl-expr", REMAP, "--vrl-filter-expr", PREDICATE, "--", *targets],
                                capture_output=True, timeout=300)
        if mapped.returncode:
            raise SystemExit(f"VRL replay failed with exit {mapped.returncode}")
        counters = json.loads(mapped.stderr)
        if (counters["vrl_input"] != stats["rows"] or counters["invalid"]
                or counters["vrl_aborted"] or counters["vrl_filtered"]
                or counters["vrl_errors"] or counters["adapter_files"] or counters.get("native_evtx_files") != len(cases)):
            raise ValueError("VRL replay did not process every fixture record")
        # EventID in EVTX can be text or numeric, so normalize that one
        # projected scalar for the comparison and require the new type.
        expected = list(map(json.loads, run.stdout.splitlines()))
        actual = list(map(json.loads, mapped.stdout.splitlines()))
        for item in expected:
            item["event"]["EventID"] = int(item["event"]["EventID"])
        if any(type(r["event"]["EventID"]) is not int for r in actual) or expected != actual:
            raise ValueError("ordered Sigma results changed after VRL")
        report["vrl_replay"] = {"program": REMAP, "predicate": PREDICATE, "input": counters["vrl_input"],
                                "identical_ordered_hits": len(actual), "errors": counters["vrl_errors"]}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="clone of SigmaHQ/sigma")
    parser.add_argument("--folder", choices=["rules", "rules-emerging-threats", "rules-threat-hunting"], default="rules")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 9))
    parser.add_argument("--permissive", action="store_true", help="allow missing source labels")
    parser.add_argument("--whole-pack", action="store_true",
                        help="also load all main rules together and compare counts per file and rule")
    parser.add_argument("--vrl-replay", action="store_true",
                        help="also compare ordered Sigma matches after VRL normalization (implies --whole-pack)")
    args = parser.parse_args()
    args.whole_pack = args.whole_pack or args.vrl_replay
    if args.whole_pack and (args.permissive or args.folder != "rules"):
        parser.error("--whole-pack requires the main rules folder and strict routing")
    root = args.checkout.resolve(strict=True)
    rev = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    if rev != PIN:
        raise SystemExit(f"expected SigmaHQ/sigma revision {PIN}")
    if subprocess.check_output(["git", "-C", root, "status", "--porcelain", "--",
                                args.folder, "regression_data"]):
        raise SystemExit("fixture checkout contains uncommitted changes")
    # Two additional rules require an environment-specific domain-controller
    # list. Use a reserved dummy value only for the static compiler exercise.
    static_vars = {"known_cdcs": "demo.invalid"} if args.folder == "rules-emerging-threats" else {}
    variables = [item for k, v in static_vars.items() for item in ("--define", f"{k}={v}")]
    static = subprocess.run([ROOT / "bloodlog", "sigma-check", *variables, root / args.folder],
                            capture_output=True, timeout=90)
    compile_stats = json.loads(static.stderr)
    cases = list(test_cases(root, args.folder))
    if not cases:
        raise SystemExit("no EVTX test cases found")
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda c: run_case(c, not args.permissive), cases))
    failures = [r for r in results if "reason" in r]
    specified = sum(r["expected"] is not None for r in results)
    report = {
        "repository": "https://github.com/SigmaHQ/sigma", "revision": rev, "folder": args.folder,
        "static": compile_stats, "static_bindings": static_vars, "strict_source": not args.permissive,
        "evtx": {"cases": len(results), "unique_rules": len({r["id"] for r in results}),
                 "expected_exact_count": specified, "expected_at_least_one": len(results) - specified,
                 "passed": len(results) - len(failures), "failed": len(failures),
                 "records": sum(r.get("rows", 0) for r in results),
                 "hits": sum(r.get("hits", 0) for r in results),
                 "source_verified_hits": sum(r.get("verified", 0) for r in results)},
        "failures": failures,
    }
    if args.whole_pack and not failures and not static.returncode:
        report["whole_pack"] = verify_whole_pack(root, cases, results, args.vrl_replay)
    print(json.dumps(report, indent=2))
    pack = report.get("whole_pack", {})
    return int(bool(failures or static.returncode or pack.get("different_counts") or pack.get("different_records")))


if __name__ == "__main__":
    sys.exit(main())
