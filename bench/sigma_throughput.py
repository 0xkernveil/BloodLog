#!/usr/bin/env python3
"""Measure a whole rule pack on public Windows events and synthetic controls.

Each measurement launches a new process. Timings include YAML compilation,
input, matching and evidence export. Generation and hashing are outside them.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile

from evtx_reference import evtx_rows, windows_source
from evtx_throughput import DIGEST, URL, host_info
from sigma_regression import PIN, ROOT, test_cases


OTRF_URL = ("https://raw.githubusercontent.com/OTRF/Security-Datasets/"
            "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/apt29/day2/apt29_evals_day2_manual.zip")
OTRF_SHA256 = "377f8cba5db95a453a3ee8bd19f493efafc23724541482a4da99da28ee4665f9"
OTRF_ROWS = 100_000
# Reference output from edd849e on this prefix with the pinned pack and projection.
OTRF_EVIDENCE = "387815889cd63e0ef1fac65d2db5692082305903c1b63032a15321a2b9821fbd"


def digest(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encode(row):
    return json.dumps(row, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode() + b"\n"


def otrf_sample(archive, destination):
    """Stream a fixed prefix in archive order and reject duplicate record identities."""
    if digest(archive) != OTRF_SHA256:
        raise ValueError(f"expected original ZIP from {OTRF_URL}")
    identities = set()
    channels = Counter()
    codes = Counter()
    with zipfile.ZipFile(archive) as source:
        member, = source.infolist()
        with source.open(member) as stream, destination.open("xb") as out:
            for n in range(1, OTRF_ROWS + 1):
                row = json.loads(stream.readline())
                host, channel = row["Hostname"], row["Channel"]
                record, code = row["RecordNumber"], row["EventID"]
                if (not isinstance(host, str) or not host or not isinstance(channel, str) or not channel
                        or type(record) is not int or type(code) is not int or "logsource" in row):
                    raise ValueError(f"unexpected Windows schema at row {n}")
                key = (host, channel, record)
                if key in identities:
                    raise ValueError(f"duplicate Windows record at row {n}")
                identities.add(key)
                channels[channel] += 1
                codes[code] += 1
                row["logsource"] = windows_source(channel, code, row)
                out.write(encode(row))
    return {"source": OTRF_URL, "archive_sha256": OTRF_SHA256, "member": member.filename,
            "unique_host_channel_record": len(identities), "channels": dict(sorted(channels.items())),
            "event_ids": dict(sorted(codes.items()))}


def noise(i, complete=True):
    # Synthetic office telemetry with known intent. Alerts here are candidates
    # to review, not a population-wide estimate of a production false-positive rate.
    account = f"OFFICE\\user-{i % 173:03}"
    host = f"desk-{i % 111:03}"
    event_id = (4624, 4634, 1, 4688, 3, 11, 4689, 4768, 4769, 5156)[i % 10]
    service = "sysmon" if event_id in (1, 3, 11) else "security"
    category = {1: "process_creation", 4688: "process_creation", 3: "network_connection",
                11: "file_event", 4689: "process_termination"}.get(event_id)
    source = {"product": "windows", "service": service}
    if category:
        source["category"] = category
    ip = f"192.0.2.{1 + i % 229}"
    image = r"C:\Windows\System32\notepad.exe"
    parent = r"C:\Windows\explorer.exe"
    doc = f"C:\\Users\\user-{i % 173:03}\\Documents\\meeting-{i % 47}.txt"
    event = {"EventID": event_id, "EventRecordID": i + 1, "Computer": host, "host": host,
             "timestamp": 1730000000 + i // 8, "logsource": source, "User": account,
             "Channel": "Security" if service == "security" else "Microsoft-Windows-Sysmon/Operational"}
    if event_id in (1, 4688, 4689, 11):
        event.update(Image=image, ProcessId=1024 + i % 48000, ParentImage=parent)
        if event_id == 11:
            event.update(TargetFilename=doc)
        elif event_id != 4689:
            event.update(CommandLine=f'"{image}" "{doc}"', ParentCommandLine=parent,
                         OriginalFileName="NOTEPAD.EXE", IntegrityLevel="Medium",
                         Company="Microsoft Corporation")
            if complete:
                event["ParentUser"] = account
    if event_id in (3, 5156):
        event.update(Image=r"C:\Program Files\OfficeDemo\Calendar.exe", SourceIp=ip,
                     DestinationIp="198.51.100.10", DestinationPort=443, Protocol="tcp", Initiated="true")
    if event_id in (4624, 4634, 4768, 4769):
        event.update(TargetUserName=account.split("\\")[-1], TargetDomainName="OFFICE", LogonType=2,
                     IpAddress=ip, AuthenticationPackageName="Kerberos", Status="0x0",
                     TicketEncryptionType="0x12", ServiceName="krbtgt" if event_id == 4768 else "fileserver$")
    return event


def generate(sigma, work, repeats, noise_rows):
    cases = list(test_cases(sigma, "rules"))
    rows = [encode(row) for _, path, _, _ in cases for row in evtx_rows(path, 1)]
    if (len(cases), len(rows)) != (447, 477):
        raise AssertionError("different revision or missing public fixtures")
    block = b"".join(rows)
    with (work / "fixtures.ndjson").open("wb") as stream:
        for _ in range(repeats):
            stream.write(block)
    for label in ("office", "missing_parent"):
        with (work / f"{label}.ndjson").open("wb") as stream:
            for i in range(noise_rows):
                stream.write(encode(noise(i, label == "office")))
    return {"fixtures": len(rows) * repeats, "office": noise_rows, "missing_parent": noise_rows}


def measure(cmd, work, expected):
    output = work / "evidence.ndjson"
    with output.open("wb") as sink, (work / "stats").open("wb") as err:
        start = time.perf_counter()
        proc = subprocess.Popen(cmd, cwd=work, stdout=sink, stderr=err)
        _, code, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(code)
        elapsed = time.perf_counter() - start
    text = (work / "stats").read_text()
    if proc.returncode:
        raise RuntimeError(f"exit {proc.returncode}: {text[:300]}")
    stats = json.loads(text)
    with output.open("rb") as f:
        hits = Counter(json.loads(line)["rule_id"] for line in f)
    if stats["rows"] != expected or stats["invalid"] or sum(hits.values()) != stats["detections"]:
        raise AssertionError(stats)
    return ({"seconds": round(elapsed, 6), "cpu_seconds": round(usage.ru_utime + usage.ru_stime, 6),
             "rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)},
            {"matched": stats["matched"], "detections": stats["detections"], "rules_fired": len(hits),
             "ordered_evidence_sha256": digest(output)}, hits, stats)


def check_control(label, rows, hits):
    # One routine 4634 logoff per ten events is expected to be informational.
    # The second corpus deliberately withholds ParentUser from 1 / 4688.
    # Count these known false positives explicitly. Any other hit is a change.
    def at(offset):
        return len(range(offset, rows, 10))
    expected = Counter({"0badd08f-c6a3-4630-90d3-6875cca440be": at(1)})
    if label == "missing_parent":
        expected["d2b7a134-9c3e-4f8a-b56d-e0c1f8a29b47"] = at(2) + at(3)
    if hits != expected:
        raise AssertionError((label, "unexpected detections", hits - expected, "missing", expected - hits))
    return {"informational": at(1), "false_positives": sum(hits.values()) - at(1)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sigma", type=Path)
    parser.add_argument("--baseline", type=Path, help="another checkout's bloodlog launcher")
    parser.add_argument("--security", type=Path, help="also measure decoding and matching the unmodified Security EVTX")
    parser.add_argument("--otrf", type=Path,
                        help="include the first 100,000 Windows records from the pinned OTRF Day 2 ZIP")
    parser.add_argument("--repeats", type=int, default=210)
    parser.add_argument("--noise", type=int, default=100000)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    sigma = args.sigma.resolve(strict=True)
    revision = subprocess.check_output(["git", "-C", sigma, "rev-parse", "HEAD"], text=True).strip()
    if revision != PIN or min(args.repeats, args.runs, args.noise, args.threads) < 1:
        raise ValueError(f"need positive counts and SigmaHQ/sigma {PIN}")
    if subprocess.check_output(["git", "-C", sigma, "status", "--porcelain", "--", "rules", "regression_data"]):
        raise ValueError("dirty rules or regression fixtures")
    if args.security and digest(args.security) != DIGEST:
        raise ValueError(f"expected original EVTX from {URL}")
    pack = sigma / "rules"
    commands = {"indexed": [ROOT / "bloodlog", "sigma"], "linear": [ROOT / "bloodlog", "sigma", "--sigma-mode", "linear"]}
    if args.baseline:
        commands["baseline"] = [args.baseline.resolve(strict=True), "sigma"]
    report = {"host": host_info(), "platform": platform.system(), "machine": platform.machine(), "revision": PIN,
              "threads": args.threads, "rules": len(list(pack.rglob("*.yml"))), "fixture_repeats": args.repeats,
              "runs": args.runs, "seed": 719,
              "versions": {k: subprocess.check_output([v[0], "--version"], text=True).strip()
                           for k, v in commands.items()},
              "sha256": {k: digest(v[0].parent / "build/bloodlog")
                                                       for k, v in commands.items()}, "workloads": {}}
    if report["rules"] != 3163:
        raise ValueError("unexpected main rule pack size")
    rng = random.Random(report["seed"])
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        inputs = generate(sigma, work, args.repeats, args.noise)
        if args.security:
            inputs["security"] = 62031
            (work / "security.evtx").symlink_to(args.security.resolve(strict=True))
            report["native_evtx_sha256"] = digest(ROOT / "build/libbloodlog_evtx")
        if args.otrf:
            report["otrf"] = otrf_sample(args.otrf, work / "otrf.ndjson")
            inputs["otrf"] = OTRF_ROWS
        for label, rows in inputs.items():
            native = label == "security"
            data = work / ("security.evtx" if native else f"{label}.ndjson")
            result = {"rows": rows, "bytes": data.stat().st_size, "input_sha256": digest(data), "measurements": {}}
            common = ["-r", pack, "--strict-source", "--stats", "--with-source", "-s", "EventID",
                      "-j", str(args.threads), data.name]
            evidence = None
            # The old executable refuses the original EVTX's preallocated
            # empty tail. No attempt is made to time a failed scan.
            order = [k for k in commands if not native or k != "baseline"] * args.runs
            rng.shuffle(order)
            result["order"] = order
            for key in order:
                timing, actual, hits, stats = measure([*commands[key], *common], work, rows)
                if evidence is not None and actual != evidence:
                    raise AssertionError((label, key, actual, evidence))
                if label == "fixtures" and actual["detections"] != args.repeats * 851:
                    raise AssertionError("pinned public pack count changed")
                if label == "otrf" and actual["ordered_evidence_sha256"] != OTRF_EVIDENCE:
                    raise AssertionError(("OTRF ordered detections changed", actual))
                evidence = actual
                if native and (stats["native_evtx_files"] != 1 or stats["adapter_files"] != 0
                               or stats["evtx_worker_limit"] != args.threads):
                    raise AssertionError("unexpected EVTX reader")
                if label in ("office", "missing_parent"):
                    result["control_hits"] = dict(sorted(hits.items()))
                    result["control_classification"] = check_control(label, rows, hits)
                if key == "indexed":
                    result["plan"] = {k: v for k, v in stats.items() if k.startswith("sigma_")}
                result["measurements"].setdefault(key, {"samples": []})["samples"].append(timing)
                print(label, key, timing["seconds"], actual["detections"], file=sys.stderr, flush=True)
            result.update(evidence)
            for info in result["measurements"].values():
                median = statistics.median(v["seconds"] for v in info["samples"])
                cpu = statistics.median(v["cpu_seconds"] for v in info["samples"])
                info.update(median_seconds=median, rows_per_second=round(rows / median, 2), median_cpu_seconds=cpu)
            report["workloads"][label] = result
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
