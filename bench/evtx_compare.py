#!/usr/bin/env python3
"""Compare event-ID histograms on a pinned, public seven-record EVTX."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
URL = ("https://raw.githubusercontent.com/omerbenamram/pyevtx-rs/"
       "b9ab502b596caad46f888a034299903c7acf4810/samples/Security_short_selected.evtx")
DIGEST = "50c87926d2dfed9776906ffbcc77e61577940910a71fb1c1871860a4e2213456"
EXPECTED = Counter({5152: 2, 4611: 1, 4776: 1, 4625: 1, 5157: 1, 4673: 1})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chainsaw", type=Path)
    parser.add_argument("--hayabusa", type=Path)
    parser.add_argument("--sample", type=Path, help="already downloaded copy of the exact fixture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        sample = Path(work) / "sample.evtx"
        if args.sample:
            data = args.sample.read_bytes()
        else:
            with urllib.request.urlopen(URL, timeout=30) as f:
                data = f.read(70000)
        if hashlib.sha256(data).hexdigest() != DIGEST:
            raise SystemExit("fixture hash mismatch")
        sample.write_bytes(data)
        rows = subprocess.check_output([ROOT / "bloodlog", "scan", "--select", "EventID", sample])
        counts = {"bloodlog": Counter(json.loads(line)["EventID"] for line in rows.splitlines())}
        if args.chainsaw:
            rows = subprocess.check_output([args.chainsaw.resolve(), "search", "--jsonl", "-q",
                                            "-t", "Event.System.EventID: >0", sample], cwd=work)
            counts["chainsaw"] = Counter(json.loads(line)["Event"]["System"]["EventID"]
                                         for line in rows.splitlines())
        if args.hayabusa:
            metrics = Path(work) / "events.csv"
            subprocess.run([args.hayabusa.resolve(), "eid-metrics", "--threads", "4", "-q",
                            "-Q", "-K", "-V", "-f", sample, "-o", metrics], cwd=work,
                           stdout=subprocess.DEVNULL, check=True)
            with metrics.open(encoding="utf-8-sig") as f:
                counts["hayabusa"] = Counter({int(row["ID"]): int(row["Total"])
                                              for row in csv.DictReader(f)})
        for name, result in counts.items():
            if result != EXPECTED:
                raise SystemExit(f"{name} disagrees with expected histogram: {result}")
        print(json.dumps({"sample_sha256": DIGEST, "records": 7, "tools": list(counts),
                          "event_id_histogram": EXPECTED}, indent=2))


if __name__ == "__main__":
    main()
