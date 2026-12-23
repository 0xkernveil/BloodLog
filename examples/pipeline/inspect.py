#!/usr/bin/env python3
"""Read-only example over a synthetic, interleaved multi-stage evidence stream.

This example intentionally models one expected export per (case, host, rule)
and correlates normalized records against downstream alerts within a 5-minute window.
"""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CLI = HERE.parents[1] / "bloodlog"
KEYS = "case_id,host,rule_id"


def records(path, *args):
    response = subprocess.run([CLI, *args, "--format", "json", "--", path],
                              stdout=subprocess.PIPE, check=True)
    return json.loads(response.stdout)


def key(group):
    return tuple(group[k] for k in KEYS.split(","))


def inspect(path):
    counts = records(path, "scan", "--group-by", f"{KEYS},stage")
    evidence = {}
    for entry in counts:
        group = entry["group"]
        evidence.setdefault(key(group), {})[group["stage"]] = entry["count"]
    links = records(path, "correlate", "--by", KEYS, "--within", "5m",
                    "--first", "stage=normalized and action=export", "--then", "stage=alert")
    by_key = {key(pair["group"]): pair for pair in links}
    for identity, stages in evidence.items():
        link = by_key.get(identity)
        if not stages.get("raw"):
            status = "unpaired_evidence"
        elif not stages.get("normalized"):
            status = "no_normalized_record"
        elif not link:
            status = "no_matching_pair_in_window"
        else:
            status = "observed_pair"
        yield {**dict(zip(KEYS.split(","), identity)), "stage_counts": stages,
               "observation": status,
               "evidence_rows": [link["first_row"], link["last_row"]] if link else []}


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "evidence.ndjson"
    for observation in inspect(path):
        print(json.dumps(observation, ensure_ascii=False))
