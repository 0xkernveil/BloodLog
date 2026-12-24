#!/usr/bin/env python3
"""Replay a synthetic, offline BloodTriage -> BloodLog -> BloodDB investigation."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TRIAGE = Path(os.environ.get("BLOOD_TRIAGE", ROOT.parent / "BloodTriage/build/blood-triage")).resolve()
CLI = ROOT / "bloodlog"
RULES = HERE / "rules"
EXTERNAL = "6b793690-d925-4512-82e5-2d665ba2af6a"


def run(*args, data=b""):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True, timeout=30).stdout


def verify(work):
    shutil.copytree(HERE / "model", work / "model")
    header = b'{"x":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'.ljust(56)
    (work / "model/model.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + b"\0")
    reports = b"".join(run(TRIAGE, "model", flag, "--", "model").rstrip() + b"\n"
                       for flag in ("--ndjson", "--bom"))
    (work / "reports.ndjson").write_bytes(reports)
    detected = run(CLI, "sigma", "-r", RULES, data=reports)
    linear = run(CLI, "sigma", "-r", RULES, "--sigma-mode", "linear", data=reports)
    hits = [json.loads(line) for line in detected.splitlines()]
    if detected != linear or [h["level"] for h in hits] != ["medium", "high"]:
        raise RuntimeError("Unexpected Sigma results or auto/linear disagreement")
    # The scanner reports static evidence without event times. Record collection
    # time separately so no model metadata is interpreted as an execution time.
    observed = b"".join((json.dumps(dict(hit, collected_at="2026-01-10T12:03:00Z"))+"\n").encode()
                        for hit in hits)
    buckets = json.loads(run(CLI, "timeline", "--bucket", "5m", "--time", "collected_at",
                             "--group-by", "level", "-f", "json", data=observed))
    if buckets != [{"bucket_start": "2026-01-10T12:00:00Z", "count": 2, "groups": [
            {"group": {"level": level}, "count": 1} for level in ("high", "medium")]}]:
        raise RuntimeError("Unexpected collection timeline")

    def diff(before):
        return json.loads(run(ROOT / "scripts/diff-rules", "sigma", before, RULES, "--", "reports.ndjson"))

    delta = diff(RULES / "custom-loader.yml")
    if (delta["count"] != 1 or delta["changes"][0]["change"] != "added"
            or delta["changes"][0]["after"]["doc"]["rule_id"] != EXTERNAL or diff(RULES)["count"]):
        raise RuntimeError("Unexpected BloodDB change or nonempty replay")
    print(json.dumps({"timeline": buckets, "added": EXTERNAL, "replay_diff": 0}))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        os.chdir(temp)
        verify(Path(temp))
