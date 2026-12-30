#!/usr/bin/env python3
"""Exercise the actual BloodDB CLI on synthetic data in a disposable database."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
INPUT = "examples/auth.ndjson"
BASE = "examples/correlation/auth.yml"
CHANGED = "examples/blooddb/revised.yml"


def dump(*args, batch=False, jobs=1):
    output = "blooddb-batch" if batch else "blooddb"
    proc = subprocess.run([ROOT / "bloodlog", *args, "-j", str(jobs), "--format", output, INPUT],
                          cwd=ROOT, timeout=30, check=True, capture_output=True)
    return proc.stdout


def lines(raw):
    return [json.loads(row) for row in raw.split(b"\n") if row]


def compare_helper(binary, tmp, changed, vrl):
    scratch = tmp / "helper files"
    scratch.mkdir()

    def invoke(*args, reject=False, extra_env=None):
        proc = subprocess.run([ROOT / "scripts/diff-rules", *args], cwd=ROOT, timeout=30,
                              env={**os.environ, "BLOODDB_BIN": str(binary), "TMPDIR": str(scratch),
                                   **(extra_env or {})},
                              capture_output=True, input=b"")
        if any(scratch.iterdir()) or bool(proc.returncode) != reject:
            raise AssertionError((args, proc.returncode, proc.stderr[:300]))
        if reject:
            if proc.stdout:
                raise AssertionError("an incomplete comparison must not return a diff")
            return proc.stderr
        return json.loads(proc.stdout)

    def signature(delta):
        return {entry["id"]: (entry["change"], (entry["before"] or {}).get("doc"),
                               (entry["after"] or {}).get("doc")) for entry in delta["changes"]}

    args = ("sigma", BASE, CHANGED, "--strict-source")
    if signature(invoke(*args, "--", INPUT)) != signature(changed):
        raise AssertionError("diff-rules disagrees with import and atomic batch")
    if invoke(*args, "--where", "user=not-present", "--", INPUT)["count"]:
        raise AssertionError("no events should match")
    invoke(*args, "--", "-", reject=True)
    invoke("sigma", BASE, tmp / "absent.yml", "--", INPUT, reject=True)
    # Rotate a file deterministically between the two scans. Even a change
    # to another inode with the original size and mtime must invalidate it.
    changing = tmp / "source with spaces.ndjson"
    changing.write_bytes((ROOT / INPUT).read_bytes())
    rotate = tmp / "rotate"
    rotate.write_text("""#!/bin/sh
set -eu
if [ "$1" = import ]; then
    cp -p "$LOG" "$LOG.next"
    mv -f "$LOG.next" "$LOG"
fi
exec "$REAL_DB" "$@"
""")
    rotate.chmod(0o700)
    err = invoke(*args, "--", INPUT, changing, reject=True,
                 extra_env={"LOG": str(changing), "REAL_DB": str(binary), "BLOODDB_BIN": str(rotate)})
    if b"input changed" not in err:
        raise AssertionError("a rotated log should stop the comparison")
    if vrl:
        original = ROOT / "examples/vrl/rules"
        copied = tmp / "other checkout"
        shutil.copytree(original, copied)
        if invoke("vrl", original, copied, "--", INPUT)["count"]:
            raise AssertionError("VRL checkout directory must not change rule identities")
        (copied / "auth-failure.vrl").write_text('.event == "success"\n')
        delta = invoke("vrl", original, copied, "--", INPUT)
        records = {(item["change"], (item["after"] or item["before"])["doc"]["source"]["record"])
                   for item in delta["changes"]}
        if delta["count"] != 6 or records != {("added", 3), ("added", 5), ("added", 6),
                                              ("removed", 1), ("removed", 2), ("removed", 4)}:
            raise AssertionError("unexpected VRL diff")


def exercise(binary, tmp, vrl, sigma):
    db = tmp / "reports.bdb"

    def run(command, *args, data=b""):
        proc = subprocess.run([binary, command, db, *args], input=data, capture_output=True,
                              cwd=tmp, timeout=30)
        if proc.returncode:
            raise RuntimeError(f"{command} failed ({proc.returncode}): {proc.stderr[:300]!r}")
        return proc.stdout

    def diff(a, b):
        return json.loads(run("diff", a, b, "--values"))

    run("init")
    # Independent branches of the same empty state. A removed detection must
    # not survive merely because a previous run inserted it.
    for branch in ("before", "after", "replay", "windows", "window_copy"):
        run("branch", "create", branch)
    args = ("sigma", "--strict-source", "-r")
    before = dump(*args, BASE)
    after = dump(*args, CHANGED)
    if before != dump(*args, BASE, jobs=4) or after != dump(*args, CHANGED, jobs=4):
        raise AssertionError("parallel order changed")
    path = tmp / "before.jsonl"
    path.write_bytes(before)
    inserted = json.loads(run("import", path, "--id-field", "id", "--branch", "before"))
    if inserted["imported"] != len(lines(before)):
        raise AssertionError(inserted)
    for branch, pack, docs in [("after", CHANGED, after), ("replay", BASE, before)]:
        batch = dump(*args, pack, batch=True, jobs=4)
        if lines(batch) != [{"op": "put", "id": item["id"], "doc": item} for item in lines(docs)]:
            raise AssertionError("inconsistent batch envelope")
        replies = lines(run("batch", "--branch", branch, "--atomic", data=batch))
        if [reply["id"] for reply in replies] != [doc["id"] for doc in lines(docs)]:
            raise AssertionError("unexpected batch response")
    changed = diff("before", "after")
    expected = {"added": [3], "removed": [3], "modified": [1, 2, 4]}
    actual = {}
    for entry in changed["changes"]:
        old, new = entry["before"], entry["after"]
        record = (new or old)["doc"]["source"]["record"]
        actual.setdefault(entry["change"], []).append(record)
        if old and new:
            if old["doc"]["id"] != new["doc"]["id"] or new["doc"]["level"] != "medium":
                raise AssertionError("metadata change lost stable identity")
    if ({key: sorted(v) for key, v in actual.items()} != expected or diff("before", "replay")["count"]
            or changed["count"] != 5):
        raise AssertionError("wrong branch delta")
    compare_helper(binary, tmp, changed, vrl)
    extras = [
        (*args, BASE, "--correlation", "examples/correlation/count.yml"),
        ("correlate", "--by", "user", "--within", "5m", "--threshold", "3", "--rule-id", "demo.threshold"),
        ("correlate", "--by", "host,user", "--within", "5m", "--first", "event=failure", "--then", "event=success"),
    ]
    if vrl:
        extras.append(("vrl", "-r", "examples/vrl/rules"))
    parts = [dump(*command) for command in extras]
    payload = b"".join(parts)
    ops = b"".join(dump(*command, batch=True, jobs=4) for command in extras)
    docs = lines(payload)
    if not all(parts) or len({doc["id"] for doc in docs}) != len(docs):
        raise AssertionError("missing extra evidence or ID collision")
    path = tmp / "windows.jsonl"
    path.write_bytes(payload)
    run("import", path, "--id-field", "id", "--branch", "windows")
    run("batch", "--branch", "window_copy", "--atomic", data=ops)
    if diff("windows", "window_copy")["count"] or diff("main", "windows")["count"] != len(docs):
        raise AssertionError("batch, import or empty branch mismatch")
    def direct(branch, command, *options, reject=False, tool=binary):
        proc = subprocess.run([ROOT / "bloodlog", "export-blooddb", db, "--branch", branch,
                               *options, "--", *command], env={**os.environ, "BLOODDB_BIN": str(tool)},
                              cwd=ROOT, timeout=180, input=b"", capture_output=True)
        if bool(proc.returncode) != reject:
            raise AssertionError((proc.returncode, proc.stderr[:500]))
        return proc.stderr if reject else json.loads(proc.stdout)

    # Fail the second real transaction before publication. A changed prefix
    # must be refused even if the command and source filename are unchanged.
    for branch in ("direct", "direct_windows", "partial"):
        run("branch", "create", branch)
    guard = tmp / "interrupt"
    guard.write_text("""#!/bin/sh
if [ "$1" = batch ]; then
    if [ -e "$0.once" ]; then exit 9; fi
    touch "$0.once"
fi
exec "$REAL_BLOODDB" "$@"
""".replace('"$REAL_BLOODDB"', shlex.quote(str(binary))))
    guard.chmod(0o700)
    checkpoint = tmp / "progress.json"
    options = ("--checkpoint", checkpoint, "--batch-size", "2")
    command = (*args, BASE, INPUT)
    direct("direct", command, *options, reject=True, tool=guard)
    if json.loads(checkpoint.read_text())["rows"] != 2 or diff("main", "direct")["count"] != 2:
        raise AssertionError("incorrect transaction boundary")
    resumed = direct("direct", command, *options)
    if resumed["resumed"] != 2 or resumed["batches"] != 2 or diff("before", "direct")["count"]:
        raise AssertionError("resume diverged from JSONL import")
    if direct("direct", command, *options)["batches"]:
        raise AssertionError("completed checkpoint replayed operations")
    direct("direct", (*args, CHANGED, INPUT), *options, reject=True)
    direct("direct", command, "--batch-size", "0", reject=True)
    for extra in extras:
        direct("direct_windows", (*extra, INPUT), "--batch-size", "2")
    if diff("windows", "direct_windows")["count"]:
        raise AssertionError("direct windows diverged from batch and import")
    fixture = tmp / "changing.ndjson"
    fixture.write_bytes((ROOT / INPUT).read_bytes())
    changed_command = (*args, BASE, fixture)
    progress = ("--checkpoint", tmp / "changed.json")
    direct("partial", changed_command, *progress)
    fixture.write_bytes(fixture.read_bytes().replace(b"alex", b"toby"))
    if b"prefix differs" not in direct("partial", changed_command, *progress, reject=True):
        raise AssertionError("changed evidence accepted")
    run("batch", "--branch", "partial", "--atomic", data=ops)
    if b"changed BloodDB head" not in direct("partial", changed_command, *progress, reject=True):
        raise AssertionError("concurrent branch edit accepted")
    pack = {}
    if sigma is not None:
        from sigma_regression import PIN, test_cases
        root = sigma.resolve(strict=True)
        if subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip() != PIN:
            raise ValueError(f"requires SigmaHQ/sigma {PIN}")
        files = [f for _, f, _, _ in test_cases(root, "rules")]
        for branch, fmt, jobs in [("pack", "blooddb", 1), ("pack_batch", "blooddb-batch", 4)]:
            run("branch", "create", branch)
            proc = subprocess.run([ROOT / "bloodlog", "sigma", "-r", root / "rules", "--strict-source",
                                   "--stats", "-f", fmt, "-j", str(jobs), "--", *files],
                                  cwd=tmp, capture_output=True, check=True, timeout=180)
            stats = json.loads(proc.stderr)
            if (stats["rows"], stats["detections"], stats["native_evtx_files"], stats["invalid"]) != (477, 851, 447, 0):
                raise AssertionError(stats)
            if jobs == 1:
                path = tmp / "full.jsonl"
                path.write_bytes(proc.stdout)
                run("import", path, "--id-field", "id", "--branch", branch)
            else:
                run("batch", "--branch", branch, "--atomic", data=proc.stdout)
        if diff("pack", "pack_batch")["count"] or diff("main", "pack")["count"] != 851:
            raise AssertionError("different results or non-unique event identities")
        run("branch", "create", "pack_direct")
        direct("pack_direct", ("sigma", "-r", root / "rules", "--strict-source", "--", *files),
               "--batch-size", "100")
        if diff("pack", "pack_direct")["count"]:
            raise AssertionError("direct Sigma export diverged")
        pack["sigma"] = {"revision": PIN, "files": len(files), "rows": stats["rows"],
                         "unique_documents": 851, "direct_diff": 0, "import_batch_diff": 0}
    integrity = json.loads(run("verify"))
    if not integrity["ok"]:
        raise AssertionError(integrity)
    return {"blooddb": subprocess.check_output([binary, "--version"], text=True).strip(),
            "bloodlog": subprocess.check_output([ROOT / "bloodlog", "--version"], text=True).strip(),
            "events": len((ROOT / INPUT).read_bytes().splitlines()),
            "before": len(lines(before)), "after": len(lines(after)), "replay_diff": 0,
            "changes_by_record": expected, "other_documents": dict(Counter(d["type"] for d in docs)),
            "import_batch_diff": 0, "verified": True, "diff_helper_checked": True, "rotation_rejected": True,
            "direct_diff": 0, "resumed": resumed["resumed"], "format": integrity["format"], **pack}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--blooddb", type=Path, default=ROOT.parent / "blooddb/build/blooddb")
    parser.add_argument("--vrl", action="store_true", help="include read-only VRL rules (make vrl)")
    parser.add_argument("--sigma", type=Path, help="also load every full detection on the pinned EVTX corpus")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        result = exercise(options.blooddb.resolve(strict=True), Path(work), options.vrl, options.sigma)
    print(json.dumps(result, indent=2))
