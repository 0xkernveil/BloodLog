#!/bin/sh
# A disposable, checked BloodLog agent workflow. Run from any directory after `make`.
set -eu
root=$(CDPATH='' cd "$(dirname "$0")/../../.." && pwd)
b="$root/bloodlog"
test -x "$b" || { echo 'Run make in the BloodLog checkout first.' >&2; exit 1; }
scratch=$(mktemp -d "${TMPDIR:-/tmp}/bloodlog-agent.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
trap 'exit 1' HUP INT TERM

# 1. Validate Sigma rules before scanning logs.
"$b" sigma-check "$root/examples/rules" >/dev/null
"$b" sigma-check --correlation "$root/examples/correlation/sequence.yml" "$root/examples/correlation/auth.yml" >/dev/null

# 2. Filtered count and SQL summary on synthetic auth logs.
"$b" count -w 'event=failure' "$root/examples/auth.ndjson" > "$scratch/count.json"
"$b" query 'SELECT host, count(*) FROM logs WHERE event = "success" GROUP BY host ORDER BY count DESC' \
  "$root/examples/auth.ndjson" > "$scratch/sql.ndjson"

# 3. Indexed Sigma detection with source provenance and atomic HTML report output.
"$b" sigma --strict-source -r "$root/examples/rules" --with-source \
  -s timestamp,host,Image,User -f json -o "$scratch/sigma.json" "$root/examples/processes.ndjson"
"$b" sigma --strict-source -r "$root/examples/rules" -f html \
  -o "$scratch/report.html" "$root/examples/processes.ndjson"

# 4. Temporal correlation with watermark and cooldown.
"$b" sigma --strict-source -r "$root/examples/correlation/auth.yml" \
  -r "$root/examples/correlation/export.yml" \
  --correlation "$root/examples/correlation/chain.yml" \
  --watermark 5s --late drop -f json -o "$scratch/chain.json" \
  "$root/examples/correlation/late.ndjson"

# 5. Process lineage reconstruction for Windows NDJSON and Linux auditd.
"$b" tree -f tree "$root/examples/processes.ndjson" > "$scratch/win-tree.txt"
"$b" tree -f tree "$root/examples/arm64.audit" > "$scratch/linux-tree.txt"

python3 - "$scratch" <<'PY'
import json, pathlib, sys
s = pathlib.Path(sys.argv[1])
assert json.loads((s / "count.json").read_bytes()) == {"count": 3}
hits = json.loads((s / "sigma.json").read_bytes())
assert len(hits) == 1 and hits[0]["source"]["record"] == 4 and hits[0]["event"]["User"] == "alex"
chain = json.loads((s / "chain.json").read_bytes())
assert len(chain) == 1 and chain[0]["rows"] == [1, 2, 5]
assert (s / "report.html").read_text().lower().startswith("<!doctype html>")
assert "console.exe" in (s / "win-tree.txt").read_text()
assert "[28]" in (s / "linux-tree.txt").read_text()
PY

echo 'PASS: sigma-check, scan/SQL, indexed Sigma, watermarked correlation, HTML report, and Windows/Linux process trees'
