# Offline Multi-Stage Pipeline Evidence Check

This example demonstrates a focused offline triage task: given an immutable export from a multi-stage log pipeline (`raw` → `normalized` → `alert`), determine which cases observed both a normalized `export` event and a matching downstream alert within a five-minute window.

```sh
# From the repository root after `make`
python3 examples/pipeline/inspect.py
./bloodlog --with-source -s case_id,stage,ts,host,rule_id examples/pipeline/evidence.ndjson
```

The [input fixture](evidence.ndjson) is 100% synthetic. Cases and hosts are interleaved while preserving timestamp order. The [inspector script](inspect.py) runs locally, invokes the BloodLog CLI without a shell, and parses JSON output only after a zero exit code.

| Observation | Outcome |
|---|---|
| `case-a` on `lab-a` | `raw` present; `normalized` on row 5 is followed by `alert` on row 9 after 2 seconds (`observed_pair`) |
| `case-b` on `lab-b` | Row 8 belongs to a different host; no matching pair in window |
| `case-c` on `lab-c` | `raw` present; no `normalized` record found |
| `case-d` on `lab-d` | 301-second gap exceeds the 300-second window |
| `case-b` on `lab-a` | Isolated alert without a corresponding `raw` record (`unpaired_evidence`) |

`stage_counts` reports record counts per stage, and `evidence_rows` lists the boundary row numbers of the correlated pair.

## Computing Stage Flags with VRL

After running `make vrl`, the trigger flag can be computed inline while streaming the snapshot:

```sh
./bloodlog correlate \
  --vrl-expr '.is_export = .stage == "normalized" && .action == "export"' \
  --first 'is_export=true' --then 'stage=alert' \
  --by case_id,host,rule_id --within 5m examples/pipeline/evidence.ndjson
```

This emits one correlated pair for `case-a` on `lab-a` (rows 5 and 9). Passing `--vrl-filter-expr '.is_export == true'` would drop alert rows prior to correlation. This example uses standalone [VRL](../../docs/vrl.md) over synthetic stage records.

## Scope & Boundaries

- BloodLog acts here as a read-only offline analyzer over immutable local snapshots for diagnostics and reporting.
- For repeated runs or multiple operations per host, include a run/operation correlation ID in the grouping key.
- Keep the input snapshot immutable across passes. For large streams, consume NDJSON line-by-line and check the exit code before finalizing results.
