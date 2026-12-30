---
name: bloodlog
description: Use BloodLog through its CLI for local streaming log analysis across NDJSON, JSON, OTLP JSON, CSV, raw text, Syslog, Linux auditd, Parquet and Windows EVTX — including typed field profiles, UTC timeline histograms, exact distinct counts, read-only MCP, in-process VRL remapping/rules, indexed Sigma detection, temporal correlation windows, process trees, and versioned before/after rule diffing with BloodDB.
---

# BloodLog

Stream, normalize, detect and correlate local event logs without a server or prior database import. Runs on files larger than RAM with bounded memory, deterministic ordering, and verifiable source row provenance.

**v0.4.0 experimental** · CI targets macOS arm64 and Ubuntu 24.04 arm64 and x86_64 with pre-alpha Blood 0.0.28. In a checkout, run `make bootstrap && make` once (plus `make evtx` and `make vrl` if you need Windows EVTX or VRL), then `./bloodlog --help`. The [checked workflow](examples/agent_workflow.sh) uses only synthetic fixtures from the checkout.

## Inspect fields before writing filters

```sh
./bloodlog profile --max-depth 2 examples/auth.ndjson
./bloodlog profile -f json --where 'event=failure' --top-values 3 --stats examples/auth.ndjson
```

Use [`profile`](../../docs/cli.md#field-profiles) for presence, missing keys, explicit nulls, observed JSON types and frequent scalars after remapping and filtering. Text is the default. JSON returns a summary object and NDJSON emits one row per sorted path. Arrays are leaves. Check `distinct_truncated` on each field. When true, the distinct count is a lower bound and the ranking covers only retained values. Top values can contain sensitive data.

## OTLP input and streaming exports

```sh
./bloodlog scan -i otlp -s timestamp,resource.attributes.service.name,body examples/service.otlp.json
./bloodlog export-parquet -o events.parquet --row-group-rows 4096 examples/auth.ndjson
```

Use [OTLP JSON](../../docs/cli.md#otlp-json) for log requests with resource and scope metadata preceding their child arrays. Inspect field types before [Parquet export](../../docs/cli.md#parquet-export). The first group fixes the schema. Select stable fields and use a new file.

For authorized database writes, use [export-blooddb](../../docs/blooddb.md#stream-detections-into-blooddb) with an intended branch and dedicated checkpoint. A failure may leave earlier batches committed. Replay the same command against the same snapshot to resume.

## Timeline and exact distinct counts

```sh
./bloodlog timeline --bucket 5m --where 'event=failure' --group-by host examples/auth.ndjson
./bloodlog timeline --bucket 1m --format json examples/auth.ndjson
./bloodlog query 'SELECT host, count(*), count(DISTINCT user) FROM logs GROUP BY host ORDER BY count DESC' examples/auth.ndjson
```

Timeline orders occupied UTC buckets even for out-of-order inputs. Choose `1m`, `5m`, `15m`, `1h` or `1d`. Text bars scale to the busiest interval. JSON and NDJSON include `bucket_start`, `count` and optional per-group counts. A missing time fails after filtering unless you request `--skip-invalid`.

`count_distinct` excludes missing and null values. Repeated values in different files count once per group. The defaults allow 100,000 group keys and 100,000 distinct group/value pairs with a combined 64 MiB encoded key budget per reducer or worker. Set `--max-keys` and `--max-distinct` to lower these limits. Overflow fails explicitly.

The [read-only MCP server](../../mcp/README.md) exposes eight local tools, including `bloodlog_profile`, with Python's standard library. The [offline suite example](../../examples/blood-suite/README.md) checks two [BloodTriage](https://github.com/0xkernveil/BloodTriage) model signals and compares rule revisions with [BloodDB](https://github.com/0xkernveil/BloodDB).

## Before touching logs

- **Always invoke `./bloodlog` (or its absolute path).** The wrapper resolves `build/bloodlog` and optional local `libbloodlog_evtx` / `libbloodlog_vrl` libraries relative to the checkout, even from another working directory.
- **Protect sensitive data.** Never pass secrets in `--vrl-expr` or `--define` (CLI args leak to shell history and process lists). Use `--select` before exporting HTML or JSON reports.
- **Check rules before scanning huge logs.** Run `bloodlog sigma-check` or `bloodlog vrl-check` first so syntax or contract errors fail fast before reading gigabytes of telemetry.
- **Keep `--strict-source` on for Sigma.** Without it, rules whose `logsource` fields are absent on an event can still match with `source_verified: false`. Remember that missing fields can still trigger negated Sigma selections — verify schema completeness when investigating unexpected volume.
- **Always check exit codes.** Stdout streams immediately, so partial output may appear before a late error. For atomic file output, use `-o PATH` (writes a temp file, syncs, refuses to overwrite existing files).
- **Respect time-order rules.** `correlate`, `sigma --correlation`, and `tree` expect non-decreasing timestamps. Use `--watermark SPAN` (e.g. `5s`) for bounded out-of-order streams; default `--late fail` prevents silent data loss (opt into `--late drop` explicitly and inspect `late` in `--stats`).

## Golden safe-agent workflow

Run from the repository root after `make` (add `make vrl` for the VRL steps).

### 1. Validate rules & inspect telemetry with source provenance

```sh
./bloodlog sigma-check examples/rules
./bloodlog scan --where 'event=failure and user=alex' \
  --select timestamp,host,user --with-source --stats examples/auth.ndjson
```

### 2. Run Sigma detection + temporal correlation

```sh
# Indexed Sigma detection with strict logsource verification
./bloodlog sigma --strict-source -r examples/rules --with-source \
  -s timestamp,host,Image,User --stats examples/processes.ndjson

# Multi-step temporal sequence with watermark & cooldown
./bloodlog sigma --strict-source -r examples/correlation/auth.yml \
  -r examples/correlation/export.yml \
  --correlation examples/correlation/chain.yml \
  --watermark 5s --late drop --stats examples/correlation/late.ndjson
```

### 3. Reconstruct process lineage (Windows & Linux auditd)

```sh
./bloodlog tree -f tree examples/processes.ndjson
./bloodlog tree -f tree examples/arm64.audit
```

### 4. Normalize raw logs with in-process VRL & run read-only VRL rules

```sh
./bloodlog vrl-check examples/vrl/auth.vrl --vrl-filter examples/vrl/failures.vrl -r examples/vrl/rules
./bloodlog vrl -r examples/vrl/rules --with-source --stats \
  -i raw --vrl examples/vrl/auth.vrl examples/vrl/auth.log
```

### 5. Diff two rule revisions reproducibly with BloodDB

```sh
# Compares rule set A vs B over identical immutable log files using a temporary BloodDB
scripts/diff-rules sigma examples/correlation/auth.yml examples/blooddb/revised.yml \
  --strict-source -- examples/auth.ndjson
```

## Command reference

```text
bloodlog [scan|count] [OPTIONS] [FILE ...]
bloodlog timeline --bucket 1m|5m|15m|1h|1d [--group-by FIELD] [--format text|json|ndjson] [FILE ...]
bloodlog profile [--format text|json|ndjson] [OPTIONS] [FILE ...]
bloodlog query 'SELECT ... FROM logs ...' [OPTIONS] [FILE ...]
bloodlog vrl-check [PATH ...] [-r RULES] [--vrl-filter FILE] [--vrl-timezone TZ]
bloodlog vrl -r PATH [-r PATH ...] [OPTIONS] [FILE ...]
bloodlog sigma-check [--define NAME=VALUE] [--correlation WINDOW] PATH ...
bloodlog sigma -r PATH [--correlation WINDOW] [--strict-source] [OPTIONS] [FILE ...]
bloodlog correlate --by FIELDS --within DURATION --first EXPR --then EXPR [OPTIONS] [FILE ...]
bloodlog correlate --by FIELDS --within DURATION --threshold N [--where EXPR] [OPTIONS] [FILE ...]
bloodlog tree [-f tree|ndjson|json|html] [OPTIONS] [FILE ...]
```

### Key options

| Flag | Purpose |
|---|---|
| `-i, --input TYPE` | `auto`, `ndjson`, `json`, `csv`, `raw`, `syslog`, `auditd`, `parquet`, `evtx` |
| `-w, --where EXPR` | Filter (`=`, `!=`, `ieq`, `contains`, `icontains`, `startswith`, `endswith`, `~`, `>`, `>=`, `<`, `<=`, `cidr`, `exists`, `missing`, `not`, `and`, `or`) |
| `-s, --select FIELDS` | Comma-separated projection (supports nested paths `a.b.0`) |
| `--group-by FIELDS` | Count by keys in first-seen order (`--top N` sorts descending) |
| `--bucket DURATION` | Fixed UTC time buckets (`1m`, `5m`, `1h`, ...) |
| `--max-depth` / `--max-fields` | Profile object depth (default 4) and path cap (default 1,024). Excess fields fail the query |
| `--max-distinct` / `--max-value-bytes` / `--top-values` | Profile defaults to 1,000 retained scalars per field, 256 bytes per value and 5 displayed values |
| `--time / --since / --until` | Explicit timestamp field and `[since, until)` filter |
| `--vrl / --vrl-expr` | Ordered in-process VRL remap stages (`--vrl-filter` / `--vrl-filter-expr` for predicate) |
| `-r, --rule PATH` | Sigma YAML or VRL rule file/directory (repeatable) |
| `--sigma-mode auto\|linear` | `auto` uses logsource, EventID, literal & trigram indexes; `linear` disables indexes |
| `--watermark / --late / --cooldown` | Bounded out-of-order windowing (`fail` or `drop`) and threshold suppression |
| `-j, --threads N` | Up to `N` ordered partitions per batch (`1..32`, default `4`) |
| `-f, --format TYPE` | `ndjson`, `json`, `text` (timeline and profile), `html`, `tree`, `blooddb`, `blooddb-batch` |
| `-o, --output PATH` | Atomic create-only file output (never overwrites) |
| `--with-source` | Emit `source: {path, record, row}` provenance |
| `--skip-invalid` | Skip malformed lines / VRL row errors and report counts |
| `--stats` | Emit JSON execution counters to stderr |

### Exit codes

- `0`: Success.
- `1`: System I/O error.
- `2`: Invalid CLI arguments, rejected rules/VRL compilation errors, decode/CRC errors, limit overflow, or time-order violation.

See [docs/cli.md](../../docs/cli.md), [docs/sigma.md](../../docs/sigma.md), [docs/vrl.md](../../docs/vrl.md), [docs/blooddb.md](../../docs/blooddb.md), and [docs/architecture.md](../../docs/architecture.md) for complete contracts and memory budgets.
