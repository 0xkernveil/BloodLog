# BloodLog CLI reference

```text
bloodlog [scan|count] [OPTIONS] [FILE ...]
bloodlog timeline --bucket 1m|5m|15m|1h|1d [--group-by FIELD] [--format text|json|ndjson] [FILE ...]
bloodlog query 'SELECT … FROM logs …' [OPTIONS] [FILE ...]
bloodlog vrl-check [PATH ...] [-r RULES] [--vrl-filter FILE] [--vrl-timezone TZ]
bloodlog vrl -r PATH [-r PATH ...] [OPTIONS] [FILE ...]
bloodlog sigma-check [--define NAME=VALUE] [--correlation WINDOW] PATH ...
bloodlog sigma -r PATH [--correlation WINDOW] [OPTIONS] [FILE ...]
bloodlog correlate --by FIELDS --within DURATION --first EXPR --then EXPR [OPTIONS] [FILE ...]
bloodlog correlate --by FIELDS --within DURATION --threshold N [OPTIONS] [FILE ...]
bloodlog tree [-f tree] [OPTIONS] [FILE ...]
```

Use `--help` or `--version` first. The default command is `scan`. With no paths the CLI reads stdin. Use `-` once for stdin and `--` to end options. Files are read in argument order.

## VRL transformations

Build [VRL](vrl.md) with `make vrl`. Combine `--vrl FILE` and `--vrl-expr CODE` in order. Apply `--vrl-filter FILE` or `--vrl-filter-expr CODE` after remapping. Choose a timezone with `--vrl-timezone TZ` or disable predicate optimization with `--vrl-mode runtime`.

```sh
./bloodlog count --vrl-filter-expr '.EventID == 1 && exists(.Image)' examples/processes.ndjson
./bloodlog -i raw --vrl examples/vrl/auth.vrl --select host,user,event examples/vrl/auth.log
./bloodlog vrl-check -r examples/vrl/rules
./bloodlog vrl -r examples/vrl/rules --with-source --select host,event examples/auth.ndjson
```

The `vrl` command evaluates independent read-only rules supplied with `-r`.

VRL stats include `vrl_input`, `vrl_native`, `vrl_aborted`, `vrl_filtered` and `vrl_errors`. Skipped row errors also increment `invalid`.

## Filters

```sh
./bloodlog -w 'EventID=1 and (Image endswith .exe or User ieq alex)' \
  -s timestamp,host,Image examples/processes.ndjson
printf '%s\n' '{"ip":"192.0.2.7","n":2}' | ./bloodlog -w 'ip cidr 192.0.2.0/24 and n>=2'
printf '%s\n' '{"nested":{"users":["alex"]}}' | ./bloodlog -s nested.users.0
```

- Pass one expression to `--where` or `-w`. Precedence is `not`, `and`, then `or`. Parentheses override it.
- Literal top-level names win. Dotted traversal such as `a.b.0` supports numeric array indexes.
- Quote strings containing whitespace or operators. Protect the entire expression from the shell.
- `--select` or `-s` accepts comma-separated fields and emits a flat object with null for missing keys.
- Array comparisons succeed for any matching element, including `!=`. Use `not tags=demo` to exclude a tag. Presence operators inspect the field itself.

| Operator | Meaning |
|---|---|
| `=`, `==`, `!=` | Exact scalar text. Number 1 matches string "1". Number 1.0 has a different spelling |
| `ieq` | Case-insensitive equality |
| `contains`, `icontains` | Case-sensitive or insensitive substring |
| `startswith`, `endswith` | Case-sensitive prefix or suffix |
| `~`, `matches` | Blood regex compiled before reading logs |
| `>`, `>=`, `<`, `<=` | Numeric comparison using signed or unsigned integers when possible, then floating point |
| `cidr` | IPv4 or IPv6 membership within the same address family |
| `exists`, `missing` | Presence or absence without a right operand |
| `= null`, `!= null` | Explicit null or present non-null value. Missing keys match neither. Quote "null" for text |

## Counts and intervals

```sh
./bloodlog count -w 'event=success' examples/auth.ndjson
./bloodlog --group-by host,user --top 10 examples/auth.ndjson
./bloodlog --bucket 5m --group-by host --since 2026-03-01T10:00:00Z \
  --until 2026-03-01T11:00:00Z examples/auth.ndjson
```

`count` and `--count` return `{"count":N}`. Grouping returns records such as `{"group":{"host":"lab-1"},"count":4}` in first-seen order. Missing and null keys merge. Strings are decoded. Numeric spelling and nested object field order matter.

`--top N` sorts by descending count, retaining first-seen ties. `--limit N` bounds emitted results while validating all input. Group state retains all keys up to the cap.

`--bucket 5m` adds a reserved `bucket` key at the UTC start of each occupied half-open interval aligned to the Unix epoch. Ordinary groups retain arrival order.

Use `--time FIELD` or the first available `timestamp`, `@timestamp`, `ts`, `time`, `UtcTime` or `TimeCreated`. Accepted forms include RFC 3339 offsets, ISO dates and zone-free ISO date-times interpreted as UTC, Sysmon UtcTime with a space, Unix seconds with up to nine fractional places and 13/16/19-digit integer milliseconds/microseconds/nanoseconds. Internal time is signed 64-bit nanoseconds.

`--since` includes the lower bound and `--until` excludes the upper bound. With time filters or buckets, a matching row without a valid time fails unless `--skip-invalid` is set. Check the invalid counter.

## Timeline and exact distinct counts

```sh
./bloodlog timeline --bucket 5m --where 'event=failure' --group-by host examples/auth.ndjson
./bloodlog timeline --bucket 1m --format json examples/auth.ndjson
./bloodlog query 'SELECT host, count(*), count(DISTINCT user) FROM logs GROUP BY host ORDER BY count DESC' examples/auth.ndjson
```

Timeline orders occupied UTC buckets even for out-of-order inputs. Choose `1m`, `5m`, `15m`, `1h` or `1d`. Text bars scale to the busiest interval. JSON and NDJSON include `bucket_start`, `count` and optional per-group counts. A missing time fails after filtering unless you request `--skip-invalid`.

`count_distinct` excludes missing and null values. Repeated values in different files count once per group. The defaults allow 100,000 group keys and 100,000 distinct group/value pairs with a combined 64 MiB encoded key budget per reducer or worker. Set `--max-keys` and `--max-distinct` to lower the count limits. Each projected record, group key and DISTINCT pair is capped at 8 MiB. Use `--max-buffer-bytes N` to lower the partition output and combined key budgets. Overflow fails explicitly. See [memory limits](architecture.md#memory-limits).

Grouped timelines sort groups by encoded key within each bucket. For example, one event from lab-1 produces the following JSON array.

```json
[{"bucket_start":"2026-03-01T10:00:00Z","count":1,"groups":[{"group":{"host":"lab-1"},"count":1}]}]
```

Timeline limits count buckets, while the key cap counts bucket/group combinations. SQL supports one DISTINCT field, optionally combined with count(*). JSON types remain distinct. At every depth, keys decode strings, preserve numeric spelling and array order, and sort object members by decoded name. For example, `[1.0]` and `[1.00]` count separately. Without GROUP BY an empty stream yields a single zero count.

## SELECT

```sql
SELECT * FROM logs WHERE event = 'success' LIMIT 20
SELECT timestamp, host, user FROM logs WHERE host = 'lab-1'
SELECT count(*) FROM logs WHERE EventID = 1
SELECT host, user, count(*) FROM logs GROUP BY host, user ORDER BY count DESC LIMIT 10
```

Query one virtual table named `logs`. Supply paths as CLI operands. Put projection, WHERE, grouping and LIMIT in SQL. Group fields must precede aggregates and match GROUP BY in order. ORDER BY count or count(*) requires grouped count(*). Equal counts retain first-seen order.

## Input formats

`-i` or `--input` sets one format for all files. Auto detection uses each name. Unrecognized names and stdin default to NDJSON.

| Format | Automatic selection | Contract |
|---|---|---|
| `ndjson`, `jsonl` | default | UTF-8 object per line. Blank lines ignored and final newline optional |
| `raw` | explicit only | Nonempty UTF-8 line in `message` with surrounding whitespace retained |
| `json` | .json | One object or a streamed array of objects. Pretty printing allowed |
| `csv` | .csv | Comma-separated, strict quoting, up to 4,096 columns with unique nonempty headers |
| `syslog` | .syslog or syslog | PRI, facility, severity, timestamp, host, app and message when available |
| `auditd`, `audit` | .audit, .auditd or audit.log suffix | Requires type and audit message header. Node supplies host. Raw line retained |
| `parquet` | .parquet, .pq | Seekable file required |
| `evtx` | .evtx | File required. Original decoded structure under `Event` |

Text input accepts a leading UTF-8 BOM. Supply an explicit year and zone before time analysis of traditional timestamps such as `Oct  9 10:11:12`.

```sh
printf '%s\n' '<34>Oct  9 10:11:12 edge app[237]: ready' | ./bloodlog -i syslog -s host,app,pid,message
printf '%s\n' 'node=h1 type=SYSCALL msg=audit(1710000000.017:123): pid=27 ppid=1 exe="/bin/echo"' | ./bloodlog -i auditd -s host,pid,serial,timestamp
```

### Linux auditd

```sh
./bloodlog --with-source --stats -s audit_id,pid,argv,cwd,audit_lines,audit_end examples/arm64.audit
./bloodlog count --audit-mode line examples/arm64.audit
./bloodlog tree -f tree examples/arm64.audit
```

Default `--audit-mode event` assembles records by node and audit ID. SYSCALL supplies principal fields.

- `audit_records` retains normalized records and raw data. `audit_lines` counts physical lines. `audit_start` and `source.record` identify the starting line. `source.row` is global.
- `paths` preserves PATH order. CWD supplies cwd. Encoded fields such as name, comm, exe and EXECVE arguments are decoded separately from syscall register values.
- Enriched auditd separates additional fields with byte 0x1D. Original raw text remains available.
- EXECVE reconstructs `argv` from argc and numbered fragments, up to 32,768 arguments. Missing fragments can yield null. PROCTITLE supplies a fallback.
- `audit_end` records eoe, timeout or eof. Default event-time timeout is 2s.
- `--audit-max-pending` defaults to 4,096 groups with a 64 MiB cap. Stats report audit_lines and audit_without_eoe.
- `--audit-mode line` reads individual records.

### Windows EVTX

Run `make evtx` and invoke `./bloodlog` on a regular file. Corrupt framing and CRC errors are fatal even with `--skip-invalid`.

### Parquet

VRL requires rows. Auto mode falls back to PyArrow for general queries, including DISTINCT.

- `--parquet-mode auto` can count via native metadata without a predicate.
- `--parquet-mode native` supports plain counts without time filters, signed physical INT32/INT64 comparison conjunctions and UTF-8 equality or inequality. Check logical annotations before use.
- `--parquet-mode rows` always streams PyArrow batches. Binary values use `$binary`.

Metadata counts and statistics pruning do not validate every data page. Use `make formats` and the launcher for adapter support.

## Temporal correlations

```sh
./bloodlog correlate --by user --within 1m --where 'event=failure' --threshold 3 \
  --watermark 5s --late fail --cooldown 10s --stats examples/auth.ndjson
```

Decreasing timestamps fail by default. `--watermark D` allows bounded disorder including the boundary. Choose `--late fail` or `--late drop` and cap buffered events with `--max-reorder N`. `--cooldown D` suppresses repeated threshold hits. Reordering applies only to correlation.

## Process trees

`tree` links ProcessGuid or PID by host. It accepts normalized pid, ppid, image, host, nested process fields, Sysmon 1/5, Security 4688/4689 and successful auditd execve/execveat. Syscalls 59/322 use x86-64 or absent arch. ARM64 uses 221/281 with c00000b7, 0xc00000b7, arm64 or aarch64. Use `action=exit` for normalized exits.

Each launch node uses its global row ID. Link types include root, guid, pid and orphan. PID reuse does not rewrite previous edges.

Supply one boot segment per host. Missing host values share a namespace. Filtering can remove parents. Choose a consistent time field.

NDJSON, JSON and HTML return links in arrival order. `-f tree` buffers a text outline with ? for missing parents.

## Output and diagnostics

- [BloodDB formats](blooddb.md) support document import and batch put operations. Use `--rule-id` for ad hoc correlations.
- Stats include native EVTX file and worker counts, adapter files, late rows, reorder peak and cooldown suppressions when applicable.

- NDJSON writes one record per line. JSON writes an array. HTML produces a standalone report. `--limit` still validates remaining input.
- `--with-source` wraps scan, Sigma or VRL hits with source.path, local record and global row. Row numbering precedes filtering.
- `-o PATH` publishes a completed file without overwriting existing files. A failed stdout stream may be partial.
- `--skip-invalid` skips malformed line records, invalid event times and VRL row errors. Structural failures remain fatal.
- `--stats` writes JSON to stderr with rows, matched, invalid, emitted, detections, partitions and mode-specific counters.
- Exit 0 means success, 1 means system I/O failure and 2 means invalid input, options or execution failure. Rejected Sigma files also produce exit 2.
