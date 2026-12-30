# BloodLog CLI reference

```text
bloodlog [scan|count] [OPTIONS] [FILE ...]
bloodlog timeline --bucket 1m|5m|15m|1h|1d [--group-by FIELD] [--format text|json|ndjson] [FILE ...]
bloodlog profile [--format text|json|ndjson] [OPTIONS] [FILE ...]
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
- Array comparisons succeed for any matching element, including `!=`. Use `not tags=demo` to exclude a tag. Presence and null tests inspect the field itself, including empty arrays.

| Operator | Meaning |
|---|---|
| `=`, `==`, `!=` | Exact scalar text. Number 1 matches string "1". Number 1.0 has a different spelling |
| `ieq` | Case-insensitive equality |
| `contains`, `icontains` | Case-sensitive or insensitive substring |
| `startswith`, `endswith` | Case-sensitive prefix or suffix |
| `~`, `matches` | Blood regex compiled before reading logs |
| `>`, `>=`, `<`, `<=` | Exact ordering for integer pairs of any length. Fractions and exponents use floating point |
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

## Field profiles

```sh
./bloodlog profile --where 'event=failure' examples/auth.ndjson
./bloodlog profile -f json --max-depth 2 --top-values 3 --stats examples/auth.ndjson
printf '%s\n' '{"http":{"status":200}}' '{"http":{"status":null}}' '{}' | ./bloodlog profile -f ndjson
```

`profile` reads each input once and summarizes matched events across files. It runs after VRL remaps, the VRL predicate, `--where` and the time range. All input readers work, including Parquet through the rows adapter. Use `--skip-invalid` for recoverable row errors. Check `rows_profiled`, `invalid` and `field_count` in `--stats` on stderr.

The default text table shows presence percentages, type counts, nulls, distinct counts and frequent values. JSON returns one object with `events`, `field_count`, `fields_truncated` and a sorted `fields` array. NDJSON emits the same field objects one per line at EOF. With no matches JSON has zero events and an empty array, and NDJSON emits nothing.

For the example above, the `http.status` row is

```json
{"field":"http.status","present":2,"missing":1,"null":1,"types":{"int":1,"null":1},"distinct_count":1,"distinct_truncated":false,"oversized_values":0,"top_values":[{"value":200,"count":1}]}
```

- Each field contributes at most once per event. Duplicate keys use the last occurrence. `present` includes explicit nulls. `missing` is `events - present`.
- Top-level keys have depth 1. Objects count at their own paths and expose children down to the depth limit. Arrays are terminal. In report paths a literal dot becomes `\.` and a backslash becomes `\\`, so a literal key `http.status` remains distinct from the nested path. This escaping applies only to profile output.
- `types` lists observed counts for `string`, `int`, `float`, `bool`, `array`, `object` and `null`. Decimal points and exponents indicate floats. Scalar keys use decoded strings re-encoded as JSON, booleans and post-remap JSON number tokens. Thus `"1"`, `1`, `1.0` and `1e0` remain distinct unless a VRL remap reserializes numbers before profiling (read-only VRL predicates preserve original tokens). Nulls and containers never enter the value counts.

| Option | Default | Range | Behavior |
|---|---:|---:|---|
| `--max-depth` | 4 | 1–16 | Deepest included field |
| `--max-fields` | 1,024 | 1–16,384 | Fail if a new path would exceed this count |
| `--max-distinct` | 1,000 | 1–100,000 | Retained scalar values per field |
| `--max-value-bytes` | 256 | 1–65,536 | Skip larger scalars, measuring decoded string UTF-8 bytes or literal token bytes |
| `--top-values` | 5 | 1–100 | Rank by descending count, then lexical JSON token order |

If values exceed the distinct cap, the lexically smallest eligible tokens are retained. Their frequencies stay exact. `oversized_values` counts skipped occurrences. Either omission sets `distinct_truncated: true` (a `+` in text). In that case `distinct_count` is a lower bound and `top_values` ranks the retained tokens only. Merely filling the last slot leaves the count exact.

Exceeding `--max-fields` or the [profile byte budget](architecture.md#memory-limits) exits 2, even with `--skip-invalid`. Successful reports always have `fields_truncated: false`. Use `-o PATH` for create-only file output.

## SELECT

```sql
SELECT * FROM logs WHERE event = 'success' LIMIT 20
SELECT timestamp, host, user FROM logs WHERE host = 'lab-1'
SELECT count(*) FROM logs WHERE EventID = 1
SELECT host, user, count(*) FROM logs GROUP BY host, user ORDER BY count DESC LIMIT 10
```

Query one virtual table named `logs`. Supply paths as CLI operands. Put projection, WHERE, grouping and LIMIT in SQL. Group fields must precede aggregates and match GROUP BY in order. ORDER BY count or count(*) requires grouped count(*). Equal counts retain first-seen order.

## Input formats

`-i` or `--input` sets one format for all files. Auto detection uses the filename and checks for a leading OTLP request in JSON and line inputs. Unrecognized names and stdin otherwise default to NDJSON.

| Format | Automatic selection | Contract |
|---|---|---|
| `ndjson`, `jsonl` | default | UTF-8 object per line. Blank lines ignored and final newline optional |
| `raw` | explicit only | Nonempty UTF-8 line in `message` with surrounding whitespace retained |
| `json` | .json | One object or a streamed array of objects. Pretty printing allowed |
| `otlp` | .otlp, .otlp.json or a sole `resourceLogs` array | OTLP JSON log export requests |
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

### OTLP JSON

```sh
./bloodlog scan --format otlp examples/service.otlp.json
./bloodlog query 'SELECT count(DISTINCT traceId) FROM logs' examples/service.otlp.json
./bloodlog timeline --bucket 1m --group-by severityText examples/service.otlp.json
```

Use `-i otlp` or its alias `--format otlp` for one or more JSON export requests. Use `-i otlp -f json` to choose JSON output. Automatic recognition checks that the first object contains only the literal key `resourceLogs` with an array value. An additional field such as `event` keeps the input in its ordinary JSON or NDJSON reader. The probe waits for the closing brace or the 8 MiB event limit. Use `-i otlp` to stream records before the first request closes, or for escaped keys, extra metadata and long preambles. Use `-i json` or `-i ndjson` to inspect the original envelope.

Each entry in `resourceLogs[].scopeLogs[].logRecords[]` yields one event. Place `resource` before `scopeLogs` and `scope` before `logRecords` when present. Late context is rejected because earlier records may already have been emitted. Empty arrays are valid. Source positions count records across envelopes within each file.

- Read resource and scope metadata through `resource.attributes.service.name`, `scope.name`, `scope.version` and `scope.attributes`. Literal dotted keys in an attribute map take precedence over nested traversal.
- `attributes` and `body` decode recursive AnyValue objects into JSON scalars, arrays and objects. Integers retain signed 64-bit precision, byte values keep their base64 text and nonfinite doubles keep their string spelling.
- `severityNumber`, `severityText`, `flags`, `traceId` and `spanId` retain their names. IDs use lowercase hex. Both Unix nanosecond fields become integers and retain nanosecond units when selected with `--time`. The derived UTC `timestamp` uses nonzero `timeUnixNano` first, then nonzero `observedTimeUnixNano`. No event time is invented if both are missing or zero.
- Each framed value and normalized record is limited to 8 MiB. Resource and scope contexts each allow 1 MiB after normalization. AnyValue nesting allows 32 levels and each attribute list allows 16,384 unique keys. `--skip-invalid` skips record-level semantic errors. Broken framing and invalid context stop the stream. This reader accepts JSON files and pipes only, without an OTLP network listener.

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

### Parquet export

```sh
./bloodlog export-parquet --select host,user,event --row-group-rows 1024 -o auth.parquet examples/auth.ndjson
./bloodlog count --parquet-mode native -w 'event=failure' auth.parquet
```

Use scan filters, projection, VRL and limits with a new output file. The native writer infers sorted, nullable top-level columns from the first group using the profile type classifier. Strings, signed 64-bit integers, doubles and booleans use physical typed columns. Mixed, nested, all-null and wider integer columns use JSON logical values. For those columns, parse non-null text as JSON when reading it back. Missing and explicit null both become Parquet null.

Groups close at 4,096 rows by default (`--row-group-rows 1..8192`) or 8 MiB plus one newline of buffered row data, whichever comes first. `--max-buffer-bytes` can lower that limit. The export accepts at most 256 columns with names of 1–256 bytes and 65,536 column chunks across groups. These are separate bounds on input, typed buffers and footer growth, not a process RSS limit. The writer emits uncompressed PLAIN pages with CRCs.

Empty results, duplicate columns, new fields after the first group and incompatible changes to typed columns fail without publishing a partial file. Project expected columns explicitly when fields are sparse. Use a fresh destination for each run.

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

- NDJSON writes one record per line. JSON writes an array for event and grouped results and a summary object for `profile`. HTML produces a standalone report where supported. `--limit` still validates remaining input.
- `--with-source` wraps scan, Sigma or VRL hits with source.path, local record and global row. Row numbering precedes filtering.
- `-o PATH` publishes a completed file without overwriting existing files. A failed stdout stream may be partial.
- `--skip-invalid` skips malformed line records, invalid event times and VRL row errors. Structural failures remain fatal.
- `--stats` writes JSON to stderr with rows, matched, invalid, emitted, detections, partitions and mode-specific counters.
- Exit 0 means success, 1 means system I/O failure and 2 means invalid input, options or execution failure. Rejected Sigma files also produce exit 2.
