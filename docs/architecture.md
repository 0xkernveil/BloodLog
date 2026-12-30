# Engine architecture

Reading, independent batch processing and ordered reduction overlap without loading or sorting the whole input.

```text
INPUT                   BLOOD WORKERS                      ORDERED REDUCER
NDJSON / raw ───┐
Syslog / auditd ├───►   split at record boundaries ──┐
JSON/CSV/OTLP ──┤          decode → JSON tape        │
                │          VRL remap → VRL filter   ├──►  counts / groups
EVTX / Arrow ───┘          predicate → projection    │     temporal windows
                          Sigma / VRL → rule hits ───┘     process instances
Parquet metadata / native column filters ─────────────────► count
                                                               │
                                               NDJSON · JSON · HTML · Parquet · BloodDB
```

## Planning and readers

The optional [VRL module](vrl.md) runs remaps and predicates before [collect_row](../src/engine.blood). Rows that survive use the same path as unmodified input.

The `vrl -r` command evaluates independent read-only rules after `--where`. Workers own their scratch space.

The [entry point](../src/main.blood) compiles the plan before opening logs. Reader selection is per file unless the input format is explicit.

[Text readers](../src/stream.blood) target 1 MiB batches and retain incomplete records. JSON and CSV framing uses `std.json.Framer` and `csv.StreamReader`. Workers reuse `std.json.Doc`.

The [OTLP reader](../src/otlp_stream.blood) frames individual records and contexts. [AnyValue normalization](../src/otlp.blood) emits bounded JSON batches into the existing workers. The [Parquet writer](../src/parquet_export.blood) runs in partition order on projected rows. It drains each group into the atomic output file and writes a single footer at EOF. [The direct sink](../scripts/export_blooddb.py) runs outside the native process and uses pipe backpressure and guarded BloodDB transactions.

[Native Parquet](../src/parquet.blood) uses read-only mmap, `parquet.read_metadata_slice` and `parquet.filter_sum_slice`. The general adapter runs the local isolated Python interpreter with `-I` and streams rows.

The [EVTX loader](../src/evtx.blood) loads a local Rust module, checks framing and CRCs and sends decoded records to the common pipeline.

EVTX decodes on the reader at `-j 1`. More workers may decode chunks concurrently with ordered delivery and backpressure.

The [auditd assembler](../src/audit_event.blood) groups interleaved physical records before workers see events. Pending state ends at each file boundary.

## Parallel execution

The [executor](../src/engine.blood) partitions at record boundaries. `std.tasks.par_map` preserves contiguous range order. Small batches and `-j 1` run directly. The reducer assigns global row offsets before filtering and owns output and cross-batch state.

[Sigma workers](../src/sigma_fields.blood) cache frequently used fields. Source, EventID and literal indexes prune candidates before full evaluation. Compare with `--sigma-mode linear` when testing changes.

[Temporal windows](../src/correlation.blood) expire old observations and remove inactive keys. Thresholds, sequences and distinct-value windows share the ordered reducer.

The [reorder heap](../src/reorder.blood) breaks event-time ties by row. EOF drains buffered observations. Sliding `value_count` retains occurrences so expiry can remove a value when its last observation leaves.

The [package API](embedding.md) shares reduction and matching with the CLI. Timeline sorts only occupied bucket/group keys. SQL DISTINCT combines partition-local pairs with a global set before incrementing per-group totals. Duplicate pairs across files count once.

The [field profiler](../src/profile.blood) visits matched objects on the existing JSON tape. It resolves duplicate keys before visiting children, counts arrays as leaves and preserves post-remap numeric tokens (a VRL remap reserializes events before profiling, while read-only predicates preserve input spellings). Each partition and the reducer keep the lexically smallest N eligible scalar tokens per path in an ordered map with a cached eviction cutoff. A globally retained token must be among the first N in every partition containing it. Merging their counts therefore preserves its complete frequency, including after eviction elsewhere. The [writer](../src/profile_output.blood) sorts field indices at EOF and ranks one field at a time with at most K extra values.

## Memory limits

| Resource | Limit or behavior |
|---|---|
| Text record or JSON object | 8 MiB. CSV checks both input and decoded size |
| Partitions | `-j 1..32`, default 4. EVTX also bounds parallel decoding |
| Groups, timeline keys, live processes and active window keys | `--max-keys` defaults to 100,000, maximum 10,000,000 |
| Event output | 8 MiB per projected record. Projected data per partition is capped at 8 MiB plus one byte for a final newline. Unprojected event buffers allow 64 MiB per partition |
| Parquet export | Workers yield after one group of matches or 1 MiB of staged rows, whichever comes first. The last row may cross this byte threshold. `--max-buffer-bytes` lowers the threshold and strictly caps each emitted row and each output group, including newlines |
| Group and DISTINCT keys | 8 MiB per key or group/value pair, 64 MiB combined encoded keys per partition and reducer. `--max-distinct` defaults to 100,000 pairs, maximum 10,000,000. Process and window state have separate budgets |
| Profile fields | `--max-depth` defaults to 4, maximum 16. `--max-fields` defaults to 1,024, maximum 16,384. Each escaped path is capped at 8 MiB |
| Profile values per field | `--max-distinct` defaults to 1,000, maximum 100,000. `--max-value-bytes` defaults to 256, maximum 65,536. `--top-values` defaults to 5, maximum 100 |
| Reorder heap | `--max-reorder` defaults to 100,000, maximum 1,000,000 and 64 MiB |
| Audit events | `--audit-max-pending` defaults to 4,096, maximum 100,000 and 64 MiB |
| Window observations | `--max-pending` defaults to 1,000,000, maximum 10,000,000 |
| Text tree | 1,000,000 emitted nodes or 64 MiB of labels. Use NDJSON for streaming |
| Rules | 4 MiB per YAML file. Compiled rules stay resident |
| VRL | 4 MiB per program, 8 MiB per serialized result, 64 MiB output buffer |
| Sigma hits | Up to 262,144 retained hits per partition. `--limit` also constrains output |
| Decoders | EVTX targets 1 MiB or one record up to 8 MiB. Arrow memory belongs to its separate process |

`--max-buffer-bytes N` (1 to 67,108,864) lowers the event buffer limit per partition and the combined key limit separately for each partition and the reducer. Encoding checks escaped strings, separators, numeric tokens and closing delimiters against the available space. The CLI can stream multiple partitions. MCP uses a single worker, sets both budgets to 2 MiB and separately caps the complete response from the scanner at 2 MiB.

Profile state has the same 64 MiB ceiling per partition and reducer, lowered by `--max-buffer-bytes`. It charges each escaped path and its field slot plus each encoded scalar and its key/count slot. On distinct overflow the field reserves its longest eligible encoded token length for every retained slot, including when that token was discarded. This conservative charge grows monotonically and gives the same budget decision across worker counts. Temporary duplicate-key indexes are bounded by the current record, depth and field cap.

Field and byte budget overflow fail the query. A profile instead flags omitted distinct or oversized values with `distinct_truncated` and reports the retained count as a lower bound. Group and SQL DISTINCT budgets measure encoded payloads. Allocator overhead, indexes, parallel copies, output buffers and sort space also contribute to RSS.

## Export

[BloodDB output](blooddb.md) serializes versioned documents or `put` operations.

The [writer](../src/output.blood) flushes at 64 KiB or on completion. Use `--select` to reduce output volume. A single record can exceed the flush threshold.

With `-o` the CLI syncs and closes a temporary file before publishing without replacement. Failed queries abort the temporary file. Streaming stdout can contain a prefix on error.
