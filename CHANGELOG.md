# Changelog

## v0.4.0 (experimental)

- Pinned Blood 0.0.28 and its packages. Bootstrap checks the archive and extracted compiler on macOS arm64, Linux arm64 and Linux x86-64.
- Added [native Parquet export](docs/cli.md#parquet-export) using the same JSON type classification as field profiles, with sorted nullable columns and bounded row groups.
- Added streaming [OTLP JSON input](docs/cli.md#otlp-json) with typed AnyValue decoding and nanosecond event time. The read-only MCP server also accepts OTLP and pinned Sigma correlation files.
- Added [direct BloodDB export](docs/blooddb.md#stream-detections-into-blooddb) with guarded atomic batches, stable document IDs and replay-verified checkpoints.

## v0.3.0 (experimental)

- Updated the compiler and dependencies to Blood 0.0.22. Bootstrap verifies the SHA-256 of both the downloaded archive and the compiler before use, including cached installations.
- Added [UTC timelines](docs/cli.md) with chronological buckets, optional grouping, text histograms and JSON output.
- Added exact SQL `count(DISTINCT field)` across files and partitions. Group and DISTINCT keys retain numeric spelling at every nesting level, decode strings and sort object members by decoded name.
- Added a [read-only MCP server](mcp/README.md) with seven stdio tools, a required evidence root and a 2 MiB report limit. Unsupported versions negotiate `2025-11-25`.
- Enforced byte budgets during projection and key construction. Each projected record, group key and group/value pair is limited to 8 MiB. The [memory limits](docs/architecture.md#memory-limits) describe partition buffers, shared key budgets and overflow errors.
- Added an [offline BloodTriage, BloodLog and BloodDB example](examples/blood-suite/README.md) and CI for macOS arm64, Linux x86-64 and Linux arm64. The Linux x86-64 job also checks PyArrow, VRL, EVTX and embedding.

## v0.2.0 (experimental)

- Published the first tagged release using Blood 0.0.19. Added an in-process EVTX decoder with ordered parallel reads, integrity checks and bounded workers.
- Exposed a typed Blood package for streaming analysis and a separate example consumer.
- Added versioned BloodDB import and batch exports and a rule comparison tool that checks for input changes.
- Expanded validation with Windows event fixtures, Sigma routing comparisons, Vector parity and Linux and macOS measurements.

## v0.1.0 (development series)

The original development builds reported `0.1.0-dev`. This series had no separate release tag.

- Implemented streaming scans, filters, projections, grouped counts and a SELECT subset. Added NDJSON, JSON, CSV, Syslog and auditd readers and optional file adapters.
- Added Sigma matching, process trees, correlation windows, source positions and HTML reports.
- Introduced VRL remaps, predicates and rule packs, event-time reordering and audit event assembly.
