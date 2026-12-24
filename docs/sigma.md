# Sigma and temporal correlations

BloodLog compiles a subset of [Sigma Rules](https://sigmahq.io/sigma-specification/) locally. Check rule compatibility separately from detection quality.

## Validate rules before use

```sh
./bloodlog sigma-check examples/rules
./bloodlog sigma-check --correlation examples/correlation/count.yml examples/correlation/auth.yml
./bloodlog sigma -r examples/rules --strict-source --with-source \
  -s timestamp,host,User,Image --stats examples/processes.ndjson
```

Repeat `-r` or `--rule` for multiple paths. Directory walks include sorted .yml and .yaml descendants and skip links.

Ordinary `sigma-check` emits per-file rejection objects on stdout and files, compiled_rules and rejected_files totals on stderr. A rejected file fails the check. Run `sigma` separately for runtime results.

## Matching

Supply title, logsource and detection.condition. Set a stable id or name and level for downstream consumers. Hits include the event and source_verified. Request positions with `--with-source`.

1. Global filters and time bounds restrict events before Sigma.
2. Source product, service and category must agree where present. Missing metadata may yield `source_verified:false`. Use `--strict-source` to require it. An empty logsource imposes no source requirements.
3. Fields in a mapping are conjunctive. Lists of mappings are alternatives. Lists of values are alternatives unless modified by `all`.
4. Conditions support named selections, not, and, or, parentheses and selectors like `1 of them`, `all of them` and `1 of filter_*`.
5. `matched` counts events once, `detections` counts hits and `emitted` records output after limits.

### Candidate selection

`--sigma-mode auto` groups source profiles and uses EventID and required literal indexes. An optional condition cannot safely exclude a rule. Full predicates decide the surviving candidates.

Use `--sigma-mode linear` as a reference for ordinary scans. Mode selection does not apply to `--correlation`.

Inspect `sigma_profiles`, `sigma_eventid_rules`, `sigma_literal_rules`, `sigma_candidates` and `sigma_pruned` with `--stats`.

### Modifiers

Strings default to case-insensitive comparison. Supported constructs include escaped wildcards * and ?, contains, startswith, endswith, all, cased, re with i/m/s, windash, exists, neq, gt, gte, lt, lte, cidr and scalar fieldref.

- Null means explicit JSON null. Check absence with `exists: false`.
- `base64|contains` and `base64offset|contains` use literal text. Apply wide or utf16le before encoding when appropriate.
- Use one `%name%` placeholder with expand and bind the literal via `--define name=VALUE`.
- Combinations are restricted. External processing pipelines and legacy timeframe expressions require separate handling. Check compiler diagnostics.

## Windows fields

EVTX preserves the original Event tree, exposes EventData and promotes EventID, EventRecordID, Channel, Computer, host and timestamp.

| Source | Normalization examples |
|---|---|
| Security 4688 | NewProcessName → Image, ParentProcessName → ParentImage, ProcessId → ParentProcessId, SubjectUserName → User. Tree uses NewProcessId |
| Sysmon 1 and 5 | process_creation and process_termination |
| Sysmon 12–14 | Specific operation and registry_event categories can coexist |
| PowerShell Operational 4103 and 4104 | ps_module and ps_script |
| Windows Defender | Space-free aliases such as New Value → NewValue |
| WMI Activity | UserData children including Operation |

See the [decoder](../evtx/src/) for remaining mappings. Inspect a representative event before relying on aliases.

## Temporal windows

```sh
./bloodlog correlate --where 'event=failure' --by host,user --threshold 3 \
  --within 10s examples/auth.ndjson
./bloodlog correlate --by host,user --first 'event=failure' --then 'event=success' \
  --within 5m examples/auth.ndjson

./bloodlog sigma --strict-source -r examples/correlation/auth.yml \
  --correlation examples/correlation/count.yml examples/auth.ndjson
./bloodlog sigma --strict-source -r examples/correlation/auth.yml \
  --correlation examples/correlation/sequence.yml examples/auth.ndjson
```

Matching observations normally require nondecreasing times. Missing or null group fields increment `unkeyed`.

```sh
./bloodlog correlate --where 'event=failure' --by user --threshold 3 \
  --within 1m --watermark 5s --late drop --cooldown 10s --stats examples/auth.ndjson
./bloodlog sigma-check --correlation examples/correlation/distinct.yml examples/correlation/auth.yml
./bloodlog sigma-check --correlation examples/correlation/chain.yml \
  examples/correlation/auth.yml examples/correlation/export.yml
```

`--watermark 5s` admits times down to the maximum seen minus five seconds. Older observations fail unless `--late drop` is explicit. Check late counts. Equal timestamps use source row order, and first_row and last_row keep their original positions.

`--max-reorder` defaults to 100,000 observations plus a 64 MiB limit. Inspect reorder_peak. Window observations and keys have separate max-pending and max-keys limits. Late-drop policy never bypasses memory limits.

`--threshold N` fires at each qualifying event. Sequence mode pairs `--first` and `--then` within the inclusive span. Durations support ms, s, m, h and d.

`--cooldown 10s` suppresses repeat threshold hits per key for ten seconds after emission. Suppression does not slide the deadline. Check suppressed separately from output limits.

A separate `--correlation` document implements a subset of [Sigma Correlation Rules](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html). Use group-by, timespan in seconds through days, and base rules referenced by ID or name.

- [event_count](../examples/correlation/count.yml) accepts gt or gte.
- [value_count](../examples/correlation/distinct.yml) counts distinct values of condition.field within each sliding group. Repeated values remain active until their final occurrence expires. Use gt or gte and optionally cooldown.
- temporal_ordered accepts 2 to 256 distinct rules and retains ordered evidence rows and source verification.
- Results include group, first_row, last_row, count, start, end, elapsed_ns and source verification where applicable. Aliases and generate:true are unsupported.
- Recover evidence by replaying the same input with `scan --with-source`.

## External validation

Historical [SigmaHQ rules](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules) compiled in 3,163 files. Only 447 had corresponding strict-source EVTX tests in the main directory. All 447 passed, plus 27 additional cases. See [method and limits](../bench/README.md).
