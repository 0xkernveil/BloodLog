<p align="center">
  <img src="docs/assets/bloodlog-hero.jpg" alt="BloodLog — Local Streaming Log Engine, VRL, Sigma & Correlation, built in Blood" width="100%" />
</p>

<p align="center">
  <strong>Stream, remap, detect, and correlate logs locally. Zero servers. Zero ingest wait. Larger than RAM.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-dc1d34?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/version-v0.4.0%20experimental-18181b?style=flat-square" alt="v0.4.0 experimental" />
  <img src="https://img.shields.io/badge/written%20in-Blood%200.0.28-dc1d34?style=flat-square" alt="Written in Blood 0.0.28" />
  <img src="https://img.shields.io/badge/formats-NDJSON%20%7C%20EVTX%20%7C%20auditd%20%7C%20VRL%20%7C%20Sigma-18181b?style=flat-square" alt="NDJSON EVTX auditd VRL Sigma" />
</p>

---

**BloodLog** is a local streaming log analysis, detection, and correlation engine written in [**Blood**](https://github.com/anomalyco/blood).

It reads **NDJSON, JSON, OTLP JSON, CSV, raw text, Syslog, Linux auditd, Parquet, and Windows EVTX** directly from files or stdin — remaps events in-process with [**VRL**](docs/vrl.md), compiles **3,163 SigmaHQ rules** with multi-stage indexing, correlates time windows with watermarks and cooldowns, reconstructs Windows & Linux process trees, and [**diffs before/after rule runs via BloodDB**](docs/blooddb.md) — all with zero servers, zero prior database import, and constant streaming memory on files larger than RAM.

> [!NOTE]
> **Independent project:** BloodLog is an independent open-source project built in Blood (`0.0.28`, pre-alpha) and is not officially affiliated with Anomaly, SigmaHQ, or Datadog/Vector. CI targets Apple Silicon and Ubuntu 24.04 on arm64 and x86_64.

---

## Read OpenTelemetry logs and export typed rows

```sh
./bloodlog scan --input otlp --select timestamp,resource.attributes.service.name,body examples/service.otlp.json
./bloodlog export-parquet -o auth.parquet --row-group-rows 4096 examples/auth.ndjson
./bloodlog count auth.parquet
```

[OTLP JSON](docs/cli.md#otlp-json) streams one record at a time through the same analysis path as NDJSON. [Parquet export](docs/cli.md#parquet-export) runs entirely in Blood. Its first group fixes the schema. For detections, the [BloodDB sink](docs/blooddb.md#stream-detections-into-blooddb) writes atomic batches directly to an existing branch and can resume from a checkpoint.

## Inspect field types and coverage

```sh
./bloodlog profile examples/auth.ndjson
./bloodlog profile -f json --where 'event=failure' --top-values 3 examples/auth.ndjson
```

[`profile`](docs/cli.md#field-profiles) summarizes matched events in one pass after remapping and filtering. It separates missing fields from explicit nulls, preserves post-remap integer and float tokens, and ranks frequent scalar values. Choose a text table, a JSON summary or one NDJSON record per path. Check `distinct_truncated` before using a count or ranking. Field and memory limits fail explicitly.

## Timeline and exact distinct counts

```sh
./bloodlog timeline --bucket 5m --where 'event=failure' --group-by host examples/auth.ndjson
./bloodlog timeline --bucket 1m --format json examples/auth.ndjson
./bloodlog query 'SELECT host, count(*), count(DISTINCT user) FROM logs GROUP BY host ORDER BY count DESC' examples/auth.ndjson
```

Timeline orders occupied UTC buckets even for out-of-order inputs. Choose `1m`, `5m`, `15m`, `1h` or `1d`. Text bars scale to the busiest interval. JSON and NDJSON include `bucket_start`, `count` and optional per-group counts. A missing time fails after filtering unless you request `--skip-invalid`.

`count_distinct` excludes missing and null values. Repeated values in different files count once per group. The defaults allow 100,000 group keys and 100,000 distinct group/value pairs with a combined 64 MiB encoded key budget per reducer or worker. Set `--max-keys` and `--max-distinct` to lower the count limits. Each projected record, group key and DISTINCT pair is capped at 8 MiB. Use `--max-buffer-bytes N` to lower the partition output and combined key budgets. Overflow fails explicitly. See [memory limits](docs/architecture.md#memory-limits).

The [read-only MCP server](mcp/README.md) exposes eight local tools, including `bloodlog_profile`, with Python's standard library. The [offline suite example](examples/blood-suite/README.md) checks two [BloodTriage](https://github.com/0xkernveil/BloodTriage) model signals and compares rule revisions with [BloodDB](https://github.com/0xkernveil/BloodDB).

## Why BloodLog?

Detection engineering and incident triage usually mean stitching together five separate tools: `jq` or Python to reshape raw logs, Vector to test VRL, Hayabusa or Chainsaw for EVTX, DuckDB for ad-hoc counts, and custom glue scripts to verify what actually changed when you edited a Sigma rule.

**BloodLog puts the full local investigation and rule-testing loop in one deterministic engine:**

- **Stream files larger than RAM:** Process a **17 GiB** log file (71.3M events) on a 16 GiB laptop in **14.15 s** at **4.39 MiB peak RSS** — or run full in-process VRL remapping over all 71.3M lines at **16.28 MiB peak RSS**.
- **Indexed SigmaHQ engine (3,779/3,779 compiled, 474/474 EVTX tests passing):** Multi-stage logsource routing + `EventID` index + literal & trigram pruning cuts 100k-event full-pack scans by **3.7× on Apple M4** and **9.4× on Linux x86_64**, with SHA-256 identical ordered output vs linear evaluation.
- **In-process VRL remapping & read-only VRL rules:** Uses the official `vrl 0.41.0` compiler with automatic Blood-native fast-path acceleration for simple predicates and **30,093 / 30,093** zero-diff parity against Vector 0.64.0.
- **Temporal correlation & process lineage:** Sliding `event_count`, `value_count`, and `temporal_ordered` chains with `--watermark`, `--late fail|drop`, and `--cooldown`, plus host-scoped Windows (Sysmon/4688) and Linux `auditd` (x86-64 & arm64) process trees.
- **Reproducible rule diffing with [BloodDB](https://github.com/0xkernveil/BloodDB):** Run `scripts/diff-rules` over two rule revisions on the same immutable log and inspect exact added, removed, and severity-changed detections with deterministic BLAKE3 keys and exact source line provenance (`source.path`, `source.record`, `source.row`).
- **Built for both analysts and AI agents:** Ships with a drop-in [**Agent Skill (`skills/bloodlog/SKILL.md`)**](skills/bloodlog/SKILL.md), deterministic JSON/NDJSON/HTML outputs, atomic `-o` publishing, and an embeddable Blood streaming package API.

<p align="center">
  <img src="docs/assets/bloodlog-workflow.jpg" alt="BloodLog ingest, VRL remap, Sigma/correlation detect, and BloodDB diff workflow" width="100%" />
</p>

---

## Historical performance (Apple M4 & Linux x86_64)

The benchmark data predates v0.3.0. Every number below is reproduced with SHA-256 output parity checks against independent baselines. Raw JSON measurements, seeds, command lines, host specs, and unfavorable comparisons are published openly in [`bench/README.md`](bench/README.md) and [`bench/results/`](bench/results/).

<p align="center">
  <img src="docs/assets/bloodlog-benchmarks.jpg" alt="BloodLog v0.2.0 verified benchmark highlights on Apple M4 and Linux x86_64" width="100%" />
</p>

| Workload | BloodLog v0.2.0 | Context & Independent Baseline |
| :--- | :---: | :--- |
| **1M NDJSON filtered `count`** *(157 MiB, M4, `-j 4`)* | **52.1 ms** (`3,010 MiB/s`) | Beats DuckDB 2.0.1 (`62.6 ms`), Polars 2.2.0 (`66.0 ms`), jq 1.7.1 (`1,729 ms` — **33× faster**) |
| **1M NDJSON `group-by host`** *(157 MiB, M4, `-j 4`)* | **61.1 ms** (`2,568 MiB/s`) | Beats Polars (`67.5 ms`) & jq (`1,999 ms`); DuckDB wins at `41.0 ms` |
| **17 GiB NDJSON > RAM** *(71.3M rows, 16 GiB M4)* | **14.15 s** (**4.39 MiB RSS**) | `1,231 MiB/s` streaming scan; with full VRL remap: **63.97 s** at **16.28 MiB RSS** |
| **Full 3,163 SigmaHQ pack · 100k OTRF Windows events** *(WSL2 x86_64, `-j 4`)* | **0.718 s** (`auto`) | **9.44× faster** than v0.1 (`6.780 s`); `10.04M / 10.24M` rule-event pairs pruned; SHA-256 identical |
| **Full 3,163 SigmaHQ pack · 100k SigmaHQ NDJSON** *(Apple M4, `-j 4`)* | **5.20 s** (`74 MiB RSS`) | **3.70× faster** than v0.1 (`19.23 s`); exact 178,710 hits in identical order |
| **Full 3,163 SigmaHQ pack · 62,031 native Security EVTX** *(31.5 MiB, M4)* | **0.432 s** (`143.7k ev/s`) | End-to-end BinXML decode + 3,163 Sigma rules in a single pass |
| **Native Security EVTX Event ID histogram** *(62,031 records)* | **0.320 s** *(M4)* / **1.363 s** *(WSL2)* | 100% identical 36-ID histogram vs Hayabusa 4.5.2 (`0.375 s` M4 / `0.804 s` WSL2) & Chainsaw 2.18.1 (`0.885 s` M4 / `1.576 s` WSL2) |
| **Correctness parity** | **0 diffs** | **3,779/3,779** SigmaHQ rules compiled · **474/474** EVTX regression tests · **30,093/30,093** Vector 0.64.0 VRL parity |

---

## How BloodLog Compares

No single tool replaces every workflow. Here is the honest breakdown:

| Capability | **BloodLog** | **DuckDB / Polars** | **Hayabusa / Chainsaw** | **Vector** | **jq / ripgrep** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Streaming `> RAM` with ~4–16 MiB RSS | **Yes** | Spill / streaming | Yes (EVTX) | Yes (daemon) | Yes |
| Native NDJSON, CSV, Syslog, Linux `auditd` | **Yes** | NDJSON / CSV / Parquet | EVTX / JSON | Yes | Text / JSON |
| Native Windows EVTX BinXML | **Yes** *(optional Rust)* | No | **Specialized** | No | No |
| In-process VRL remap + read-only VRL rules | **Yes** *(optional Rust)* | No | No | **Native daemon** | No |
| Indexed SigmaHQ + temporal correlation windows | **Yes** | No | Sigma (Hayabusa/Chainsaw) | No | No |
| Process lineage trees (Windows + Linux `auditd`) | **Yes** | DIY SQL | No | No | No |
| Built-in versioned rule diff (`BloodDB`) | **Yes** | No | No | No | No |
| Full relational SQL / JOINs / columnar OLAP | **No** *(subset `SELECT`)* | **DuckDB / Polars win** | No | No | No |

**Pick BloodLog** when you want one local, scriptable engine for triage, VRL normalization, Sigma/correlation testing, process trees, and reproducible before/after rule diffs. **Pick DuckDB or Polars** for complex SQL joins and analytical OLAP over Parquet. **Pick Hayabusa** when you specifically want its built-in Windows forensics rule pack and timeline reports.

---

## Agent-First: Drop-In Skill for AI Agents

Point Claude Code, Codex, OpenCode, Cursor, or any Agent Skills-compatible client directly at [**`skills/bloodlog/SKILL.md`**](skills/bloodlog/SKILL.md) — it gives agents the verified command reference, `sigma-check` / `vrl-check` preflight discipline, safe `--strict-source` and `--watermark` defaults, and reproducible BloodDB rule diffing.

```sh
# Link the skill into your agent's skills directory
ln -s "$(pwd)/skills/bloodlog" ~/.agents/skills/bloodlog
```

---

## Quick Start

Requires Make, Clang 16+, Git, `curl`, and `tar` on macOS 15+ (Apple Silicon), Linux x86-64-v3, or Linux arm64. Optional EVTX and VRL modules require Rust 1.95+ and Cargo; full Parquet rows use a local Python `.venv` with PyArrow.

```sh
git clone https://github.com/0xkernveil/BloodLog.git
cd BloodLog

make bootstrap    # downloads pinned Blood 0.0.28 compiler into .local/toolchain (SHA-256 verified)
make              # builds native ./build/bloodlog
./bloodlog --version
./bloodlog count -w 'event=failure' examples/auth.ndjson   # {"count":3}
```

Build optional modules individually as needed:

```sh
make evtx         # in-process Windows EVTX BinXML decoder (Rust 1.95+)
make vrl          # in-process VRL 0.41.0 compiler & executor (Rust 1.95+)
make parquet      # full Parquet row reader (local .venv + PyArrow)
```

### 30-Second Investigation Walkthrough

```sh
# 1. Filtered scan with exact file & row provenance
./bloodlog scan --where 'event=failure and user=alex' \
  --select timestamp,host,user --with-source examples/auth.ndjson

# 2. Ad-hoc SQL summary
./bloodlog query 'SELECT host, count(*) FROM logs WHERE event = "success" GROUP BY host ORDER BY count DESC' \
  examples/auth.ndjson

# 3. Validate & run Sigma rules + export standalone HTML report
./bloodlog sigma-check examples/rules
./bloodlog sigma --strict-source -r examples/rules -s timestamp,host,Image,User \
  -f html -o build/process-report.html examples/processes.ndjson

# 4. Watermarked multi-step Sigma correlation with cooldown
./bloodlog sigma --strict-source -r examples/correlation/auth.yml -r examples/correlation/export.yml \
  --correlation examples/correlation/chain.yml --watermark 5s --late drop --stats \
  examples/correlation/late.ndjson

# 5. Reconstruct Windows & Linux auditd process trees
./bloodlog tree -f tree examples/processes.ndjson
./bloodlog tree -f tree examples/arm64.audit
```

```text
#1 "lab-1" [20] "C:\\Lab\\console.exe"
└─ #2 "lab-1" [25] "C:\\Lab\\worker.exe" (parent #1)
   └─ #4 "lab-1" [41] "C:\\Lab\\report.exe" (parent #2)
? #3 "lab-2" [25] "C:\\Lab\\report.exe" (missing PID 20)
```

### In-Process VRL Normalization & Rules

```sh
make vrl
./bloodlog vrl-check examples/vrl/auth.vrl --vrl-filter examples/vrl/failures.vrl -r examples/vrl/rules

# Remap raw text lines with VRL, then run read-only VRL detection rules
./bloodlog vrl -r examples/vrl/rules --with-source --stats \
  -i raw --vrl examples/vrl/auth.vrl examples/vrl/auth.log

# Chain VRL normalization directly into Sigma + temporal sequence correlation
./bloodlog sigma --strict-source -r examples/correlation/auth.yml \
  --correlation examples/correlation/sequence.yml \
  -i raw --vrl examples/vrl/auth.vrl examples/vrl/auth.log
```

### Diff Two Rule Revisions via [BloodDB](https://github.com/0xkernveil/BloodDB)

When a built sibling `BloodDB` binary is available (or specified via `BLOODDB_BIN`):

```sh
scripts/diff-rules sigma examples/correlation/auth.yml examples/blooddb/revised.yml \
  --strict-source -- examples/auth.ndjson
```

Both rule versions produce **6 hits** — a naive count comparison sees zero difference. `diff-rules` loads both runs into isolated branches of a temporary BloodDB using deterministic BLAKE3 keys (`bl1_…`) and pinpoints the exact delta: on record 3 one detection disappeared and another appeared, while 3 alerts changed severity level. See [docs/blooddb.md](docs/blooddb.md).

---

## Supported Formats

| Format | Reader | Notes |
| :--- | :--- | :--- |
| **NDJSON / JSONL** | Native Blood | One JSON object per line, stdin, multi-file streaming |
| **Raw text (`-i raw`)** | Native Blood | Wraps each non-empty UTF-8 line as `{"message": "..."}` (ideal for VRL) |
| **JSON** | Native Blood | Single object or streaming JSON array |
| **OTLP JSON** | Native Blood | OpenTelemetry log requests, typed attributes and nanosecond timestamps |
| **CSV** | Native Blood | Strict RFC-style quoting, multiline fields, up to 4,096 columns |
| **Syslog** | Native Blood | RFC 3164 & RFC 5424 (`PRI`, `facility`, `severity`, `host`, `app`, `pid`, `raw`) |
| **Linux `auditd`** | Native Blood | Multi-line event assembly by `(node, audit_id)` to `EOE`/timeout/EOF (`argv`, `paths`, `cwd`, `raw`, x86-64 & arm64) |
| **Parquet** | Native Blood + optional PyArrow | Native typed export, metadata counts and physical predicates, full rows via isolated `.venv` PyArrow |
| **Windows EVTX** | Optional Rust module (`evtx 0.17`) | In-process BinXML decoding, CRC verification, automatic Sigma field & `logsource` normalization |

---

## Honest Limitations (Experimental `v0.4.0`)

We publish constraints upfront so you never hit surprises:

- **Pre-alpha compiler:** Built on Blood `0.0.28`. CI targets macOS arm64 and Ubuntu 24.04 on arm64 and x86_64. Native Windows CLI builds are not supported yet.
- **No disk spill or persistent log store:** Single records are capped at `8 MiB`; groups, correlation windows, reorder buffers, and text trees enforce explicit memory caps (e.g., `64 MiB` per state budget) and fail cleanly on overflow.
- **SQL subset:** Built-in `SELECT` covers filtering, projection, `GROUP BY`, `count(*)`, `count(DISTINCT field)`, `ORDER BY count`, and `LIMIT` on a single virtual `logs` stream — no joins or arbitrary expressions.
- **Incomplete telemetry & negated Sigma rules:** `--strict-source` checks `logsource` labels, not field presence. In our synthetic negative controls, removing `ParentUser` from Sysmon 1 / Security 4688 caused a negated `fieldref` rule to emit 20,000 false positives — always verify schema completeness on partial telemetry.
- **Linux LeakSanitizer note:** Under strict ASan/LSan on Linux with `-j > 1`, LeakSanitizer reports fixed scheduler/telemetry allocations (`249 KiB` arm64 / `323 KiB` x86_64) reproduced independently in Blood `0.0.19`'s `std.tasks.par_map` without BloodLog; size stays constant across 1–128 MiB inputs, and `-j 1` reports zero leaks. See [bench/README.md](bench/README.md).
- **VRL is not an untrusted-code sandbox:** Run only trusted VRL programs and Sigma rules.

---

## Verify Everything Yourself

```sh
make verify            # native tests, check, lint, CLI and MCP integration tests
make verify-vrl        # Rust VRL crate tests + black-box VRL integration tests
make verify-evtx       # Rust EVTX crate tests + EVTX CLI tests
make verify-embed      # standalone Blood package consumer + in-process VRL client
make verify-blooddb    # real BloodDB branch/import/batch/diff integration suite
scripts/check-sanitizers.sh asan && scripts/check-sanitizers.sh ubsan
```

## Documentation Map

- [**Agent Skill (`skills/bloodlog/SKILL.md`)**](skills/bloodlog/SKILL.md) — drop-in guide & verified workflow for AI agents
- [**CLI Reference (`docs/cli.md`)**](docs/cli.md) — filters, SQL subset, formats, auditd, time windows, process tree, exit codes
- [**Sigma & Correlation (`docs/sigma.md`)**](docs/sigma.md) — modifiers, candidate indexing, Windows field mapping, watermarks & cooldowns
- [**VRL Remapping & Rules (`docs/vrl.md`)**](docs/vrl.md) — execution order, read-only rules, native predicate fast-path, runtime limits
- [**BloodDB Rule Diffing (`docs/blooddb.md`)**](docs/blooddb.md) — deterministic v1 schema, BLAKE3 keys, reproducible `diff-rules` workflow
- [**Embedding in Blood (`docs/embedding.md`)**](docs/embedding.md) — in-process streaming `Engine` package API
- [**Architecture & Memory Bounds (`docs/architecture.md`)**](docs/architecture.md) — pipeline design and exact resource limits
- [**Benchmarks & Reproduction (`bench/README.md`)**](bench/README.md) — full Apple M4 & Linux x86_64 results and scripts
- [**Multi-Stage Pipeline Example (`examples/pipeline/README.md`)**](examples/pipeline/README.md) — offline synthetic multi-stage correlation walkthrough
- [**Security Policy (`SECURITY.md`)**](SECURITY.md) · [**Contributing (`CONTRIBUTING.md`)**](CONTRIBUTING.md)

## License

MIT — see [LICENSE](LICENSE).
