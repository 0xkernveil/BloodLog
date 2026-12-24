# BloodLog measurements

Historical measurements from 23 December 2026. These numbers predate v0.3.0. Apple M4, 10 cores, 16 GiB RAM, macOS 26.6.2 arm64, Blood 0.0.19, Python 3.14.5 and Rust 1.100.1. Mac Sigma and EVTX builds edd849e and 553ea02 predate the worker change in dbfa19e. JSON results preserve binary hashes. Audit traces came from isolated Ubuntu 24.04 arm64. Results depend on input, query, storage, cache and load. Tables use decimal commas.

## Linux x86_64 on WSL2

Ubuntu 24.04.5, 6.18.58.1-microsoft-standard-WSL2, Core i5-12400, four logical processors, 7.8 GiB guest RAM. Inputs and binaries on Linux storage. Blood 0.0.19, Clang 18.1.3, Rust 1.97.1 and Python 3.12.3. Compared edd849e with 95652b2 including the EVTX worker cap.

### Full SigmaHQ pack on PC

Medians of three runs per mode with -j 4. [All 42 runs](results/sigma-throughput-linux-x86_64.json) include loading 3,163 rules and emitting hits. JSON records auto as indexed, run order, CPU time, peak RSS and hashes of inputs, binaries and ordered output.

| Input | Rows | 0.1 s | 0.2 linear s | 0.2 auto s | Hits |
|---|---:|---:|---:|---:|---:|
| OTRF unique events | 100,000 | 6,780 | 6,828 | 0,718 | 29 |
| 477 SigmaHQ events × 210 | 100,170 | 36,555 | 36,820 | 11,497 | 178,710 |
| Synthetic activity | 100,000 | 6,761 | 6,904 | 2,187 | 10,000 |
| Without ParentUser | 100,000 | 7,192 | 7,000 | 2,189 | 30,000 |
| Original Security EVTX including decode | 62,031 | CRC error | 2,413 | 0,997 | 3,658 |

Successful modes produced identical output SHA-256 per input.

### Windows events without block repetition

The [OTRF APT29 Day 2](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/apt29/day2) control checks the ZIP digest and reads the first 100,000 JSON lines in order. Duplicate host/channel/record triples fail. Four hosts, five channels and 38 event IDs include 99,352 Sysmon records, dominated by IDs 12 and 13. Other workloads may differ.

EventID is already numeric. The script adds routing metadata and projects EventID with source positions.

After preparing the baseline in [Reproduce the comparison](#reproduce-the-comparison), add the OTRF control as follows.

```sh
curl -fsSL https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/apt29/day2/apt29_evals_day2_manual.zip \
  -o .local/v02/day2.zip
.venv/bin/python bench/sigma_throughput.py .local/sigma --baseline "$old/bloodlog" \
  --security .local/v02/security_big_sample.evtx --otrf .local/v02/day2.zip --runs 3 --threads 4
```

### Windows Security histogram on WSL2

[Five runs per tool](results/evtx-throughput-linux-x86_64.json) matched all 36 Event ID frequencies over 62,031 records. Hayabusa reported one extra in the console. Medians in seconds with requested parallelism four. CPU includes user and system time of children.

| Tool | Process | Including count | Process CPU | CPU including count |
|---|---:|---:|---:|---:|
| BloodLog 0.2 | 1,363 | 1,363 | 2,076 | 2,076 |
| Hayabusa 4.5.2 | 0,804 | 0,804 | 2,004 | 2,004 |
| Chainsaw 2.18.1 | 1,115 | 1,576 | 1,029 | 1,451 |

Hayabusa completed this histogram fastest. Chainsaw requires a separate count of exported records.

BloodLog 0.1 rejected an empty chunk CRC on the original Security input. See the [large sample](#large-sample).

## SigmaHQ on 100,000 events

The [M4 harness](sigma_throughput.py) loads 3,163 [pinned rules](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0). Each process runs `sigma -r …/rules --strict-source --stats --with-source -s EventID -j 4`. Timings include startup, compilation and output, excluding preparation, validation and hashing. Medians of three runs shuffled with seed 719, no cache flush. Raw results include monotonic timings and peak RSS.

| Input | Rows | 0.1 s | 0.2 linear s | 0.2 auto s | Auto events/s | Hits |
|---|---:|---:|---:|---:|---:|---:|
| Public NDJSON fixtures | 100,170 | 19,234 | 19,508 | 5,198 | 19,272 | 178,710 |
| Synthetic with parent fields | 100,000 | 3,250 | 3,083 | 0,984 | 101,647 | 10,000 |
| Without ParentUser | 100,000 | 2,938 | 2,998 | 0,914 | 109,456 | 30,000 |
| Original Security with EVTX decode | 62,031 | CRC error | 1,149 | 0,432 | 143,658 | 3,658 |

The first input repeats 477 records from 447 public EVTX files. This is a fixed regression workload.

All successful modes matched ordered output SHA-256 on each dataset. Linear mode provides the candidate-index control.

### Negative controls

The generator covers ten event types. Expect 10,000 informational [logoff](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/builtin/security/win_security_user_logoff.yml) hits for 4634 and no others on complete rows. CLI tests separately check 10,000 near misses.

Removing ParentUser from Sysmon 1 and Security 4688 produced 20,000 extra [cross-user spawn](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_susp_cross_user_process_spawn.yml) false positives in all modes. Field comparison, explicit null and empty-string filters all fail on missing values, so their negation passes. Check `-w 'ParentUser missing'`. Strict source cannot supply missing fields. These controls do not estimate field false-positive rates.

### Reproduce the comparison

Prepare the clean [SigmaHQ checkout](#sigmahq-regressions) first. Use edd849e as the historical baseline.

```sh
make bootstrap
make formats vrl bench-deps
old=$(mktemp -d)
git archive edd849e | tar -xf - -C "$old"
make -C "$old" bootstrap
make -C "$old"
make -C "$old" formats
.venv/bin/python bench/sigma_throughput.py .local/sigma --baseline "$old/bloodlog" \
  --security .local/v02/security_big_sample.evtx --runs 3 --threads 4
```

Adjust repeats and noise size with the harness options. Supply the Security input separately. Keep the old binary for paired runs.

## VRL

Historical VRL runs include 9253477, edd849e and 553ea02.

### Vector parity

[Parity checks](vrl_parity.py) launch Vector 0.64.0 separately with matching error and abort handling.

[Results](results/vrl-parity.json) cover 30,093 inputs, 12,868 outputs per configuration and zero differences across logfmt, Syslog, Grok, regex, nested JSON, arrays, nanoseconds, missing fields, null, abort and error paths.

Three additional cases exercise independent VRL rules.

[Sigma replay](results/vrl-sigma-replay.json) normalized EventID via VRL. All 477 events in 447 files passed. All 851 hits matched by rule, position, numeric ID and order. The 383 hits outside target rules lack independent labels.

### Throughput

[Historical 17 GiB run](results/vrl-oversized-darwin-arm64.json) on 9253477 remapped 71,303,168 rows with four workers, derived hit from event_id, uppercased host and removed message. `hit=true and host startswith LAB-` yielded 8,912,896 matches in 33.8318 s at 514.54 MiB/s and 16.14 MiB peak RSS. One pass after writing, no cache flush.

[First 0.2 repeat](results/vrl-oversized-0.2-darwin-arm64.json) returned the same count in 75.1286 s at 231.71 MiB/s and 16.34 MiB peak RSS, vrl_native=0. Large timing variation prompted paired runs.

[Nine passes](results/vrl-paired-darwin-arm64.json) rotated order 0,1,2 then 1,2,0 then 2,0,1.

| Build | Round 1 s | Round 2 s | Round 3 s | Median s | Maximum RSS MiB |
|---|---:|---:|---:|---:|---:|
| 0 · `553ea02` | 73,8429 | 63,9745 | 58,8256 | 63,9745 | 16,28 |
| 1 · `edd849e` | 89,6781 | 92,3348 | 67,4376 | 89,6781 | 16,20 |
| 2 · `9253477` | 97,6756 | 71,1470 | 59,9026 | 71,1470 | 16,22 |

All nine returned 8,912,896 matches. Variation across rounds limits conclusions about revisions.

[Predicate benchmark](vrl_predicate.py) compares native and runtime evaluation.

| Partitions | Auto median | Runtime median |
|---|---:|---:|
| 1 | 119,89 ms | 435,08 ms |
| 4 | 38,06 ms | 177,35 ms |

See [raw predicate results](results/vrl-predicate-darwin-arm64.json).

### Reproduction

```sh
make vrl
make bench-deps
make verify-vrl
.venv/bin/python bench/vrl_parity.py /path/to/vector
.venv/bin/python bench/vrl_predicate.py --runs 7
# Requires the pinned SigmaHQ checkout below
.venv/bin/python bench/sigma_regression.py .local/sigma --vrl-replay
# Reserve 17 GiB for data plus 12 GiB free
.venv/bin/python bench/oversized.py --gib 17 --threads 4 --vrl

# Build $old in the SigmaHQ section first
make -C "$old" vrl
early=$(mktemp -d)
git archive 9253477 | tar -xf - -C "$early"
make -C "$early" bootstrap
make -C "$early" vrl
.venv/bin/python bench/oversized.py --gib 17 --threads 4 --vrl --runs 3 \
  --compare-root "$old" --compare-root "$early"
```

## Warm NDJSON

The historical NDJSON and plain 17 GiB tests used 723bf5b.

[Generator](compare.py) writes one million synthetic rows in 164,516,038 bytes. A counts event_id=4688 for 125,000 matches. B adds pid>=10000 and groups by host for 105,004 matches across 25 groups. Generation supplies independent expected counts for every group.

| Engine | A ms | A MiB/s | B ms | B MiB/s |
|---|---:|---:|---:|---:|
| BloodLog, 4 partitions | 52,118 | 3 010,37 | 61,103 | 2 567,71 |
| BloodLog, 1 partition | 145,786 | 1 076,20 | 188,566 | 832,04 |
| DuckDB 2.0.1 | 62,604 | 2 506,15 | 40,959 | 3 830,53 |
| Polars 2.2.0 | 65,963 | 2 378,53 | 67,521 | 2 323,64 |
| jq 1.7.1 | 1 729,336 | 90,73 | 1 998,899 | 78,49 |

Medians of five seeded, shuffled runs after one warm-up per tool. [A](results/count-darwin-arm64.json) and [B](results/group-darwin-arm64.json) include versions and hashes. Rates use physical bytes divided by median elapsed time and 1,048,576 bytes per MiB.

BloodLog and jq include process startup. DuckDB and Polars use loaded Python modules with declared types.

Ripgrep 16.0.0 took 22.506 ms for a literal substring dependent on whitespace and serialization. It did not parse JSON.

```sh
# From the checkout root
make bootstrap
make
make bench-deps
make bench
# Or separately
.venv/bin/python bench/compare.py --rows 1000000 --runs 5 --threads 4
.venv/bin/python bench/compare.py --rows 1000000 --runs 5 --threads 4 --workload group
```

jq and rg are optional executables on PATH. The script does not install them.

Run `python3 bench/report.py > build/benchmarks.html` to render the stored aggregates offline.

## Larger than RAM

[Generator](oversized.py) repeated a 1 MiB block with 4,096 rows of 256 bytes to 17 GiB. One `bloodlog count -w 'event_id=1' -j 4 --stats` pass returned exactly 8,912,896 hits on 71,303,168 valid rows.

[Result](results/large-darwin-arm64.json) was 14.146 s, 1,230.60 MiB/s, 4,603,904 bytes peak child RSS via wait4. Generation and OS page cache are excluded. No cache flush. Large rule packs, high cardinality and Arrow have different memory costs.

```sh
# Requires 17 GiB plus 12 GiB free
# Temporary file is removed after verification
.venv/bin/python bench/oversized.py --gib 17 --threads 4
```

Use --gib above physical RAM and check larger_than_ram on bigger machines.

## EVTX comparison

### Large sample

[Security sample](https://github.com/omerbenamram/evtx/blob/397a868cfbf49baddd23c166e5f085c3bca0dcee/samples/security_big_sample.evtx), 31,526,912 bytes, SHA-256 `b3f8498d8a99740f7381518fd332cbb67c0bfed0a5b4320d407e485b3ee682fb`. The [M4 harness](evtx_throughput.py) checks all 36 frequencies. The histogram totals 62,031 including 22,517 ID 5156 records. Hayabusa console reported 62,032 while CSV summed to 62,031. Cause unknown.

| Original input, parallelism 4 requested | Process s | Including count s |
|---|---:|---:|
| BloodLog 0.2 `--group-by EventID --stats` | 0,319496 | 0,319867 |
| Hayabusa 4.5.2 `eid-metrics -q -Q -K -V` | 0,375421 | 0,375614 |
| Chainsaw 2.18.1 `search --jsonl -q -t 'Event.System.EventID: >0'` | 0,644924 | 0,885012 |

Five shuffled launches per tool. Counting exported records separately includes the Python Counter where required.

Four requested workers do not guarantee identical concurrency. The Mac measurement predates the explicit EVTX pool limit.

[Linux worker check](evtx_workers.py) inspects /proc and tests worker settings.

The old Python adapter rejected empty preallocated chunk 480. Version 0.2 recognizes the empty sentinel while validating populated chunks. A disposable copy recalculated only the final empty chunk CRCs, checking all earlier bytes. Paired times including counting were 0.849740 and 0.330569 seconds. [Hashes and repetitions](results/evtx-throughput-darwin-arm64.json).

[Parity checks](evtx_parity.py) matched fields, JSON types, order and positions on 477 and 62,031 records at -j 1 and -j 4. Rust evtx 0.17.0 read originals. The [Python reference](evtx_reference.py) used evtx 0.18.0 with the large-file copy. See [canonical hashes](results/evtx-parity.json).

```sh
make evtx bench-deps
mkdir -p .local/v02
curl -fsSL https://raw.githubusercontent.com/omerbenamram/pyevtx-rs/b9ab502b596caad46f888a034299903c7acf4810/samples/Security_short_selected.evtx \
  -o .local/example.evtx
curl -fsSL https://raw.githubusercontent.com/omerbenamram/evtx/397a868cfbf49baddd23c166e5f085c3bca0dcee/samples/security_big_sample.evtx \
  -o .local/v02/security_big_sample.evtx
make verify-evtx
# Additional Linux /proc control
python3 bench/evtx_workers.py .local/v02/security_big_sample.evtx
.venv/bin/python bench/evtx_parity.py .local/sigma --security .local/v02/security_big_sample.evtx
.venv/bin/python bench/evtx_throughput.py --sample .local/v02/security_big_sample.evtx \
  --chainsaw /path/to/chainsaw --hayabusa /path/to/hayabusa --runs 5 \
  --baseline "$old/bloodlog"
```

Override fixture paths with BLOODLOG_TEST_EVTX and BLOODLOG_TEST_BIG_EVTX.

### Short control

On the [seven-record sample](https://github.com/omerbenamram/pyevtx-rs/blob/b9ab502b596caad46f888a034299903c7acf4810/samples/Security_short_selected.evtx), BloodLog, Chainsaw 2.18.1 and Hayabusa 4.5.2 matched [all six frequencies](results/evtx-darwin-arm64.json). This small case tests reading only.

```sh
.venv/bin/python bench/evtx_compare.py
# Compare installed tools
.venv/bin/python bench/evtx_compare.py --chainsaw /path/to/chainsaw --hayabusa /path/to/hayabusa
```

The harness verifies a pinned public sample. Supply --sample PATH for a local copy.

## SigmaHQ regressions

The [harness](sigma_regression.py) checks [SigmaHQ](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0) with sigma-check and separate strict-source EVTX executions.

| Directory | Compiled | EVTX cases | Rows | Hits | Exact count |
|---|---:|---:|---:|---:|---:|
| [rules](results/sigma-main.json) | 3,163/3,163 | 447/447 | 477 | 468 | 423 |
| [rules-emerging-threats](results/sigma-emerging.json) | 475/475 | 15/15 | 21 | 16 | 10 |
| [rules-threat-hunting](results/sigma-hunting.json) | 141/141 | 12/12 | 12 | 12 | 11 |
| Total | 3,779/3,779 | 474/474 | 510 | 496 | 444 |

Two emerging rules used known_cdcs=demo.invalid for static compilation only.

A declared match_count requires exact equality. Other cases check presence only.

Whole-pack replay matched target counts and positions for 447 files and 468 intended hits. The other 383 hits have no independent classification.

Twelve synthetic controls explore missing fields, nulls and placeholder values in parent-user filtering.

```sh
git clone --filter=blob:none https://github.com/SigmaHQ/sigma.git .local/sigma
git -C .local/sigma checkout --detach 7e5653f48a85fd2e12f79f2ead7451776e49dce0
for folder in rules rules-emerging-threats rules-threat-hunting
do
  .venv/bin/python bench/sigma_regression.py .local/sigma --folder "$folder"
done
.venv/bin/python bench/sigma_regression.py .local/sigma --whole-pack
```

The script checks the pinned revision and clean inputs before evaluation.

## Linux auditd and process trees

[Isolated Ubuntu 24.04 arm64](results/arm64-audit-linux.json), kernel 6.8.0-117-generic, three vCPUs. Twenty-two records assembled into four events for syscalls 221 and 281. Cases cover spaces, Unicode, file descriptors and a failed launch. Three nodes and two parent links. Without EOE the assembler drained at EOF.

[Two traces](results/arm64-split-argv.json) exercise split arguments and length metadata.

The enriched rerun used log_format = ENRICHED. See the saved [aggregates](results/).

The [script](audit_arm64.py) expects preconfigured auditing for execve and execveat. Run only on an isolated test system.

```sh
python3 bench/audit_arm64.py --stimulus
python3 bench/audit_arm64.py --stimulus-hex
python3 bench/audit_arm64.py --stimulus-quoted
python3 bench/audit_arm64.py --stimulus-enriched

python3 bench/audit_arm64.py /path/to/selected.audit
python3 bench/audit_arm64.py --split /path/to/hex.audit /path/to/quoted.audit
python3 bench/audit_arm64.py --enriched /path/to/enriched.audit
# Verify all four runs under log_format = ENRICHED
python3 bench/audit_arm64.py --suite /path/to/selected.audit /path/to/hex.audit \
  /path/to/quoted.audit /path/to/enriched.audit
```

Git stores aggregates and a [synthetic example](../examples/arm64.audit). Keep raw traces private.

## BloodDB import

The [test](blooddb_diff.py) uses a real disposable BloodDB database. The historical version was 0.4.1.

All 851 documents across 447 EVTX files had unique IDs. Import and atomic batch gave identical branch contents.

```sh
make verify-blooddb
.venv/bin/python bench/blooddb_diff.py --vrl --sigma .local/sigma \
  --blooddb ../blooddb/build/blooddb
```

## Build and sanitizers

Historical verification included macOS arm64, Ubuntu arm64 and Ubuntu x86_64 under WSL2. Run current checks from the checkout.

```sh
make verify verify-vrl verify-evtx verify-embed
scripts/check-sanitizers.sh asan
scripts/check-sanitizers.sh ubsan
```

Mac LLVM 22 completed the historical 59 Blood tests without suppressions.

### Linux diagnostics

On Ubuntu 24.04 x86_64 WSL2 with Clang 18.1.3, LeakSanitizer reported about 323 KiB on parallel execution and none with -j 1.

Ubuntu 24.04 arm64 with Clang 18.1.3 reported about 249 KiB under the same conditions. These measurements apply to Blood 0.0.19.

The [standalone control](linux_lsan.py) ran std.tasks.par_map 1,000 times without BloodLog and reproduced three allocation sites and the same total on each host. [Unsuppressed results](results/lsan-blood-linux-arm64.json) preserve exit codes. Code 23 indicates a detected leak. Unknown sites or sizes fail the harness.

```sh
# Linux requires matching libclang-rt and llvm-symbolizer
ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18 python3 bench/linux_lsan.py
```

Additional ASan runs excluded only the three known [pool](https://github.com/anomalyco/blood/blob/v0.0.19/std/rt/sync.blood) and [telemetry](https://github.com/anomalyco/blood/blob/v0.0.19/std/sys/telemetry.blood) sites. ARM64 passed 59 native and 67 CLI tests, x86_64 passed 59 and 69. The normal executable and default commands contain no suppressions.

```sh
supp=$(mktemp)
printf '%s\n' 'leak:std.rt.pool_init_slot_with' 'leak:std.rt.pool_start_init_body' \
  'leak:std.sys.telemetry_read_small' > "$supp"
ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18 \
  LSAN_OPTIONS="suppressions=$supp:print_suppressions=0" scripts/check-sanitizers.sh asan
rm -f "$supp"
```
