# VRL in BloodLog

[Vector Remap Language](https://vector.dev/docs/reference/vrl/) programs run in process through the optional Rust module using the pinned upstream compiler.

## Getting started

Run `make bootstrap` once from the checkout, then build the module.

```sh
make vrl
./bloodlog vrl-check examples/vrl/auth.vrl --vrl-filter examples/vrl/failures.vrl
./bloodlog count -i raw --vrl examples/vrl/auth.vrl \
  --vrl-filter examples/vrl/failures.vrl --stats examples/vrl/auth.log
```

The last command prints `{"count":3}`. Counters go to stderr.

A quick inline smoke test follows.

```sh
printf '%s\n' 'user=AlEx code=403' 'user=BoB code=200' | \
  ./bloodlog -i raw --vrl-expr '. = parse_logfmt!(.message)' \
  --vrl-expr '.user = downcase!(.user)
              .code = to_int!(.code)' \
  --vrl-filter-expr '.code == 403' --with-source
```

Only the first row with user alex and status 403 remains.

## Execution order

1. The reader produces one object. Raw mode wraps nonempty lines in message.
2. Remaps from `--vrl FILE` and `--vrl-expr CODE` run left to right. Assign to the event root to replace the object.
3. One `--vrl-filter FILE` or `--vrl-filter-expr CODE` must return a boolean and cannot modify event or metadata.
4. The CLI applies WHERE, time bounds, analysis and projection to surviving events.
5. `--with-source` retains original path, record and global row independently of remaps. Correlations keep first_row and last_row.

UTC is the default timezone. Supply `--vrl-timezone Europe/Moscow` for local timestamps without offsets. Metadata is local to event processing.

## Worked examples

### Raw input and temporal correlation

The [normalizer](../examples/vrl/auth.vrl) parses logfmt and populates routing metadata.

```sh
./bloodlog query 'SELECT user, count(*) FROM logs WHERE event = "failure" GROUP BY user' \
  -i raw --vrl examples/vrl/auth.vrl examples/vrl/auth.log

./bloodlog sigma --strict-source -r examples/correlation/auth.yml \
  --correlation examples/correlation/sequence.yml \
  -i raw --vrl examples/vrl/auth.vrl examples/vrl/auth.log

./bloodlog correlate --by host,user --within 5m --first event=failure --then event=success \
  -i raw --vrl examples/vrl/auth.vrl examples/vrl/auth.log
```

Alex has three failures. Subsequent queries correlate by host so lab-1 and lab-2 remain separate.

### Nested JSON, Sigma and processes

The [fixture](../examples/vrl/process.ndjson) embeds JSON in message. Promote ProcessId, ParentProcessId, EventID and Image before detection.

```sh
./bloodlog tree -f tree --vrl examples/vrl/process.vrl examples/vrl/process.ndjson
./bloodlog sigma --strict-source -r examples/rules --with-source \
  --vrl examples/vrl/process.vrl examples/vrl/process.ndjson
```

Host lab-1 contains processes 20 → 25 → 41. The fourth event triggers the export rule. The third belongs to another host.

## Independent VRL rules

`vrl -r` checks each read-only boolean rule independently. True emits a hit. False does not. Use a separate remap for writes.

```sh
./bloodlog vrl-check -r examples/vrl/rules
./bloodlog vrl -r examples/vrl/rules --select host,user,event --with-source --stats \
  -i raw --vrl examples/vrl/auth.vrl examples/vrl/auth.log
```

The [first rule](../examples/vrl/rules/auth-failure.vrl) checks authentication failures. A single event can satisfy multiple detectors.

```json
{
  "rule_id": "examples/vrl/rules/auth-failure.vrl",
  "type": "vrl",
  "source": {"path": "examples/vrl/auth.log", "record": 1, "row": 1},
  "event": {"host": "lab-1", "user": "alex", "event": "failure"}
}
```

Expect rows=6, matched=5 and detections=8. Output limits cap emitted matches.

- Repeat `-r FILE` or `-r DIR`. Directory entries include sorted .vrl files.
- Remaps and the shared filter precede WHERE and rule evaluation.
- Explicit abort cancels the current rule hit only. Inspect vrl_rule_aborts. Skipped errors contribute to vrl_errors and invalid.
- Eligible predicate-only rule sets can run natively. Force the reference engine with `--vrl-mode runtime`.
- A partition retains up to 262,144 hits. Overflows fail. For downstream correlation, remap before the correlate command.

## Diagnostics

```sh
./bloodlog vrl-check examples/vrl
./bloodlog vrl-check --vrl-filter-expr '.EventID == 4688 && exists(.Image)'
./bloodlog vrl-check --vrl-expr '.parsed = parse_json(.message)'
```

The final example deliberately exits 2. Handle parse_json errors with ??, a value/error pair or parse_json! when failure should abort.

`vrl-check` accepts files and recursive .vrl directories. Use `--vrl-filter` and `-r` to check read-only programs in their intended roles.

- Stdout carries one NDJSON object per program. Successful diagnostics include valid, role, warnings, reads, writes, fallible and abortable.
- Compilation errors include VRL codes and source positions where available. Stderr summarizes files, compiled and rejected_files.
- Explicit abort in a remap or shared predicate drops the event. Row errors fail unless skipping is enabled.
- `--stats` reports vrl_input, vrl_native, vrl_aborted, vrl_filtered and vrl_errors. Explicit abort is separate from invalid.
- Compilation, module loading and internal contract errors remain fatal. Use `-o` for publication after success only.

## Runtime implementation

The [Blood loader](../src/vrl.blood) opens the trusted local library built by `make vrl`. Use the launcher to supply the checkout root.

Programs compile once per query. Workers share compiled code and use separate scratch state. VRL requires Parquet rows even for count.

In auto mode the [planner](../vrl/src/predicate.rs) examines the type-checked AST for field equality or inequality against simple constants, exists, negation, conjunction, disjunction and parentheses. The [native evaluator](../src/vrl_predicate.blood) distinguishes null, missing, strings, numbers and booleans. Complex expressions and uncertain numeric, Unicode or nesting cases fall back to VRL. Compare native_eligible with vrl_native to distinguish eligibility from execution.

## Scope

- Standalone VRL programs are supported. Vector topology configurations require separate tooling.
- The build uses stdlib-base and enable_crypto_functions. Environment, filesystem, system, network and log functions are excluded. Time and randomness can vary.
- Use trusted programs. In-process execution provides no OS sandbox.
- Each input produces zero or one normalized object. Encode binary fields explicitly, for example with encode_base64.

See [benchmarks](../bench/README.md) for Vector parity, EVTX replay and larger-than-RAM testing.
