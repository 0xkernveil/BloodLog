# Embedding BloodLog in Blood

The [embed example](../examples/embed/src/main.blood) is a separate [workspace](../workspace.blood) package. It calls BloodLog in process without constructing CLI arguments.

```sh
make bootstrap
make
.local/toolchain/blood build embed.main -o build/embed
./build/embed
# Also exercise the VRL client
make verify-embed
```

The [example manifest](../examples/embed/package.blood) uses `Dep { name: "bloodlog", source: .Path { path: "../.." }, allow_ffi: true }`. FFI enables the C loaders. Plain streams require Blood and Clang. Compiling a predicate loads neither optional module.

### A separate application

A local `.Path` dependency in [Blood 0.0.22](https://github.com/anomalyco/blood/blob/v0.0.22/docs/guide/packages.md) needs a shared workspace. Place this `workspace.blood` in the common parent of the two directories.

```blood
Workspace { members: ["service", "bloodlog"] }
```

Add `Dep { name: "bloodlog", source: .Path { path: "../bloodlog" }, allow_ffi: true }` to `service/package.blood`. Paths are relative to the application. Use the supplied lock for an otherwise empty client or update the shared lock with `blood pkg lock`. From the workspace root run `blood pkg fetch`, `blood check embed`, `blood test embed` and `blood build embed.main -o ./client` for a copy of the example.

## Predicates and state

```blood
let rule = bloodlog.Matcher.compile("data.score>=8")?
let record = std.json.Doc.parse(r#"{"data":{"score":9}}"#)?
let matched = rule.matches(record.root())
```

Reuse one [Engine](../src/core.blood) across batches. The enclosing function declares `needs { std.sys.Stdio } fails { bloodlog.Problem, std.sys.IoError }`.

```blood
let opts = bloodlog.EngineOptions { predicate: "event=failure", watermark: "2s", cooldown: "10s" }
let engine = bloodlog.Engine.new(.Threshold { by: "user", within: "1m", count: 2 }, opts)?
engine.push(r#"{"ts":12,"user":"ann","event":"failure"}"#)?
engine.push(r#"{"ts":11,"user":"ann","event":"failure"}"#)?
let stats = bloodlog.Engine.finish(move engine)?
```

The two-second watermark holds both rows until finish. The hit has `first_row=2` and `last_row=1` because source positions survive reordering.

- `Analysis.Events` filters and projects. `Analysis.Sigma` accepts YAML rules. `Analysis.SigmaWindow` adds a separate correlation document.
- `Analysis.Threshold` and `Analysis.Sequence` count or pair observations. `Analysis.ProcessTree` emits nodes with parent references.
- Push complete normalized NDJSON objects. The final LF is optional. Each record is limited to 8 MiB and each batch to 8 MiB plus LF. Use a fresh single-threaded engine per independent stream.
- The caller provides `std.sys.Stdio`. NDJSON fragments may arrive during push. `stats()` gives current counters. `finish(move engine)` drains pending observations, completes output and returns final counters. Discard failed engines.
- File decoders, parallel partitioning, SQL, timeline, HTML and BloodDB formats are CLI features. The experimental package accepts prepared streams.

## In-process VRL

[Engine.run_vrl](../src/core_vrl.blood) takes a new engine, a `VrlProgram` and a callback returning `.Some(batch)` or `.None`. Supply a trusted absolute root containing `build/libbloodlog_vrl` and provide `std.sys.Fs`, `std.sys.Stdio` and `bloodlog.VrlRuntime`.

Remap, predicate and `InlineRule { id, code }` programs compile once. Read-only detectors require `.Events`. Remaps and predicates can precede Sigma or correlation. Native contexts close on success and failure. See the [remap example](../examples/embed/src/main.blood).

[Consumer tests](../examples/embed/src/consumer_tests.blood) use `std.sys.Stdio.Capture` to verify predicates, projections, YAML windows, cross-batch parents, finalization and rejection after error.
