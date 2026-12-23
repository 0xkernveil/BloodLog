# Working on BloodLog

BloodLog is an independent local log analysis CLI and Blood package ([public v0.2.0 experimental release](https://github.com/0xkernveil/BloodLog), [MIT licensed](LICENSE)). The entry point is `bloodlog.main`. Blood code belongs in `src/`. The optional Rust modules live in `evtx/` and `vrl/`. Only full Parquet rows use the Python adapter in `scripts/formats.py`. The workspace includes a separate consumer in `examples/embed`.

## Build and verification

Read the pinned [Blood skill](https://github.com/anomalyco/blood/blob/v0.0.19/skills/blood/SKILL.md) when working on Blood. A local checkout, when available, has it at `.local/blood/skills/blood/SKILL.md`. The compiler and standard library are pre-1.0. Keep the release, dependency lock and bootstrap hashes aligned.

```sh
make bootstrap
export PATH="$PWD/.local/toolchain:$PATH"
make
make formats                         # make evtx (Rust) and make parquet (PyArrow)
make vrl                             # optional local VRL module, Rust 1.95+ and Cargo
blood test -k 'parallel query'       # fast feedback including the main execution path
make test                            # Blood tests
make integration                     # tests the built binary, using .venv when present
blood test --release --guard         # additional release-mode checks
make verify                          # test, check, lint, build and CLI tests
make verify-vrl                      # release Rust tests and black-box VRL tests
make verify-evtx                     # native EVTX tests, use the public samples in bench/README.md
make verify-embed                    # package client and in-process VRL
make verify-blooddb                  # optional real sibling CLI or BLOODDB=/path/to/blooddb
```

Use `blood test` in the edit loop. Run `blood check`, `blood lint` and `blood build` for the final pass. Selective tests may skip code outside their call graph. Check CLI behavior from a separate current working directory through the absolute launcher path. Installed Python packages outside the checkout are unnecessary. Native NDJSON and the other native modes work without Python. Tests requiring optional packages can skip when missing. Review the skip count before reporting coverage.

## Invariants

- Reuse the same predicate and projection semantics across readers. A native fast path must be checked against an independent reader and the general path.
- Check the EVTX module ABI in `evtx/loader.c`, `evtx/src/lib.rs` and `src/evtx.blood` together. Keep the legacy Python EVTX reference under `bench/`. Run `make bench-deps` for the Python reference and regression tools.
- After changes to Sigma, compare `--sigma-mode auto` with `linear` on positive and negative inputs. For time windows check ties, late records, memory budgets and draining at EOF. Never assume that unclassified cross-rule hits are true or false positives.
- Exercise the local BloodDB CLI only in disposable databases. Preserve versioned document keys and compare the two exports. Never edit the adjacent checkout as part of this test.
- For [VRL](docs/vrl.md), compile with the pinned upstream crate. Keep the optional ABI in `vrl/loader.c`, `vrl/src/abi.rs` and `src/vrl.blood` aligned. Keep `make` independent of Cargo. Check `--vrl-mode runtime` against `auto`, then run `python3 bench/vrl_parity.py /path/to/vector`. Run `.venv/bin/python bench/sigma_regression.py .local/sigma --vrl-replay` after changes that can affect Windows events.
- Keep contiguous partitions and reduce them in input order. The global row number is assigned before filtering. Keep incomplete lines and structured records bounded. Test chunk boundaries, multiple files, malformed input, missing data and equal timestamps.
- Use explicit source labels and stage keys. Unsupported Sigma syntax must produce diagnostics. Never count the number of compilable rules as runtime validation. For changes to routing or modifiers, repeat the [pinned EVTX checks](bench/README.md).
- Test untrusted event strings in HTML, file creation on failure and output path collisions. Store examples and aggregate measurements in Git. Keep raw EVTX, external rule packs, real customer or employer data, credentials, temporary captures and generated binaries out of the repository.
- The [pipeline example](examples/pipeline/README.md) is synthetic and offline. No external service, BloodDB checkout or live lab is required.

For internal implementation details see [the design notes](docs/architecture.md). For new measurements retain input size, exact query, expected answer, tool versions, raw samples and benchmark method.

## Sanitizer checks

On macOS 26.6.2 the Apple Clang 17 AddressSanitizer runtime stalled during startup, including for a standalone empty C program. The installed LLVM 22 runtime completed all BloodLog tests. Use command-local overrides when that Homebrew compiler is available.

```sh
scripts/check-sanitizers.sh asan
scripts/check-sanitizers.sh ubsan
```

The script builds temporary instrumented CLI and package clients and keeps the ordinary executable intact. Optional Rust modules are loaded from their existing release builds and require their own Cargo tests. The script selects Homebrew LLVM 22 on macOS when available unless `BLOOD_CC` is set.
