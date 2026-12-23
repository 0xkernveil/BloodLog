# Contributing to BloodLog

BloodLog v0.2.0 is experimental and [MIT licensed](LICENSE). Use synthetic data in issues, tests and benchmarks. Follow the [security policy](SECURITY.md) for suspected vulnerabilities.

## Build and test

Tested hosts are macOS arm64, Ubuntu 24.04 arm64 and Ubuntu 24.04 x86_64 (WSL2). Install Make, Clang 16+, Git, curl, tar and Python 3 (plus Rust 1.95+ and Cargo for optional EVTX and VRL modules). From the repository root, review [the bootstrap script](scripts/bootstrap.sh), then run:

```sh
make bootstrap
make
make verify
```

Bootstrap checks pinned SHA-256 digests and installs the pre-alpha Blood 0.0.19 compiler under `.local/toolchain`. `make verify` runs native Blood tests, `blood check`, `blood lint`, a native build and the Python CLI suite.

- Run `make evtx && make verify-evtx` for the native Windows EVTX decoder (Rust).
- Run `make vrl && make verify-vrl` for in-process VRL remapping and rule execution (Rust).
- Run `make verify-embed` for the Blood package consumer and in-process VRL client.
- Run `make verify-blooddb` when a sibling `BloodDB` binary is available (`BLOODDB=/path/to/blooddb`).
- Run `scripts/check-sanitizers.sh asan` and `scripts/check-sanitizers.sh ubsan` for sanitizer verification.
- Report the exact host, toolchain, commands and any skipped or failing checks. See [bench/README.md](bench/README.md) for recorded validation and known limits.

## Submit a focused change

1. Describe the behavior and add a reproducer or regression test. Update the relevant docs and examples when behavior changes.
2. Follow [the engineering rules](AGENTS.md). Keep core streaming, predicate, Sigma, correlation, tree and export logic in Blood. Preserve deterministic row ordering, bounded memory and explicit error exits.
3. For Sigma or VRL changes, compare `--sigma-mode auto` against `linear`, and `--vrl-mode auto` against `runtime`, on both positive and negative inputs.
4. For performance claims, follow the methodology in [bench/README.md](bench/README.md). Record commit, host, dataset, seed, toolchain, repetitions and SHA-256 output parity. Retain unfavorable results. Keep raw EVTX captures, external rule packs, credentials and private data out of patches.
