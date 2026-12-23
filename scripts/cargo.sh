#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
crate=${BLOODLOG_CRATE:-vrl}
case "$crate" in vrl|evtx) ;; *) echo "unknown module $crate" >&2; exit 1 ;; esac
export CARGO_TARGET_DIR="$PWD/build/$crate-target"
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
    if ! command -v rustup >/dev/null 2>&1; then
        echo "bloodlog: $crate needs Rust 1.95+ and Cargo" >&2
        exit 1
    fi
    # Homebrew can expose rustup without adding its shims to PATH. Expose
    # rustc to Cargo and keep rustup's library search path for rust-objcopy.
    cargo_path=$(rustup which cargo)
    export PATH="$(dirname "$cargo_path"):$PATH"
    toolchain=$(rustup show active-toolchain | cut -d' ' -f1)
    exec rustup run "$toolchain" cargo "$@" --manifest-path "$crate/Cargo.toml"
fi
exec cargo "$@" --manifest-path "$crate/Cargo.toml"
