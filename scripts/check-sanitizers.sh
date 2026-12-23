#!/bin/sh
# Exercise the actual instrumented CLI without replacing the normal executable.
set -eu
cd "$(dirname "$0")/.."
mode=${1:-asan}
case "$mode" in asan|ubsan) ;; *) echo 'expected asan or ubsan' >&2; exit 2 ;; esac
export BLOOD_NO_VERDICT_CACHE=1
if [ "$(uname -s)" = Darwin ] && [ -z "${BLOOD_CC:-}" ]; then
    for compiler in /opt/homebrew/opt/llvm@22/bin/clang /usr/local/opt/llvm@22/bin/clang; do
        if [ -x "$compiler" ]; then
            export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
            export BLOOD_CC="$compiler"
            break
        fi
    done
fi
compiler=${BLOOD:-.local/toolchain/blood}
"$compiler" test "--$mode" --timeout 15
mkdir -p build
work=$(mktemp -d "$PWD/build/check-$mode.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/build" "$work/tests"
"$compiler" build bloodlog.main "--$mode" -o "$work/build/bloodlog"
"$compiler" build embed.main "--$mode" -o "$work/build/embed"
cp bloodlog "$work/"
cp tests/*.py "$work/tests/"
cp -R examples "$work/"
for item in scripts bench .venv build/libbloodlog_evtx build/libbloodlog_vrl; do
    if [ -e "$item" ]; then ln -s "$PWD/$item" "$work/$item"; fi
done
export BLOODLOG_TEST_EVTX="${BLOODLOG_TEST_EVTX:-$PWD/.local/example.evtx}"
export BLOODLOG_TEST_BIG_EVTX="${BLOODLOG_TEST_BIG_EVTX:-$PWD/.local/v02/security_big_sample.evtx}"
python=python3
if [ -x .venv/bin/python ]; then python=$PWD/.venv/bin/python; fi
"$work/build/embed"
"$python" "$work/tests/test_cli.py"
if [ -f "$work/build/libbloodlog_evtx" ]; then "$python" "$work/tests/test_evtx.py"; fi
if [ -f "$work/build/libbloodlog_vrl" ]; then
    "$work/build/embed" "$work"
    "$python" "$work/tests/test_vrl.py"
fi
