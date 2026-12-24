#!/bin/sh
# Install the pinned, checksum-verified compiler under this checkout only.
set -eu
cd "$(dirname "$0")/.."
version=0.0.22
if [ "${1:-$version}" != "$version" ]; then
  echo "Expected the pinned Blood version $version" >&2
  exit 1
fi
case "$(uname -sm)" in
  'Darwin arm64') host=macos-arm64; digest=c25990eff1787df0a1be04a66173f5f46c32d0c9c90766ec3b28a70d6f17d5c4 ;;
  'Linux x86_64') host=linux-x86_64; digest=f2189452575967f00d754e8a9c67dc6a915f9d8e8110b65514dcf52547e20b7b ;;
  'Linux aarch64') host=linux-arm64; digest=2a40114ff137097ea3910351f8859762712af567d5d4387ccf92ed15071da468 ;;
  *) echo 'No pinned Blood release for this host.' >&2; exit 1 ;;
esac
mkdir -p .local
if [ ! -s .local/toolchain/std-store/sysroot.k2 ] || ! .local/toolchain/blood --version 2>/dev/null | grep -Fq "blood $version "; then
  archive=blood-$version-$host.tar.gz
  tmp=$(mktemp -d .local/install.XXXXXXXX)
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 3 "https://github.com/anomalyco/blood/releases/download/v$version/$archive" -o "$tmp/$archive"
  if command -v sha256sum >/dev/null; then
    echo "$digest  $tmp/$archive" | sha256sum -c -
  else
    echo "$digest  $tmp/$archive" | shasum -a 256 -c -
  fi
  mkdir "$tmp/toolchain"
  tar xzf "$tmp/$archive" -C "$tmp/toolchain"
  test -x "$tmp/toolchain/blood" && test -s "$tmp/toolchain/std-store/sysroot.k2"
  if [ -e .local/toolchain ]; then
    backup=$(mktemp -d .local/previous.XXXXXXXX)
    mv .local/toolchain "$backup/"
  fi
  mv "$tmp/toolchain" .local/toolchain
fi
.local/toolchain/blood --version
.local/toolchain/blood pkg fetch
