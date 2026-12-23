#!/bin/sh
# Install the pinned, checksum-verified compiler under this checkout only.
set -eu
cd "$(dirname "$0")/.."
version=0.0.19
case "$(uname -sm)" in
  'Darwin arm64') host=macos-arm64; digest=7cbb55dae59d7224e2d1fb1c6a204a4d360105c258f7a8a0e463637ced922128 ;;
  'Linux x86_64') host=linux-x86_64; digest=1ed9c1a22f26a5de04901a0cd2ac4e5dc86fc74dc1151231d30cc01f88a1b9c8 ;;
  'Linux aarch64') host=linux-arm64; digest=248d179c4d42c238a05ab8508b5de2c9ee32782290532274e8056393e46d1e90 ;;
  *) echo 'No pinned Blood release for this host.' >&2; exit 1 ;;
esac
mkdir -p .local
if [ ! -x .local/toolchain/blood ]; then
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
  test ! -e .local/toolchain
  mv "$tmp/toolchain" .local/toolchain
fi
.local/toolchain/blood --version
.local/toolchain/blood pkg fetch
