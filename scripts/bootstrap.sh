#!/bin/sh
# Install the pinned, checksum-verified compiler under this checkout only.
set -eu
cd "$(dirname "$0")/.."
version=0.0.28
if [ "${1:-$version}" != "$version" ]; then
  echo "Expected the pinned Blood version $version" >&2
  exit 1
fi
case "$(uname -sm)" in
  'Darwin arm64') host=macos-arm64
    archive_sha=67037f4b13d6e8eacfd9f320dac2a02f9f6fe393263bed06d02ba281db2d9ee1
    binary_sha=b08e3888f5d24aa9f7974c3585361fc6866b51a3793bbb1fc89dbab342969eef ;;
  'Linux x86_64') host=linux-x86_64
    archive_sha=6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b
    binary_sha=988ce52183d0709b86602a9cc49d8a83282b25a636c196c384806868568cba10 ;;
  'Linux aarch64') host=linux-arm64
    archive_sha=657610f36a2c0b04148a651f2f1308f58ef304e11f2991a4b7e0ad2207db1bce
    binary_sha=352096ddb14ad462c8464e39ce1c2222098fda6a1f8b16ab679fafea10199853 ;;
  *) echo 'No pinned Blood release for this host.' >&2; exit 1 ;;
esac
verify_sha256() {
  if command -v sha256sum >/dev/null; then
    printf '%s  %s\n' "$1" "$2" | sha256sum -c -
  else
    printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c -
  fi
}

mkdir -p .local
if [ ! -e .local/toolchain ]; then
  archive=blood-$version-$host.tar.gz
  tmp=$(mktemp -d .local/install.XXXXXXXX)
  trap 'rm -rf "$tmp"' EXIT
  curl -q -fsSL --proto '=https' --retry 3 "https://github.com/anomalyco/blood/releases/download/v$version/$archive" -o "$tmp/$archive"
  verify_sha256 "$archive_sha" "$tmp/$archive"
  mkdir "$tmp/toolchain"
  tar xzf "$tmp/$archive" -C "$tmp/toolchain"
  test -x "$tmp/toolchain/blood"
  test -s "$tmp/toolchain/std-store/sysroot.k2"
  test ! -e .local/toolchain
  mv "$tmp/toolchain" .local/toolchain
fi
if [ ! -x .local/toolchain/blood ] || [ ! -s .local/toolchain/std-store/sysroot.k2 ]; then
  echo 'Incomplete toolchain. Move .local/toolchain aside and retry bootstrap.' >&2
  exit 1
fi
if ! verify_sha256 "$binary_sha" .local/toolchain/blood; then
  echo 'Blood compiler SHA-256 verification failed. Move .local/toolchain aside and retry bootstrap.' >&2
  exit 1
fi
actual=$(.local/toolchain/blood --version)
case "$actual" in
  "blood $version "*) printf '%s\n' "$actual" ;;
  *) echo "Expected Blood $version. Found $actual" >&2; exit 1 ;;
esac
.local/toolchain/blood pkg fetch
