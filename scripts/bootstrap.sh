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
  'Darwin arm64') host=macos-arm64
    archive_sha=c25990eff1787df0a1be04a66173f5f46c32d0c9c90766ec3b28a70d6f17d5c4
    binary_sha=ebe937efe9b4639d2767c8978a81a69ca41f9a3b7ffab14624a953df24d551c4 ;;
  'Linux x86_64') host=linux-x86_64
    archive_sha=f2189452575967f00d754e8a9c67dc6a915f9d8e8110b65514dcf52547e20b7b
    binary_sha=00ef5d447d5caaf6ee633e00cf645aeb4904c7fd9f0e381145721d99067bfc88 ;;
  'Linux aarch64') host=linux-arm64
    archive_sha=2a40114ff137097ea3910351f8859762712af567d5d4387ccf92ed15071da468
    binary_sha=48eceb493da93ef4e7f7da98d719229f9f99392cf71f19b779f6cab2501159de ;;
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
