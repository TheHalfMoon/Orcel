#!/usr/bin/env bash
# Builds an UNSIGNED macOS development tarball of Orcel and writes
# SHA256SUMS-macos.txt over it. Its top folder is an installable release
# folder: scripts/package-release-macos.mjs lays it out with the same
# manifest.json as the Windows release, which the lifecycle installer
# verifies. `orcel install` installs it per user on macOS (SG-000136), and
# the folder also runs without an install (bin/orcel-mcp).
#
# This is not a release. Signing, notarization and the app bundle are XP-16,
# which waits on FD-05. The binaries carry only the ad-hoc signature the
# linker gives them on Apple Silicon. See README.md.
#
# Build first (from the repository):
#   cargo build --release --locked -p orceld -p orcel-lifecycle
#   cargo build --release --locked --manifest-path apps/orcel-contain/Cargo.toml --bin orcel-contain
#   npm ci --ignore-scripts && npm run build --workspace apps/orcel-mcp
#
# Usage (from anywhere, on macOS):
#   distribution/macos/package-dev.sh <target-dir> <orcel-contain-target-dir> <out-dir>
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <target-dir> <orcel-contain-target-dir> <out-dir>" >&2
  exit 2
fi
if [ "$(uname -s)" != "Darwin" ]; then
  echo "this builds the macOS tarball and runs on macOS" >&2
  exit 2
fi
# Absolute, so they mean the same in the packaging script, which resolves
# from the repository.
target=$(cd "$1" && pwd)
contain=$(cd "$2" && pwd)
out=$3
repo=$(cd "$(dirname "$0")/../.." && pwd)
case "$(uname -m)" in
  arm64) tar_arch=aarch64 ;;
  x86_64) tar_arch=x86_64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 2 ;;
esac

mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

node "$repo/scripts/package-release-macos.mjs" --out "$stage/release" --arch "$tar_arch" \
  --target-dir "$target" --contain-target-dir "$contain"
version=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version)' \
  "$stage/release/manifest.json")
name="orcel-$version-macos-$tar_arch-unsigned-dev"
mv "$stage/release" "$stage/$name"

# No resource forks or extended attributes in the archive: the installer
# refuses any file the manifest doesn't list.
COPYFILE_DISABLE=1 tar --no-xattrs -C "$stage" -czf "$out/$name.tar.gz" "$name"

cd "$out"
shasum -a 256 "$name.tar.gz" > SHA256SUMS-macos.txt
cat SHA256SUMS-macos.txt
