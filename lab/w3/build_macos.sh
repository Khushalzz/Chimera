#!/usr/bin/env bash
# Build Chimera W3 self-authored macOS test binaries (arm64, x86_64, universal).
# Usage: bash lab/w3/build_macos.sh [OUTPUT_DIR]   (defaults to a fresh mktemp dir)
# Never commits binaries; caller owns output dir outside git or cleans it up.
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build_macos.sh must run on macOS with Xcode/Command Line Tools clang and lipo" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR/hello_mac.c"
OUT="${1:-$(mktemp -d /tmp/chimera-w3-mac.XXXXXX)}"
mkdir -p "$OUT"

xcrun --find clang >/dev/null
xcrun --find lipo >/dev/null

# Minimum macOS 11.0 keeps LC_BUILD_VERSION platform=1 (macOS) for both slices.
clang -arch arm64 -mmacosx-version-min=11.0 -O2 "$SRC" -o "$OUT/hello-arm64"
clang -arch x86_64 -mmacosx-version-min=11.0 -O2 "$SRC" -o "$OUT/hello-x86_64"
lipo -create "$OUT/hello-arm64" "$OUT/hello-x86_64" -output "$OUT/hello-universal"
chmod 0755 "$OUT/hello-arm64" "$OUT/hello-x86_64" "$OUT/hello-universal"

echo "Built Mach-O verification binaries in $OUT"
for f in hello-arm64 hello-x86_64 hello-universal; do
  echo "== $f =="
  lipo -archs "$OUT/$f"
  shasum -a 256 "$OUT/$f"
done
