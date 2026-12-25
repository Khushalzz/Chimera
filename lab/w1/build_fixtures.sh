#!/usr/bin/env bash
# Build self-authored Track 1 static ELF fixtures for every available cross compiler.
# Never installs packages. Writes binaries ONLY to the caller-supplied output dir.
# Usage: bash lab/w1/build_fixtures.sh /path/to/output-dir [dynamic]
set -euo pipefail

if [ $# -lt 1 ]; then
    echo "usage: $0 <output-dir> [dynamic]" >&2
    exit 2
fi
OUT="$1"
MODE="${2:-static}"
mkdir -p "$OUT"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/src"

# label:compiler
CANDIDATES=(
    "x86_64:x86_64-linux-gnu-gcc"
    "x86:i686-linux-gnu-gcc"
    "aarch64:aarch64-linux-gnu-gcc"
    "arm:arm-linux-gnueabihf-gcc"
    "riscv64:riscv64-linux-gnu-gcc"
    "ppc64:powerpc64-linux-gnu-gcc"
    "ppc64le:powerpc64le-linux-gnu-gcc"
    "ppc:powerpc-linux-gnu-gcc"
    "mips64:mips64-linux-gnuabi64-gcc"
    "mips64el:mips64el-linux-gnuabi64-gcc"
    "mips:mips-linux-gnu-gcc"
    "mipsel:mipsel-linux-gnu-gcc"
    "s390x:s390x-linux-gnu-gcc"
    "loongarch64:loongarch64-linux-gnu-gcc"
)

FLAGS=(-std=c11 -O2 -Wall -Wextra)
if [ "$MODE" = "static" ]; then
    FLAGS+=(-static)
fi

built=0
for entry in "${CANDIDATES[@]}"; do
    label="${entry%%:*}"
    cc="${entry#*:}"
    if ! command -v "$cc" >/dev/null 2>&1; then
        echo "SKIP $label: compiler $cc not found"
        continue
    fi
    dest="$OUT/arch_test_${label}"
    if [ "$label" = "x86_64" ] && [ "$MODE" = "static" ]; then
        # Host gcc fallback for native x86_64 static build when cross cc absent (host cc is native here anyway).
        "$cc" "${FLAGS[@]}" "$SRC_DIR/arch_test.c" -o "$dest"
    else
        "$cc" "${FLAGS[@]}" "$SRC_DIR/arch_test.c" -o "$dest"
    fi
    "$cc" --version | head -n 1
    sha256sum "$dest"
    built=$((built + 1))
done

echo "Built $built fixture(s) into $OUT (mode=$MODE)"
