#!/bin/sh
# Provision the pinned Rust toolchain in a TEMPORARY cache (outside the project
# workspace) and move the expensive parts — Cargo download cache and compiled
# target dir — as ONE compressed archive (.rust-cache.tar.gz, git-ignored).
#
# Usage (from the project root, Linux sandbox only):
#   . scripts/rust_env.sh
#   rust_cache_restore   # optional: unpack .rust-cache.tar.gz into $CACHE
#   rustup_ensure        # install the selected Rust toolchain if still absent
#   ... cargo build/test ...
#   rust_cache_save      # optional: repack into .rust-cache.tar.gz
#
# Never commit .rust-cache.tar.gz; CI uses Swatinem/rust-cache instead.
ROOT="$(pwd)"
CACHE="${CHIMERA_RUST_CACHE:-/tmp/chimera-rust-cache}"
ARCHIVE="${CHIMERA_RUST_CACHE_ARCHIVE:-$ROOT/.rust-cache.tar.gz}"
export RUSTUP_HOME="$CACHE/rustup"
export CARGO_HOME="$CACHE/cargo"
export CARGO_TARGET_DIR="$CACHE/target"
export UV_CACHE_DIR="$CACHE/uv"
export PATH="$CARGO_HOME/bin:$PATH"

rust_cache_restore() {
  if [ -f "$ARCHIVE" ]; then
    mkdir -p "$CACHE"
    tar -xzf "$ARCHIVE" -C "$CACHE" || return 1
  fi
}

rust_cache_save() {
  mkdir -p "$CACHE"
  ( cd "$CACHE" && tar -czf "$ARCHIVE" \
      --exclude='cargo/registry/src' \
      --exclude='cargo/bin' \
      --exclude='cargo/.package-cache*' \
      cargo/registry target 2>/dev/null ) || return 1
}

CHIMERA_RUST_TOOLCHAIN="${CHIMERA_RUST_TOOLCHAIN:-stable}"

rustup_ensure() {
  if [ ! -x "$CARGO_HOME/bin/cargo" ]; then
    mkdir -p "$RUSTUP_HOME" "$CARGO_HOME"
    curl -sSf -m 40 https://sh.rustup.rs -o /tmp/rustup-init.sh || return 1
    sh /tmp/rustup-init.sh -y --no-modify-path --profile minimal \
      --default-toolchain "$CHIMERA_RUST_TOOLCHAIN" --component rustfmt --component clippy \
      >/tmp/rustup.log 2>&1 || { cat /tmp/rustup.log; return 1; }
  fi
}

rustup_ensure
