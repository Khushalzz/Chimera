# Phase 3 progress

The recovered Rust checkpoint is commit `657fa7b` on `phase3/rust-core`. All 34 archive entries matched their SHA-256 manifest. The recovery was applied as a fast-forward from the newer GitHub checkpoint `a6f4f75`. The locked Rust sources, environment script, and differential tests are tracked. The archive’s baseline patch and generated Python lock were recovery inputs.

## Implemented

- Optional ABI3 Rust extension with six binary format families, structured errors and bounded parsing.
- Python backend selection, APK metadata supplementation, and differential and fail-closed regression coverage.
- Native Rust fixture coverage for formats, architectures, byte order, truncation, malformed metadata, and limits.
- Maturin wheel builds and installation checks alongside the Python-only Setuptools install.
- [Reproducible inspection benchmarks](phase3-benchmarks.md) and [raw sample data](../evidence/phase3/inspection-benchmark.json).

## Local verification

On Linux x86-64, formatting, locked workspace compilation, strict Clippy, 15 Rust tests, and the release binding build passed. Rust 1.88.0 also passed the locked all-target workspace check. The lockfile’s highest declared compiler floor is wasmparser 0.264.0 at Rust 1.88.0.

The CPython 3.12.14 regression suite passed with both explicit backends installed (465 passed, 4 skipped per backend). A clean Python-only install using auto selection also passed (443 passed, 26 skipped). Backend-specific tests run in their applicable environments. Two live QEMU-user tests skipped locally because the aarch64 and riscv64 runners were unavailable. An installed Linux wheel resolved the compiled ABI3 module through Python’s extension loader, reported the Rust engine, and selected Rust automatically. CPython 3.14.10 also passed the full local Rust-backed regression suite. The existing Bubblewrap tests passed with user namespaces and a writable test home available.

## Hosted verification

The [Rust core workflow](../.github/workflows/rust.yml) checks Linux x86-64, Linux ARM64, Windows x86-64, and macOS ARM64. Linux jobs run both full regression suites with Bubblewrap. Windows and macOS run the portable inspection suites with both backends. Each platform builds an ABI3 wheel and validates the installed extension. Separate jobs check the minimum Rust version and a Python-only installation.

The final code verification at `3cc44d9` passed all four platform jobs: Linux x86-64 (CPython 3.10), Linux ARM64 (CPython 3.14), Windows x86-64 (CPython 3.12), and macOS ARM64 (CPython 3.13). The Rust 1.88.0 check and Python-only job also passed. The run provides four platform wheel artifacts. [GitHub Actions run](https://github.com/Khushalzz/Chimera/actions/runs/51931163005)

The rollout initially exposed a PE test comparison that included the optional `pefile` version and Wine tests that mocked the legacy planner's CPU architecture but left the current CLI router's host probe tied to the runner. The parity comparison now checks functional fields independently of parser provenance. The Wine tests use the same synthetic x86-64 host through both entry points. The bindings use PyO3’s macOS linker configuration for plain Cargo builds. Both Linux and macOS exercise Unicode filenames, and Linux also exercises raw-byte filenames.

## Research

[Native translation](phase3-native-translation.md) remains archived research. The verification above covers binary inspection, packaging, and integration with the existing Python application.
