# Chimera v1.7.0 — Rust Core Foundation

The optional Rust inspector reads ELF, PE, Mach-O, APK, WASM, and DOS metadata. It uses bounded parsing and returns structured errors. PyO3 ABI3 wheels support CPython 3.10+ on Linux x86-64, Linux ARM64, Windows x86-64, and macOS ARM64. The Python-only install and existing runtime mesh remain available.

Download the matching wheel from the [GitHub release](https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0) and install it with `python -m pip install <wheel-file>`. For a Python-only install, use `python -m pip install "git+https://github.com/Khushalzz/Chimera.git@v1.7.0"`. See the [backend guide](phase3-rust-core.md) for backend selection and format-specific behavior.

The Rust inspector reads the complete file up to its inspection limit. On the benchmark host, warm inspection of the 32 MiB ELF took 16.85 ms in Rust and 33.59 µs in Python, which reads selected ranges. The 1 KiB ELF took 31.01 µs in Rust and 33.47 µs in Python. Set `CHIMERA_INSPECT_BACKEND=python` to prefer Python for large ELF workloads. Selective Rust ELF reads, differential tests, and a repeat of the latency and memory measurements are planned for [v1.7.1](feature-roadmap.md).

Rust provides inspection only. Native CPU translation is [archived research](phase3-native-translation.md). The existing [compatibility receipts](../evidence/) describe runtime execution evidence. See [benchmark methodology and raw data](phase3-benchmarks.md) and [Phase 3 verification](phase3-progress.md).
