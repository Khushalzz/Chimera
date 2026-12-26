# Phase 3 Rust core

Phase 3 adds an optional binary metadata inspector to Chimera. The Python package still provides the CLI, MCP server, runtime routing, and sandbox policy.

| Crate | Responsibility |
| --- | --- |
| `chimera-core` | Typed inspection models, structured errors, and a candidate-ranking API |
| `chimera-binary` | Bounded, read-only ELF, PE, Mach-O, APK, WASM, and DOS inspection |
| `chimera-bindings` | PyO3 extension `chimera._chimera_rust` with a CPython 3.10+ stable ABI |

## Install and select a backend

For a Python-only installation, run `python -m pip install .`. Setuptools builds this package without a Rust toolchain.

To build and install the optional accelerated variant locally, use a Rust toolchain at version 1.88.0 or later and run these commands from the repository root.

```sh
python -m pip install maturin
maturin build --release --locked --out dist
python -m pip install --force-reinstall dist/*.whl
python -I -c 'from chimera import rust_core; print(rust_core.load_extension().__file__)'
```

The optional wheel contains the Python package and the native extension under the same distribution name, `chimera-exec`. Use the wheel matching your operating system and architecture. Maturin warns about the Setuptools build backend because ordinary `pip install .` intentionally uses Setuptools.

Set `CHIMERA_INSPECT_BACKEND` to `auto` (the default), `python`, or `rust`. Auto uses the extension if importable. Explicit Rust selection raises `RustCoreUnavailable` if the extension is absent. A Rust inspection rejection returns `MetadataError` with a structured code and optional detail and is terminal for that request.

## Format parity

The differential suite compares the two backends on shared synthetic ELF, PE, Mach-O, and APK fixtures. Rust exposes entry virtual addresses where applicable. PE results include parser provenance. Python can report the optional `pefile` version and delay imports, while Rust reports the source of its bounded normal-import scan. Universal Mach-O reports per-slice platforms and leaves the top-level byte order unset. APK results preserve raw ABI names alongside normalized architectures. Package hints come from the existing Python manifest reader or an explicitly supplied `aapt2`.

The Rust artifact inspector also recognizes standalone WASM modules and components and DOS MZ headers. WASI preview detection is reported under `details.wasm`. These describe the artifact. Runtime availability and execution policy are decided separately.

Rust path inspection caps reads before parsing. The default input ceiling is 512 MiB. Format-specific bounds apply to import and dependency tables, metadata strings, and ZIP directory entries. APK inspection does not extract members. Valid base metadata can carry warnings for an incomplete supplemental scan. The Rust inspector reads complete file images within the ceiling, which affects [large-file performance](phase3-benchmarks.md).

See [Phase 3 progress](phase3-progress.md) for verification scope and [native translation research](phase3-native-translation.md) for the distinction between inspection and translation.
