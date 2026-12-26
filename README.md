<div align="center">

<img src="docs/assets/banner.svg" alt="CHIMERA — One execution interface across formats and architectures" width="100%">

# Chimera

**A Rust-powered cross-platform execution engine.**

Inspect executable artifacts, resolve compatible runtimes, and execute trusted workloads through one deterministic interface — for developers, operators, and AI agents.

<a href="https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0"><img alt="Release v1.7.0" src="https://img.shields.io/badge/release-v1.7.0-E67D48?style=flat-square"></a>
<a href="docs/phase3-rust-core.md"><img alt="Rust 1.88+" src="https://img.shields.io/badge/Rust-1.88%2B-E67D48?style=flat-square&logo=rust&logoColor=white"></a>
<img alt="CPython 3.10+" src="https://img.shields.io/badge/CPython-3.10%2B-383D45?style=flat-square&logo=python&logoColor=white">
<a href="https://github.com/Khushalzz/Chimera/actions/runs/51931163005"><img alt="Rust core verified on four platforms" src="https://img.shields.io/badge/Rust_core-4_platforms_verified-35764D?style=flat-square"></a>
<a href="https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml"><img alt="Core CI on main" src="https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml/badge.svg?branch=main"></a>
<a href="#connect-your-ai-agent"><img alt="Local MCP server" src="https://img.shields.io/badge/MCP-stdio-383D45?style=flat-square"></a>

[**Install**](#quick-start) · [Architecture](#architecture) · [Rust core](#rust-core) · [Compatibility](#compatibility) · [Benchmarks](#benchmarks) · [Security](#security-model) · [MCP](#connect-your-ai-agent) · [Roadmap](#roadmap)

</div>

---

## Overview

Chimera gives heterogeneous executable formats and runtime environments a common control plane. Instead of guessing which emulator, compatibility layer, or native loader to use, inspect the binary first. Discover the host's capabilities. Produce an explicit execution plan. Run only through the selected, admitted backend.

| Compatibility | Performance | Security |
|:--|:--|:--|
| Binary-first detection for six format families; a unified registry of native and external runtime routes. | A compiled Rust metadata core with bounded parsing, native wheels and reproducible profiling. | Explicit trust, path and digest checks, bounded no-shell execution, and fail-closed sandboxing for supported Linux MCP routes. |

**Released architecture:** Rust provides optional native binary inspection; Python provides the CLI, MCP server, routing, runtime discovery, and sandbox policy. Existing runtimes such as QEMU, Wine, and Rosetta perform guest execution. Chimera is not yet its own general-purpose CPU translator, universal emulator, or operating system.

### Release at a glance

| Scope | Recorded evidence |
|:--|:--|
| **6** binary format families | ELF, PE, Mach-O, APK, WASM, DOS MZ |
| **4** native wheel platforms | Linux x86-64, Linux ARM64, Windows x86-64, macOS ARM64 |
| **177** registered routes | Includes experimental and unsupported entries; not a compatibility guarantee |
| **21** valid execution receipts | Cover **17** distinct historically verified execution routes |
| **2** additional historical routes | WSL2 release documentation, separate from receipt files |
| **465** Python tests passing per explicit backend | Local Phase 3 verification, with 4 skipped per backend |
| **15** Rust tests passing | Locked workspace and minimum Rust compiler checks also passed |

### Execution in practice

<p align="center">
<img src="docs/assets/terminal-demo-rust-theme.gif" alt="Historical terminal replay of Chimera identifying ARM64 SQLite, selecting QEMU, and returning 3.45.1|42" width="100%">
</p>

*Restyled replay of an actual v1.5.0 Ubuntu/WSL2 execution: ARM64 SQLite on an x86-64 host via QEMU. Selected output fields and edited timing, not a new v1.7.0 benchmark. [Original recorded transcript](docs/assets/terminal-demo.json) · [Historical verification](docs/verification-v1.5.0.md).*

## Quick start

Choose a native wheel for the Rust-backed inspector, or the lightweight Python-only installation if you prefer a portable baseline. Both provide the same CLI and runtime orchestration; external execution runtimes have their own prerequisites.

### 1. Install the Rust-backed release

**Requires CPython 3.10+**. Select the wheel matching your host. The release uses Python's stable ABI (ABI3); no local Rust toolchain is needed for these prebuilt wheels.

| Host | v1.7.0 wheel |
|:--|:--|
| Linux x86-64 (glibc 2.34+) | [manylinux x86-64](https://github.com/Khushalzz/Chimera/releases/download/v1.7.0/chimera_exec-1.7.0-cp310-abi3-manylinux_2_34_x86_64.whl) |
| Linux ARM64 (glibc 2.34+) | [manylinux AArch64](https://github.com/Khushalzz/Chimera/releases/download/v1.7.0/chimera_exec-1.7.0-cp310-abi3-manylinux_2_34_aarch64.whl) |
| Windows x86-64 | [Windows AMD64](https://github.com/Khushalzz/Chimera/releases/download/v1.7.0/chimera_exec-1.7.0-cp310-abi3-win_amd64.whl) |
| macOS ARM64 | [Apple Silicon](https://github.com/Khushalzz/Chimera/releases/download/v1.7.0/chimera_exec-1.7.0-cp310-abi3-macosx_11_0_arm64.whl) |

Example for Linux x86-64:

```bash
python -m pip install https://github.com/Khushalzz/Chimera/releases/download/v1.7.0/chimera_exec-1.7.0-cp310-abi3-manylinux_2_34_x86_64.whl
chimera --version
python -I -c "from chimera import rust_core; print(rust_core.core_info())"
```

Use an isolated Python environment if your operating system manages system Python. See [release assets](https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0) and the [Rust backend guide](docs/phase3-rust-core.md).

### 2. Or use the dependency-free Python core

No Rust compiler or third-party Python runtime dependencies are required for the standard installation. Optional inspection dependencies and external runtimes are separate.

```bash
python -m pip install "git+https://github.com/Khushalzz/Chimera.git@v1.7.0"
chimera --version
chimera --help
```

Zero-clone usage with uv:

```bash
uvx --from git+https://github.com/Khushalzz/Chimera@v1.7.0 chimera --version
uvx --from git+https://github.com/Khushalzz/Chimera@v1.7.0 chimera inspect /path/to/artifact
```

The Git install uses Setuptools and does **not** compile the Rust extension. Install a native wheel or build with Maturin to use the Rust path. The commands above do not require Chimera to be published to PyPI.

### 3. Inspect, plan, and execute

On Linux with Bubblewrap installed and functional:

```bash
chimera inspect /bin/ls
chimera explain /bin/ls -- --version
chimera plan /bin/echo --backend native
chimera run /bin/echo --trust-input --sandbox=bwrap -- "hello from Chimera"
```

On Windows, using an OS-provided executable (trusted and **unsandboxed**):

```powershell
chimera inspect C:/Windows/System32/whoami.exe
chimera explain C:/Windows/System32/whoami.exe
chimera run C:/Windows/System32/whoami.exe --trust-input
```

Inspect and explain first. Only use `--trust-input` for a vetted, authorized artifact. Put guest arguments after `--`. Missing runtimes, disallowed routes, or unsatisfied policy may prevent execution.

### Command surface

| Command | Function |
|:--|:--|
| `chimera inspect` / `probe` | Read executable metadata without launching the guest. |
| `chimera explain` | Show deterministic route selection, prerequisites and admission. |
| `chimera plan` | Plan an explicitly requested backend without launching. |
| `chimera run` | Run an explicitly trusted artifact through one selected backend. |
| `chimera capabilities --matrix` | Evaluate the route registry against host capabilities and stored evidence. |
| `chimera capabilities --validate-receipts` | Validate recorded verification evidence. |
| `chimera setup` | Plan or explicitly apply scoped user-local Ubuntu runtime setup. |
| `chimera register-binfmt` | Inspect or dry-run Linux binfmt_misc registration policy. |
| `chimera mcp` / `chimera-mcp` | Start the local stdio MCP server. |

## Architecture

<p align="center">
<img src="docs/assets/architecture.svg" alt="Chimera architecture: CLI and MCP share backend selection; Rust and Python inspect artifacts into TargetSpec; host and execution policy inform routing to external runtimes" width="100%">
</p>

| Stage | Responsibility | Implementation |
|:--|:--|:--|
| Inspection | Identify executable format, architectures, metadata, dependencies, and warnings. | [Rust binary core](rust/crates/chimera-binary/) or [Python inspector](chimera/artifact_inspection.py) |
| Model | Return normalized inspection information through a typed contract. | [chimera-core](rust/crates/chimera-core/), [PyO3 bindings](rust/crates/chimera-bindings/), [Python bridge](chimera/rust_core.py) |
| Host intelligence | Detect platform, ISA, installed tools, runtime availability and capabilities. | [Host capabilities](chimera/host_capabilities.py), [runtime discovery](chimera/runtime_discovery.py) |
| Routing | Select an eligible execution path and surface refusals deterministically. | [Router](chimera/router.py) |
| Admission and launch | Enforce applicable execution policy, dispatch the selected backend, observe process results. | [Runner](chimera/runner.py), [sandbox](chimera/sandbox.py), platform adapters |
| Verification | Distinguish actual execution evidence from declared or unavailable routes. | [Mesh registry](chimera/mesh_registry.py), [lab](lab/), [receipts](evidence/) |
| Integration | Provide a common interface for developers and authorized local agents. | [CLI](chimera/__main__.py), [MCP server](chimera/mcp_server.py) |

The optional Rust candidate-ranking API is a foundation; the released execution router remains Python. A selected runtime is not silently replaced if it fails. Lab receipts record proof from designated verification workloads rather than treating every successful plan as execution evidence.

## Rust core

The v1.7.0 release introduces a bounded native inspection layer. It provides typed metadata, structured errors, read limits, and a stable Python interface without replacing the existing runtime mesh.

### Cargo workspace

| Crate | Purpose |
|:--|:--|
| [`chimera-core`](rust/crates/chimera-core/) | Typed artifact models, structured errors and candidate-ranking API. |
| [`chimera-binary`](rust/crates/chimera-binary/) | Read-only ELF, PE, Mach-O, APK, WASM and DOS metadata inspection. |
| [`chimera-bindings`](rust/crates/chimera-bindings/) | PyO3 ABI3 native extension, imported as `chimera._chimera_rust`. |

Rust 2021 edition · Rust 1.88 minimum · locked dependency graph. Uses Goblin, wasmparser, Serde, thiserror and PyO3. See [Cargo workspace](rust/Cargo.toml) and [lockfile](rust/Cargo.lock).

### Binary formats

| Format | Inspection scope | Execution boundary |
|:--|:--|:--|
| **ELF** | Class, endianness, architecture, headers and bounded dependency metadata. | Native Linux or an eligible external runtime; dynamic guests need compatible loaders/sysroots. |
| **PE** | Windows architecture, image metadata and bounded normal-import hints. | Windows native/OS emulation or Wine routes; optional Python parser can expose additional metadata. |
| **Mach-O** | Thin and universal slices, platform and dependency information. | Native macOS or scoped Rosetta and other adapters. |
| **APK** | ZIP directory metadata, native ABI hints; Python supplements manifest information. | Eligible Android/ADB/Emulator paths, subject to device and install policy. |
| **WASM** | Module/component recognition, WASI metadata and bounded parsing. | Scoped WASI preview1 runtime models; recognition does not imply executable support. |
| **DOS MZ** | DOS executable header metadata. | Scoped DOSBox routes; the verified guest fixture is a DOS `.COM` program, separate from MZ inspection. |

### Backend selection

| `CHIMERA_INSPECT_BACKEND` | Result |
|:--|:--|
| `auto` (default) | Use the Rust extension if importable; otherwise use Python. |
| `rust` | Require the native extension. Fail explicitly if unavailable. |
| `python` | Select the Python inspector, useful for selective-read ELF workloads. |

```bash
CHIMERA_INSPECT_BACKEND=rust chimera inspect ./app
CHIMERA_INSPECT_BACKEND=python chimera inspect ./app
```

PowerShell:

```powershell
$env:CHIMERA_INSPECT_BACKEND = "rust"
chimera inspect .\app.exe
Remove-Item Env:CHIMERA_INSPECT_BACKEND
```

A Rust parsing rejection is terminal for that request, not an invitation to retry through another parser. The default Rust input ceiling is 512 MiB; format-specific limits cover metadata strings, tables, and ZIP entries. The APK native inspection path does not extract members. Metadata and warnings are not proof that an artifact is safe or executable.

## Benchmarks

**Measured, not assumed.** Rust's current inspector has a native implementation, but not every workload benefits from it. The v1.7.0 performance record includes both favorable and unfavorable results.

<p align="center">
<img src="docs/assets/benchmarks.svg" alt="Warm ELF inspection benchmark on a logarithmic axis: 1 KiB Python 33.47 microseconds, Rust 31.01 microseconds; 32 MiB Python 33.59 microseconds, Rust 16.85 milliseconds" width="100%">
</p>

| Workload | Samples per backend | Python median | Rust median |
|:--|--:|--:|--:|
| Cold, 1 KiB ELF, first inspection | 12 | 2.92 ms | 3.41 ms |
| Cold, 32 MiB ELF, first inspection | 12 | 3.12 ms | 19.87 ms |
| Cold, 1 KiB ELF, subprocess wall | 12 | 78.52 ms | 82.60 ms |
| Cold, 32 MiB ELF, subprocess wall | 12 | 71.76 ms | 94.90 ms |
| Warm, 1 KiB ELF | 1,000 | 33.47 µs | **31.01 µs** |
| Warm, 32 MiB ELF | 40 | **33.59 µs** | 16.85 ms |
| Mixed batch throughput | 40 | **25,802 files/s** | 1,714 files/s |
| Cold, large ELF, peak process RSS | 12 | **15.11 MiB** | 47.00 MiB |

Measured on a Debian 13 x86-64 cloud VM (AMD EPYC 9V74, five visible CPUs), CPython 3.12.14, Rust 1.101.0; benchmark code commit `313f622`, on 2026-12-26. Both backends inspected the same synthetic 1 KiB dynamic ELF and its 32 MiB sparse, zero-padded counterpart. Cold means a new Python process, not an evicted OS page cache; mixed batches contain 31 small files and one large file. RSS includes the interpreter.

- **Small ELF:** warm Rust and Python latency is similar on this host (Rust ~7% lower).
- **Large ELF:** Rust is roughly 502× slower in the measured warm case because it reads the full bounded file while Python reads selected ranges.
- **Binding overhead:** a median 270 ns native `core_info_json` call; 2.02 µs raw Rust JSON inspection of the small ELF; 16.76 µs through the Python wrapper returning a TargetSpec.
- **Optimization target:** selective bounded Rust ELF reads, regression parity, lower peak memory and repeatable comparisons. This work is planned for v1.7.1, not a shipped optimization.

```bash
python scripts/benchmark_rust_inspection.py --rustc-version "$(rustc --version)" \
  --output evidence/phase3/inspection-benchmark.json
```

[Benchmark methodology](docs/phase3-benchmarks.md) · [Raw measurements](evidence/phase3/inspection-benchmark.json) · [Benchmark script](scripts/benchmark_rust_inspection.py)

These are metadata-inspection measurements, **not guest execution speed, game frame rates, CPU translation throughput, or native-versus-emulated application benchmarks**.

## Compatibility

The registry contains 177 route descriptors. It describes what is modeled, which runtimes are available, and whether a route has credible execution evidence. The actual host evaluation is authoritative.

```bash
chimera capabilities --matrix --all-hosts --format markdown
chimera capabilities --matrix --all-hosts --strict
chimera capabilities --validate-receipts
```

The registry uses **exactly five status labels**:

| Status | Meaning |
|---|---|
| **Verified** | Matching real execution evidence, with valid ancestry, for the relevant host context. |
| **Implemented but unverified** | Implemented route without matching live execution proof. |
| **Experimental** | Limited or exploratory route; not a production compatibility claim. |
| **Runtime unavailable** | Required runtime, device or host capability is missing on the evaluating machine. |
| **Unsupported** | Route is rejected or outside the supported scope. |

`--all-hosts` retains static status for other hosts. Historical cross-host receipts are reported separately and do not make a runtime available locally. See the [full compatibility report](docs/phase2-compatibility-report.md).

### 17 receipt-backed routes

These are **historically verified executions on the recorded hosts**, not 17 universally available routes. Every row links to a schema-1 receipt; 21 receipts include repeated Windows probes.

| Recorded host → target | Runtime | Proven workload / evidence |
|---|---|---|
| Windows x64 → Windows x64 | Native | OS console [`whoami.exe`](evidence/w8/github-actions/windows-x86_64-to-windows-x86_64-native__whoami.exe.json) / [`hostname.exe`](evidence/w8/github-actions/windows-x86_64-to-windows-x86_64-native__hostname.exe.json) |
| Linux x64 → Linux x64 | Native | [Self-authored static CLI fixture](evidence/w8/github-actions/linux-x86_64-to-linux-x86_64-native__hello-linux-x86_64-native.json) |
| Linux ARM64 → Linux ARM64 | Native | [Self-authored static CLI fixture](evidence/w8/github-actions/linux-aarch64-to-linux-aarch64-native__hello-linux-aarch64-native.json) |
| Linux x64 → Linux ARM64 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-aarch64-qemu__hello-linux-aarch64.json) |
| Linux x64 → Linux ARM32 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-arm-qemu__hello-linux-arm.json) |
| Linux x64 → Linux i386 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-i386-qemu__hello-linux-x86.json) |
| Linux x64 → Linux RISC-V 64 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-riscv64-qemu__hello-linux-riscv64.json) |
| Linux x64 → Linux MIPS64 | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-mips64-qemu__hello-linux-mips64.json) |
| Linux x64 → Linux PPC64LE | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-ppc64le-qemu__hello-linux-ppc64le.json) |
| Linux x64 → Linux S390X | QEMU-user | [Static CLI fixture](evidence/w8/github-actions/linux-to-linux-s390x-qemu__hello-linux-s390x.json) |
| Linux x64 → Windows x64 | Wine 9.0 | [Static PE CLI fixture](evidence/w8/github-actions/linux-x86_64-to-windows-x86_64-wine__hello-windows-x86_64.exe.json) |
| Linux x64 → Windows i386 | Wine 9.0 WoW64 | [Static PE CLI fixture](evidence/w8/github-actions/linux-x86_64-to-windows-i386-wine__hello-windows-x86.exe.json) |
| macOS ARM64 → macOS ARM64 | Native | [Mach-O CLI fixture](evidence/w8/github-actions/darwin-aarch64-to-macos-aarch64-mac-native__hello-macos-aarch64.json) |
| macOS ARM64 → macOS x64 | Rosetta 2 | [Mach-O CLI fixture](evidence/w8/github-actions/darwin-aarch64-to-macos-x86_64-rosetta-macos__hello-macos-x86_64.json) |
| Linux x64 → x86 QEMU-system probe | QEMU-system 8.2.2 TCG | [32-bit Multiboot bare-metal serial marker + expected exit 1](evidence/w5/linux-x86_64-to-linux-x86_64-qemu-system__guest-serial.json) |
| Linux x64 → DOS | DOSBox 0.74-3 | [Guest-written `RESULT.TXT`, exact bytes + exit 0](evidence/w9/linux-x86_64-to-dos-dosbox__dos-lab.json) |
| macOS ARM64 → iOS Simulator ARM64 | Xcode / `xcrun simctl` | [Self-authored app, stdout marker + exit 0, iOS 26.5.0](evidence/w7/darwin-aarch64-to-ios-simulator-aarch64__chimera-ios-sim.json) |

The QEMU-system route's registry ID uses `linux-x86_64`; its receipt proves a **32-bit bare-metal fixture**, not a full Linux boot or Linux application compatibility. DOSBox is verified by guest file bytes, never host stdout or exit status alone. The iOS receipt proves a Simulator fixture, not production app compatibility.

### 2 release-documented WSL2 routes (no schema-1 receipts)

| Recorded route | Workload | Evidence category |
|---|---|---|
| Windows → Linux x64 via WSL2 | `sha256sum` | [Historical v1.5.0 release documentation](docs/verification-v1.5.0.md) |
| Windows → Linux ARM64 via WSL2 + QEMU-user | ARM64 `sqlite3` | [Historical v1.5.0 release documentation](docs/verification-v1.5.0.md) |

Together with the 17 receipt-backed routes, these yield **19 historically verified route entries**, not 19 receipt-backed routes. Earlier [WSLg/DXVK graphics evidence](docs/gpu-preflight-proof.md) remains historical and is not a new mesh-wide game or graphics claim.

### Expanded mesh: integrations versus proof

The labels below describe scoped route families; individual route status is authoritative in `chimera capabilities`.

| Integration / model | Honest release scope |
|---|---|
| Native, QEMU-user, Wine | **Verified** executions above; additional host/ISA pairs are **Implemented but unverified**, **Experimental** or **Unsupported**. Dynamic guests need matching loaders/sysroots. |
| Android / ADB / Emulator | Scoped local adapters **Implemented but unverified**; Waydroid / Android Translation Layer **Experimental**; hosted AI execution and remote-TCP ADB **Unsupported**. |
| macOS / Rosetta / Darling / Lima / OrbStack | Native ARM64 + Rosetta fixture **Verified**; Lima routes **Implemented but unverified**; Darling and OrbStack **Experimental**. No Darling GUI guarantee. |
| Wine / WSL2 / DXVK / VKD3D-Proton | Wine CLI fixtures **Verified**; WSL2 historical documentation above; graphics inventory/bridge preflight is not game validation or native DirectX support. |
| QEMU-system / KVM / Hyper-V / AVF / microVM | Bare-metal TCG probe **Verified**; other routes **Implemented but unverified** or **Experimental**. A VM boot never proves in-guest application compatibility. |
| FEX / Box64 / Box86 / felix86 | Supported host pairs **Implemented but unverified**, with limited **Experimental** variants and explicit **Unsupported** pairs. Need ARM/RISC-V-host receipts. |
| iOS Simulator / physical device | ARM64 Simulator fixture **Verified**; other Simulator context **Implemented but unverified**; paired physical devices **Experimental**. DRM, iOS on Linux/Windows and full-system QEMU iOS **Unsupported**. |
| DOSBox | Exact guest-output fixture **Verified** historically; broader descriptors **Experimental**. Windows PE through DOSBox **Unsupported**. |
| WASM / WASI | WASI preview1 adapters **Implemented but unverified**; non-WASI and component/preview2 execution **Unsupported**. |
| BSD / illumos / Solaris | Guest-image/full-system modeling **Implemented but unverified** or **Experimental**; unsupported direct foreign-OS execution remains **Unsupported**. |
| App classification / runtime discovery | Read-only inspection, dependency hints, ranking and manual installation recommendations; not an additional execution backend or proof. |

Any otherwise eligible route may be **Runtime unavailable** on a machine missing its prerequisites. No claim is made for arbitrary applications, games, GUI workloads, production iOS apps or every one of the 177 descriptors.

## Runtime discovery and setup

```bash
python -m chimera.runtime_discovery --format markdown
python -m chimera.runtime_discovery --target-format ELF --guest-os linux --guest-arch aarch64 --policy balanced
chimera capabilities --matrix --all-hosts --format markdown
```

Discovery is read-only. Installation recommendations are manual; Chimera does not silently install runtimes or enable virtualization.

On supported Ubuntu 24.04 x64 hosts, the separate signed-package helper can provision user-local QEMU-user-static and minimal ARM64/RISC-V SQLite sysroots:

```bash
chimera setup --plan
chimera setup --trust-sources
chimera setup --trust-sources --latest-signed
```

Apply requires Ubuntu archive keyring, `apt-helper` and `dpkg-deb`; other distributions should use their own package manager. MCP setup apply additionally requires startup `--allow-setup`, `execute: true` and `trust_sources: true`.

## Connect your AI agent

Example stdio JSON configuration for clients using `mcpServers` (for example Claude Code `.mcp.json` or Cursor `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "chimera": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Khushalzz/Chimera@v1.7.0", "chimera-mcp", "--allow-root", "/path/to/approved/artifacts", "--allow-executable", "/path/to/approved/artifacts/my-app"]
    }
  }
}
```

For Codex (`config.toml`):

```toml
[mcp_servers.chimera]
command = "uvx"
args = ["--from", "git+https://github.com/Khushalzz/Chimera@v1.7.0", "chimera-mcp", "--allow-root", "/path/to/approved/artifacts", "--allow-executable", "/path/to/approved/artifacts/my-app"]
```

Use real absolute approved paths (forward-slash Windows paths are accepted). Omit `--allow-executable` for planning only. Never allow a filesystem root.

| MCP tool | Purpose |
|---|---|
| `inspect` | Offline binary metadata |
| `explain` | Deterministic route plan |
| `run` | Plan by default; execute only with explicit authorization |
| `setup` | Plan by default; offline setup only with explicit authorization |

See [SKILL.md](SKILL.md). Supported MCP protocol versions: 2025-11-25, 2025-06-18 and 2025-03-26.

## Security model

Chimera is a local execution tool, not a promise that an unknown executable is safe. Inspection does not launch the guest; execution is intentionally opt-in.

| Control | Boundary |
|:--|:--|
| Explicit trust | CLI requires `--trust-input`; MCP actual execution requires approval of the exact artifact and arguments plus `execute: true` and `trust_input: true`. |
| Filesystem scope | MCP requires approved roots and rejects a filesystem root; paths are checked for containment. |
| Integrity | Approved MCP executables are SHA-256 hashed on server startup and checked again before execution. |
| Process isolation | Supported non-graphics Linux native/QEMU-user MCP execution defaults to fail-closed Bubblewrap; missing sandbox prerequisites are refused. |
| Launch discipline | Bounded process execution, sanitized child environment, literal arguments and no shell; no implicit fallback after a selected runtime fails. |
| Setup policy | Runtime recommendations are read-only; explicit trust and authorization are required for supported setup apply. |

**Important:** Wine, WSL2, graphics, and experimental adapters are not protected by Chimera's supported Linux Bubblewrap sandbox. Other MCP routes require explicit consent to startup `--unsandboxed` mode. Do not use this mode to run untrusted software. The native parser's bounds reduce exposure to malformed inputs; they do not establish malware resistance or replace OS isolation.

See [sandbox implementation](chimera/sandbox.py), [MCP contract](SKILL.md), [runtime setup](docs/runtime-setup.md), and [compatibility report](docs/phase2-compatibility-report.md).

## Verification

Chimera tracks three distinct types of evidence: source-level regression tests, wheel installation tests, and observable guest execution. Passing one does not imply the others.

### Rust foundation — Phase 3

| Verification | Recorded result |
|:--|:--|
| Native Rust workspace | 15 tests passed, formatting, locked compile, strict Clippy |
| Minimum supported Rust | Locked all-targets check on Rust 1.88.0 |
| CPython with explicit Rust backend | 465 passed, 4 skipped |
| CPython with explicit Python backend | 465 passed, 4 skipped |
| Clean Python-only install | 443 passed, 26 skipped |
| Hosted Linux x86-64 / ARM64 | Both full regression suites and installed wheels |
| Hosted Windows x86-64 / macOS ARM64 | Portable inspection suites and installed wheels |

The [Phase 3 CI run](https://github.com/Khushalzz/Chimera/actions/runs/51931163005) passed all four platform jobs, plus minimum-Rust and Python-only checks at code checkpoint `3cc44d9`. These are recorded Phase 3 results; the live CI badge at the top reflects the current default branch. The four wheels are published in the [v1.7.0 release](https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0).

### External runtime mesh — Phase 2

The [cross-platform campaign](https://github.com/Khushalzz/Chimera/actions/runs/51819530953) passed Linux x86-64, Linux ARM64, Windows, QEMU-system, DOSBox, combined macOS native/Rosetta/iOS Simulator, and the matrix-report job at `580bbec`. The release record includes 21 validated receipts on 17 distinct routes. Two release-documented WSL2 routes are kept separately.

Each receipt records relevant host/runtime details, the workload and observable result, exit status, evidence commit and its limits. Historical receipts are retained as historical records; they do not assert current-host availability or arbitrary application support.

Three local Windows receipts mark privacy redactions while preserving output digests and execution metadata. Live QEMU-user tests may skip when their runtimes are unavailable; skips are not counted as live execution proof.

[Phase 3 verification record](docs/phase3-progress.md) · [Compatibility report](docs/phase2-compatibility-report.md) · [Receipt directory](evidence/) · [Rust workflow](.github/workflows/rust.yml) · [Lab workflow](.github/workflows/phase2-lab.yml)

## Build and develop

```bash
git clone https://github.com/Khushalzz/Chimera.git
cd Chimera
python -m pip install -e ".[dev]"
python -m pytest -q
```

Build the optional Rust wheel from source with Rust 1.88+ and Maturin:

```bash
python -m pip install maturin
maturin build --release --locked --out dist
python -m pip install --force-reinstall dist/*.whl
python -I -c "from chimera import rust_core; print(rust_core.load_extension().__file__)"
```

Workspace checks:

```bash
cd rust
cargo fmt --all --check
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Return to the repository root before running the Python suite. With the compiled extension installed, use both backends to check differential behavior:

```bash
CHIMERA_INSPECT_BACKEND=rust python -m pytest -q
CHIMERA_INSPECT_BACKEND=python python -m pytest -q
```

On PowerShell, set the equivalent environment variable before each test run. A normal `pip install .` builds the Python-only distribution. The release wheels include the native module and Python package under the same distribution name, `chimera-exec`.

### Repository structure

```text
rust/
  crates/
    chimera-core/        Typed models, errors, candidate ranking
    chimera-binary/      Bounded native metadata inspectors
    chimera-bindings/    PyO3 ABI3 extension
chimera/                 CLI, MCP, router, runtime adapters and sandbox policy
tests/                   Regression, differential and integration tests
lab/                     Self-authored runtime verification fixtures
evidence/                Execution receipts and measured benchmark samples
docs/                    Architecture, backend guides and release records
archive/lifter-research/ Historical translation research, outside default tests
```

## Roadmap

Chimera's long-term direction is a hybrid engine that can use its own verified native translation for carefully defined workloads as well as established external runtimes. The ambition is to move beyond orchestration incrementally, with measurable engineering milestones.

| Milestone | Direction | Status |
|:--|:--|:--|
| v1.6.0 — External runtime mesh | Unified routing, host discovery, compatibility matrix and live receipts. | Released |
| v1.7.0 — Rust core foundation | Optional bounded native inspector, ABI3 wheels and differential validation. | Released |
| v1.7.1 — Selective file reads | Remove the large-ELF whole-file reading cost; rebenchmark latency and memory. | Planned |
| Runtime evidence expansion | ARM/RISC-V CPU adapters, WASI, scoped guest systems, and broader real application tests. | Planned |
| Native translation laboratory | Define a guest ISA/ABI and supported instruction subset; test an IR and fail-closed translator against reference execution. | Research direction |
| Native code generation and caching | Lower proven regions to host instructions; validate state, faults, memory, and ABI; explore AOT cache and bounded JIT. | Proposed research |
| Hybrid execution | Admit native translated regions only where differential correctness and isolation requirements are satisfied; retain explicit external routes. | Proposed research |

```mermaid
flowchart LR
    A[Guest bytes] --> B[Bounded decode]
    B --> C[Typed IR]
    C --> D[Verified lowering]
    D --> E[Host native code]
    E --> F[Differential oracle]
    B -. Unsupported .-> G[Explicit refusal]
    F -. Divergence .-> G
```

*Conceptual future translator, not the v1.7.0 execution pipeline.* Before any native translation claim, establish a documented ISA subset, reference execution, register/flag and memory semantics, ABI handling, fault and permission checks, reproducible correctness fixtures, and separate performance measurements. Prior research remains excluded from the released core; native translation is currently reported as false by the Rust core.

[Full roadmap](docs/feature-roadmap.md) · [Native translation research boundaries](docs/phase3-native-translation.md) · [Historical lifter tree](archive/lifter-research/)

## Documentation

| Area | Reference |
|:--|:--|
| Releases | [v1.7.0 release notes](docs/release-v1.7.0.md), [v1.6.0 release notes](docs/release-v1.6.0.md), [Changelog](CHANGELOG.md) |
| Rust | [Core guide](docs/phase3-rust-core.md), [Verification](docs/phase3-progress.md), [Benchmarks](docs/phase3-benchmarks.md) |
| Binary inspection | [Artifact metadata](docs/artifact-inspection.md) |
| Runtime mesh | [Compatibility report](docs/phase2-compatibility-report.md), [Backend guide](docs/compatibility-backends.md), [CPU adapters](docs/accelerated-cpu.md) |
| Platform adapters | [Android](docs/android-local.md), [Wine](docs/wine.md), [Wine prefixes](docs/wine-prefixes.md), [Mach-O and microVM](docs/macho-microvm-adapters.md), [DXVK](docs/d3d11-dxvk.md) |
| Setup and integration | [Runtime setup](docs/runtime-setup.md), [binfmt policy](docs/binfmt.md), [MCP contract](SKILL.md) |
| Research | [Roadmap](docs/feature-roadmap.md), [Native translation](docs/phase3-native-translation.md) |

### Contributing

Start with a reproducible workload, host/guest architecture, runtime version and expected observable output. Prefer self-authored fixtures for verification. Include the exact command, test result and relevant evidence rather than marking a route verified merely because it compiles. Preserve existing safety controls, keep research separate from released behavior, and document limits as clearly as successes.

Report issues or feature proposals through [GitHub Issues](https://github.com/Khushalzz/Chimera/issues).

---

<div align="center">

<img src="docs/assets/logo.svg" alt="Chimera" width="62">

**CHIMERA** · Binary-first execution

[Release](https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0) · [Source](https://github.com/Khushalzz/Chimera) · [Roadmap](docs/feature-roadmap.md)

</div>
