<div align="center">
  <img src="docs/assets/banner.svg" alt="CHIMERA — Break the architecture barrier" width="100%">
  <p><b>A deterministic cross-platform execution orchestration engine and sandboxed MCP server.</b></p>
  <p>v1.7.0 · Rust Core Foundation</p>
  <a href="https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0"><img src="https://img.shields.io/badge/version-1.7.0-818cf8?style=flat-square" alt="Version 1.7.0"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-22d3ee?style=flat-square" alt="Python 3.10+">
  <a href="https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml"><img src="https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml/badge.svg?branch=main" alt="Live core CI on main"></a>
  <img src="https://img.shields.io/badge/MCP-ready-818cf8?style=flat-square" alt="MCP ready">
  <p><a href="#quick-start">Quick start</a> · <a href="#connect-your-ai-agent">MCP</a> · <a href="#compatibility">Compatibility</a> · <a href="docs/feature-roadmap.md">Roadmap</a> · <a href="CHANGELOG.md">Changelog</a></p>
</div>

---

Different binary formats. Different CPU architectures. Different runtimes. **One execution interface.**

Chimera inspects local artifacts, discovers host capabilities, and deterministically selects an execution backend. It orchestrates existing external runtimes; it is not a universal emulator, OS replacement, or guarantee that arbitrary applications will work.

**Release evidence:** 177 registered route descriptors · 21 valid execution receipts · 17 distinct receipt-backed routes · 2 additional release-documented WSL2 routes, kept separate. Availability and verification are host-specific.

```bash
chimera inspect ./app.exe
chimera explain ./app.exe
chimera run ./app.exe --trust-input
```

<p align="center"><img src="docs/assets/terminal-demo.gif" alt="Historical v1.5.0 terminal recording: inspect, explain, and run ARM64 SQLite through QEMU" width="860"></p>

<sub>Historical terminal recording from v1.5.0. <a href="docs/assets/terminal-demo.json">Original transcript</a>.</sub>

## Why Chimera?

| | Capability |
|---|---|
| **Inspect** | Offline ELF, PE, Mach-O and APK metadata; additional app/bundle, DOS and WASM classification where supported. |
| **Explain** | Deterministic routing, dependencies, graphics hints and clear refusal reasons without guest execution. |
| **Execute** | Native, QEMU-user, Wine, WSL2 and explicitly scoped runtime adapters. |
| **Discover** | Unified runtime inventory, policy-based ranking and manual installation recommendations. |
| **Integrate** | Four bounded local MCP tools for coding agents. |
| **Control** | Explicit trust, digest checks, sanitized child environments and supported Linux sandboxing. |

## Quick start

Python 3.10+. The Python-only install below has **no third-party Python runtime dependencies**. Optional runtimes and toolchains are installed separately.

```bash
git clone https://github.com/Khushalzz/Chimera.git
cd Chimera
git checkout v1.7.0
python -m pip install -e .
chimera --version
chimera --help
```

### Optional Rust inspector

Download the wheel for your host from the [v1.7.0 release](https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0) and install it with `python -m pip install /path/to/chimera_exec-1.7.0-….whl`. The CPython 3.10+ ABI3 wheels cover Linux x86-64, Linux ARM64, Windows x86-64, and macOS ARM64. The wheel enables bounded ELF, PE, Mach-O, APK, WASM, and DOS metadata inspection with structured errors. Existing runtime routing and execution still use the runtime mesh.

The wheel defaults to the Rust inspector. On the benchmark host, warm inspection of a 32 MiB ELF took 16.85 ms in Rust and 33.59 µs in Python because the Rust inspector reads the full file. Select Python explicitly for workloads that benefit from selective reads.

```bash
CHIMERA_INSPECT_BACKEND=python chimera inspect ./app
```

On PowerShell, set `$env:CHIMERA_INSPECT_BACKEND = "python"` before running the command. See the [backend guide](docs/phase3-rust-core.md), [measured results](docs/phase3-benchmarks.md), and [v1.7.1 plan](docs/feature-roadmap.md).

### Zero-clone with uvx

Run the pinned Git release without a manual clone; this does not depend on a PyPI publication:

```bash
uvx --from git+https://github.com/Khushalzz/Chimera@v1.7.0 chimera --version
uvx --from git+https://github.com/Khushalzz/Chimera@v1.7.0 chimera-mcp --allow-root /path/to/approved/artifacts
```

Replace approved-path placeholders with real absolute directories. The second command starts a stdio server and waits for MCP requests; it is not a one-shot command.

### CLI examples

On Linux with a working [Bubblewrap](https://github.com/containers/bubblewrap) installation:

```bash
chimera inspect /bin/ls
chimera explain /bin/ls -- --version
chimera plan /bin/echo --backend native
chimera run /bin/echo --trust-input --sandbox=bwrap -- "hello from Chimera"
chimera capabilities --matrix --all-hosts --strict
chimera capabilities --validate-receipts
```

On Windows, using an OS-provided console executable (trusted, **unsandboxed**):

```powershell
chimera inspect C:/Windows/System32/whoami.exe
chimera explain C:/Windows/System32/whoami.exe
chimera run C:/Windows/System32/whoami.exe --trust-input
```

Install optional inspection dependencies with `python -m pip install -e ".[inspect,android]"`. Put guest arguments after `--`. Planning, inspection, compilation and runtime version checks are not execution proof.

## How it works

<p align="center"><img src="docs/assets/architecture.svg" alt="Preserved core architecture: CLI and MCP, inspection, host detection and deterministic routing" width="900"></p>

The original core diagram is retained; the external mesh extends it as follows:

```mermaid
flowchart TD
    CLI[Developer CLI] --> I[Offline artifact inspection]
    MCP[Local sandboxed MCP] --> I
    I --> H[Host capabilities and runtime discovery]
    H --> R[Deterministic routing and admission]
    R --> N[Native / QEMU-user / Wine / WSL2]
    R --> A[Android / Apple runtime adapters]
    R --> V[QEMU-system / virtualization / microVM]
    R --> X[Accelerated translators / DOS / WASI]
    N --> E[Bounded observation and execution receipts]
    A --> E
    V --> E
    X --> E
    E --> M[Compatibility registry: evidence separate from availability]
```

An adapter's presence does not mean it can execute on this host or that its workload has been verified. There is no automatic fallback, implicit trust or automatic runtime installation.

## Compatibility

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

## Execution boundaries and known limitations

- MCP execution requires startup executable allowlisting, digest re-verification, `execute: true` and `trust_input: true`. Supported non-graphics Linux native/QEMU-user routes default to fail-closed Bubblewrap; other routes require explicit startup `--unsandboxed` approval.
- CLI execution requires `--trust-input`. Supported non-graphics Linux routes can use `--sandbox=bwrap`; Wine, WSL2 bridges, graphics and experimental adapters are not protected by that sandbox.
- Allowed-root enforcement, path containment, sanitized child environments, bounded timeouts and no-shell launches remain in place. These controls do not make untrusted software safe.
- KVM/Hyper-V/AVF, accelerated translators, WASI and foreign-OS guest-image routes lack the relevant live receipts. Physical iOS devices remain **Experimental**.
- The development Windows environment cannot run the blocked WSL executable; no bypass or fresh WSL2 receipt is claimed.
- Ubuntu 24.04 lab toolchains did not produce a LoongArch64 fixture. Graphics checks inventory capabilities; they do not enumerate every GPU feature or establish game compatibility.
- Three local Windows receipts have explicitly marked privacy redactions of personal paths and host/account output, retaining original output digests and execution metadata. Hosted Windows receipts provide unredacted route proof. Evidence commit SHAs are unchanged.

## Verification and development

- [Full cross-platform campaign 51819530953](https://github.com/Khushalzz/Chimera/actions/runs/51819530953): Linux x64, Linux ARM64, Windows, QEMU-system, DOSBox and combined macOS native + Rosetta + iOS Simulator, plus matrix-report — all green.
- [Pre-release main core CI 51821697722](https://github.com/Khushalzz/Chimera/actions/runs/51821697722): Python 3.10 / 3.11 / 3.12, CLI, regression tests and live sandboxed stdio MCP — all green.
- [Core CI on current main](https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml), [receipt files](evidence/), [compatibility report](docs/phase2-compatibility-report.md), [v1.7.0 release notes](docs/release-v1.7.0.md) and [changelog](CHANGELOG.md).
- Final local release regression: **428 passed, 15 skipped, 402 subtests passed, zero failures**; unittest **443 tests OK (15 skipped)**. Three tests were added to the 425-pass stabilization baseline to verify release metadata.

```bash
python -m pip install -e ".[dev]"
pytest -q
```

The [brand assets](docs/assets/) retain the [transparent logo](docs/assets/logo.svg), dark banner, terminal demo and original architecture diagram. The [roadmap](docs/feature-roadmap.md) separates future runtime verification from [archived translation research](archive/lifter-research/), which is excluded from default tests. No Rust migration or next development phase is part of this release.

---

<div align="center"><b>Different architectures. One execution layer.</b></div>
