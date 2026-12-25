<div align="center">
  <img src="docs/assets/banner.svg" alt="CHIMERA — Break the architecture barrier. A deterministic cross-platform execution router and sandboxed MCP server." width="100%">
  <p><b>A deterministic cross-platform execution router and sandboxed MCP server.</b></p>
  <img src="https://img.shields.io/badge/version-1.5.0-818cf8?style=flat-square" alt="Version 1.5.0">
  <img src="https://img.shields.io/badge/Python-3.10%2B-22d3ee?style=flat-square" alt="Python 3.10+">
  <img src="https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI">
  <img src="https://img.shields.io/badge/MCP-ready-818cf8?style=flat-square" alt="MCP ready">
  <p><a href="#quick-start">Quick start</a> · <a href="#connect-your-ai-agent">MCP</a> · <a href="#compatibility">Compatibility</a> · <a href="docs/feature-roadmap.md">Roadmap</a></p>
</div>

---

Different binary formats. Different CPU architectures. Different runtimes. **One execution interface.**

Chimera inspects executables, discovers host capabilities and deterministically selects one local execution backend. Use it from your terminal or connect it directly to your coding agent through MCP.

```bash
chimera inspect ./app.exe
chimera explain ./app.exe
chimera run ./app.exe --trust-input
```

<p align="center"><img src="docs/assets/terminal-demo.gif" alt="Recorded Chimera v1.5.0 terminal demo: inspect, explain, and execute ARM64 SQLite through QEMU" width="860"></p>

<sub>Replay of real CLI output captured on the verified release; selected JSON fields, abbreviated local paths. <a href="docs/assets/terminal-demo.json">View transcript</a>.</sub>

## Why Chimera?

| | Capability |
|---|---|
| **Inspect** | Read ELF, PE, Mach-O and APK metadata without executing them. |
| **Route** | Select a deterministic backend based on binary metadata and host capabilities. |
| **Execute** | Orchestrate native execution, QEMU-user, Wine and WSL2. |
| **Integrate** | Give coding agents a shared interface through a local MCP server. |
| **Control** | Explicit execution trust, sanitized environments and supported Linux sandboxing. |

## Quick start

Requires Python 3.10+. The core has no third-party Python runtime dependencies.

```bash
git clone https://github.com/Khushalzz/Chimera.git
cd Chimera
pip install -e .
```

Or start the MCP server without a manual clone (requires `uvx`):

```bash
uvx --from git+https://github.com/Khushalzz/Chimera chimera-mcp --allow-root /path/to/artifacts
```

On Linux with a working [Bubblewrap](https://github.com/containers/bubblewrap) installation:

```bash
chimera inspect /bin/ls
chimera explain /bin/ls -- --version
chimera run /bin/echo --trust-input --sandbox=bwrap -- "hello from Chimera"
```

Install optional PE and Android inspection dependencies with `pip install -e ".[inspect,android]"`. External execution runtimes must be available locally.

## How it works

<p align="center"><img src="docs/assets/architecture.svg" alt="Chimera CLI and MCP feed inspection, host detection, and deterministic routing to Native, QEMU, Wine, and WSL2" width="900"></p>

<details>
<summary>Mermaid architecture source</summary>

```mermaid
flowchart TD
    CLI[Developer CLI] --> I[Binary inspection]
    MCP[AI agent / MCP] --> I
    I --> H[Host capability detection]
    H --> R[Deterministic runtime router]
    R --> N[Native]
    R --> Q[QEMU-user]
    R --> W[Wine]
    R --> S[WSL2 / WSL2 + QEMU]
```

</details>

Inspect and explain never launch the guest. Run executes the selected backend only after explicit trust is supplied.

## Compatibility

| Capability | Scope |
|---|---|
| ELF, PE, Mach-O, APK | Offline header inspection; `explain` adds direct dependency and graphics hints |
| Native ELF / PE | Same-ISA execution on supported hosts |
| ARM64 / RISC-V | QEMU-user with appropriate guest sysroot |
| Windows applications on Linux | Wine; durable per-app prefixes (`--fresh-prefix` for disposable state); DXVK bridge where supported |
| Linux applications on Windows | WSL2 and chained WSL2 + QEMU |
| FEX, Box64, felix86, Darling, Android, microVM | Experimental or diagnostic preflight adapters |

Chimera orchestrates existing runtimes; it does not promise arbitrary binary compatibility. Graphics and guest support depend on the host, installed runtimes and application requirements.

## Verified Execution Matrix (v1.5.0)

Release snapshot: [`8c1074b`](https://github.com/Khushalzz/Chimera/commit/8c1074b4ea738885945351bbffebe8d9423994c3). [Local verification receipts](docs/verification-v1.5.0.md) (separate from CI):

| Host → target | Runtime | Verified workload |
|---|---|---|
| Linux x86-64 → ARM64 / RISC-V Linux | QEMU-user + `~/.chimera` sysroots | `sqlite3` (both ISAs) |
| Linux x86-64 → Windows CLI PE | Wine, durable prefix | `7z.exe` (no timeout override) |
| Windows → Linux x86-64 | WSL2 | `sha256sum` |
| Windows → Linux ARM64 | WSL2 + QEMU-user | ARM64 `sqlite3` |
| WSL2 Linux (WSLg) → Vulkan | Lavapipe software rendering | `vkcube` ([recorded GPU proof](docs/gpu-preflight-proof.md)) |
| WSL2 Linux (WSLg) → DirectX 11 compute | Wine → DXVK → Lavapipe | Microsoft DirectXTex, DirectCompute 5.0 |

**CI verification:** [79 pytest tests passing, 3 skipped, 34 subtests passing; 3/3 CI jobs green (Python 3.10–3.12)](https://github.com/Khushalzz/Chimera/actions/runs/51769039162). MCP `run` defaults to fail-closed Linux `bwrap` sandboxing; CI exercises real stdio MCP and sandboxed execution. The local matrix was run separately on a Windows/WSL2 host; CI does not reproduce all six routes.

## Connect your AI agent

For Claude Code (`.mcp.json`) or Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "chimera": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Khushalzz/Chimera", "chimera-mcp", "--allow-root", "/path/to/approved/artifacts", "--allow-executable", "/path/to/approved/artifacts/my-app"]
    }
  }
}
```

For Codex (`config.toml`):

```toml
[mcp_servers.chimera]
command = "uvx"
args = ["--from", "git+https://github.com/Khushalzz/Chimera", "chimera-mcp", "--allow-root", "/path/to/approved/artifacts", "--allow-executable", "/path/to/approved/artifacts/my-app"]
```

| MCP tool | Purpose |
|---|---|
| `inspect` | Read binary metadata offline |
| `explain` | Determine the execution route |
| `run` | Plan or explicitly authorize execution |
| `setup` | Plan or explicitly authorize runtime setup |

See [SKILL.md](SKILL.md) for the agent workflow. MCP supports protocol versions 2025-11-25, 2025-06-18 and 2025-03-26.

## Execution boundaries

MCP execution defaults to planning. Actual execution requires a startup executable allowlist (SHA-256 verified), `execute: true`, `trust_input: true`, and a supported Linux Bubblewrap route unless the operator explicitly starts the server with `--unsandboxed`. CLI execution requires `--trust-input`; supported non-graphics Linux native and QEMU routes can use `--sandbox=bwrap`. Child processes receive an allowlisted environment, with selected runtime and display variables where required. Bubblewrap is not available for graphics, Wine, WSL2 bridges or experimental adapters. These controls are not a guarantee of safe execution of untrusted software.

## Runtime setup

On Ubuntu 24.04 x86-64, Chimera can provision user-local QEMU-user-static and minimal ARM64/RISC-V SQLite rootfs using signed Ubuntu packages:

```bash
chimera setup --plan
chimera setup --trust-sources
chimera setup --trust-sources --latest-signed
```

Requires Ubuntu archive keyring, `apt-helper` and `dpkg-deb`. Other distributions should use their own package manager. MCP setup apply additionally requires `--allow-setup`, `execute: true` and `trust_sources: true`.

## Command reference

| Command | Purpose |
|---|---|
| `inspect` / `probe` | Offline metadata |
| `explain` | Route selection and dependency hints |
| `run` | Execute a selected backend |
| `plan` | Explicit backend dry run |
| `mcp` / `chimera-mcp` | Local stdio server |
| `setup` | Optional Ubuntu runtime helper |
| `register-binfmt` | Dry-run Linux binfmt policy inspection |

## Development and research

```bash
pip install -e ".[dev]"
pytest -q
```

The [brand assets](docs/assets/) include a [transparent logo](docs/assets/logo.svg) and terminal demo. Explore the [feature roadmap](docs/feature-roadmap.md) and [archived binary-translation research](archive/lifter-research/) (experimental CPU lifters, typed IR, SMT verification and LLVM DBT; excluded from default tests).

---

<div align="center"><b>Different architectures. One execution layer.</b></div>
