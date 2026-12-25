# Chimera v1.5.0 — Binary-First Local Execution Orchestrator & MCP Server

Chimera inspects local executables (ELF, PE, Mach-O, APK), detects available
host runtimes, selects one deterministic execution backend, and exposes the
same inspection, routing, and sandboxed execution workflow over a local stdio
Model Context Protocol (MCP) server.

**Scope honesty:** Chimera orchestrates mature external runtimes (`native`,
`qemu-user`, `Wine`, `WSL2`, and diagnostic/experimental adapters for Vulkan,
DXVK, FEX/Box64/felix86, Darling, Android, and microVMs). It is not a universal
OS compatibility guarantee or a hosted service.

## Install

Requires **Python 3.10+**. The core CLI, router, and MCP server have **zero
third-party Python runtime dependencies** (pure Python standard library).

```bash
# Editable install from a local checkout
pip install -e .

# Optional format inspection extras (PE import tables, Android AXML)
pip install -e ".[inspect,android]"

# Run the MCP server directly with uvx (no manual clone needed)
uvx --from git+https://github.com/Khushalzz/Chimera chimera-mcp --allow-root /path/to/artifacts
```

## Quick start (CLI)

```bash
chimera --help
chimera inspect /bin/ls
chimera explain /bin/ls -- --version
chimera run /bin/echo --trust-input --sandbox=bwrap -- "hello from sandbox"
```

- `inspect` (alias `probe`): Offline format/ISA/ABI metadata. Never executes the binary.
- `explain`: Deterministic route selection and dependency hints. Never launches the guest.
- `run`: Executes one selected backend. Requires `--trust-input` and strips sensitive host environment variables (`HOME`, `WSL_INTEROP`, `WSLENV`, `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `APPDATA`, `LOCALAPPDATA`, and caller secrets) by default.
  - On Linux, pass `--sandbox=bwrap` for non-graphics native ELF and QEMU-user routes to isolate the guest with Bubblewrap (`--unshare-all --die-with-parent --new-session --clearenv`, read-only system binds, fresh `--tmpfs /tmp`, no `$HOME`, no network).
- `plan`: Explicit `--backend` dry-run planning.
- `mcp` (or `chimera-mcp`): Local stdio MCP server.
- `setup`: Optional Ubuntu 24.04 (Noble) host helper for user-local `qemu-user-static` + minimal ARM64/RV64 SQLite rootfs.
- `register-binfmt`: Dry-run Linux `binfmt_misc` policy inspection.

## MCP agent integration

Drop-in configuration for Claude Code (`.mcp.json`) or Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "chimera": {
      "command": "uvx",
      "args": [
        "--from", "git+https://github.com/Khushalzz/Chimera",
        "chimera-mcp",
        "--allow-root", "/path/to/approved/artifacts",
        "--allow-executable", "/path/to/approved/artifacts/my-app"
      ]
    }
  }
}
```

For Codex (`config.toml`):

```toml
[mcp_servers.chimera]
command = "uvx"
args = [
  "--from", "git+https://github.com/Khushalzz/Chimera",
  "chimera-mcp",
  "--allow-root", "/path/to/approved/artifacts",
  "--allow-executable", "/path/to/approved/artifacts/my-app"
]
```

See [SKILL.md](SKILL.md) for the full agent workflow.

| Tool | Behavior |
|---|---|
| `inspect` | Offline binary metadata (`format`, `architectures`, `dependencies`, `graphics_apis`). No guest execution. |
| `explain` | Deterministic route plan without launching the guest. |
| `run` | Plans by default. Actual execution requires startup `--allow-executable` (SHA-256 verified before launch), `execute: true`, and `trust_input: true`. **Requires a supported Linux route with `bwrap` by default**, otherwise execution is refused. Pass `--unsandboxed` at server startup only to explicitly opt out, including on non-Linux hosts. Plans do not require a sandbox. |
| `setup` | Prints the optional Ubuntu Noble runtime plan by default (accepts `arguments: null`). Offline apply requires `--allow-setup`, `execute: true`, and `trust_sources: true`. |

## Optional Ubuntu Noble runtime helper (`chimera setup`)

`chimera setup` is an **optional Ubuntu 24.04 (Noble) x86-64 helper** (requiring
Ubuntu's archive keyring, `apt-helper`, and `dpkg-deb`). On Debian, Fedora,
Arch, or other Linux distros, install `qemu-user` and guest libraries with your
system package manager instead.

```bash
chimera setup --plan
chimera setup --trust-sources                 # pinned Ubuntu Noble recipe
chimera setup --trust-sources --latest-signed # resolve latest GPG-signed Noble packages
```

## Compatibility scope

| Capability | Status |
|---|---|
| ELF / PE / Mach-O / APK inspection | Offline header and direct dependency/graphics hints. |
| Native Linux ELF & Windows PE | Same-ISA local execution with sanitized env and optional Linux `bwrap` sandbox. |
| QEMU-user (`aarch64`, `riscv64`) | Verified dynamic/static guest execution with explicit or registered sysroot. |
| Wine & DXVK (Linux x86-64) | Owner-private per-app durable Wine prefixes (`--fresh-prefix` for disposable state); DXVK D3D11-to-Vulkan bridge. |
| WSL2 & chained WSL2 + QEMU | Windows host routing into registered local WSL2 distros. |
| FEX / Box64 / felix86 / Darling / Android / microVM | Conservative preflight adapters; require locally provisioned runtimes and are not bundled. |
| MCP stdio server | Standard MCP `2025-11-25` / `2025-06-18` / `2025-03-26` with `outputSchema`, default Linux `bwrap` sandbox, and automated CI tests. |

## Development & testing

```bash
pip install -e ".[dev]"
pytest -q
```

## Archived binary-translation research

The earlier experimental custom x86-64/AArch64 CPU lifter, typed IR, SMT
verifier, and LLVM DBT research code, tests, examples, benchmarks, and wave
notes are preserved in [`archive/lifter-research/`](archive/lifter-research/)
and excluded from default `pytest` runs.
