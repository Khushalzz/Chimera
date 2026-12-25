---
name: chimera
description: Inspect local executable metadata, explain deterministic CHIMERA routing, and run explicitly approved local artifacts (sandboxed with bwrap on Linux by default) or plan offline user-local runtime setup through the CHIMERA stdio MCP server.
---

# CHIMERA local MCP (v1.6.0)

Use the four named tools `inspect`, `explain`, `run`, and `setup`. This is local
external-backend orchestration, not a universal OS compatibility guarantee. Use
it only for user-owned, vetted, or explicitly authorized binaries.

## Connect deliberately

Install once or run via `uvx` (zero third-party runtime dependencies for core
routing and MCP):

```json
{
  "mcpServers": {
    "chimera": {
      "command": "uvx",
      "args": [
        "--from", "git+https://github.com/Khushalzz/Chimera@v1.6.0",
        "chimera-mcp",
        "--allow-root", "/path/to/approved/artifacts",
        "--allow-executable", "/path/to/approved/artifacts/my-app"
      ]
    }
  }
}
```

Example Codex stdio configuration (`config.toml`):

```toml
[mcp_servers.chimera]
command = "uvx"
args = [
  "--from", "git+https://github.com/Khushalzz/Chimera@v1.6.0",
  "chimera-mcp",
  "--allow-root", "/path/to/approved/artifacts",
  "--allow-executable", "/path/to/approved/artifacts/my-app"
]
```

Or after `pip install -e .` / `pipx install git+https://github.com/Khushalzz/Chimera`,
invoke `chimera-mcp` directly as `command`.

- Omit `--allow-executable` for planning-only mode (`inspect`, `explain`, dry-run `run`, `setup --plan`).
- `--allow-root` may be repeated; filesystem root `/` is refused.
- Approved executables are SHA-256 hashed at startup and re-verified before execution.
- MCP `run` requires a supported non-graphics native Linux ELF or QEMU-user route with Bubblewrap (`bwrap --unshare-all --die-with-parent --new-session --clearenv`) by default. Other routes or missing `bwrap` are refused; pass `--unsandboxed` at server startup only with explicit user approval to opt out.

## Workflow and tool fields

1. `inspect`: `{"path": "/approved/app"}` — Read offline ELF/PE/Mach-O/APK metadata without launching the guest.
2. `explain`: `{"path": "/approved/app", "args": ["literal argument"]}` — Deterministic backend selection and preflight without guest launch.
3. `run`: Plans by default. Actual execution requires startup `--allow-executable`, explicit user approval of exact arguments, `"execute": true`, and `"trust_input": true`. `timeout_seconds` is `1`–`120` (default `30`). No shell, implicit retry, or fallback.
4. `setup`: `{"guest_arches": ["aarch64", "riscv64"]}` (or `null` arguments) — Prints pinned Ubuntu Noble runtime plan by default. Actual offline apply requires server `--allow-setup`, `"execute": true`, and `"trust_sources": true`.

## Wire behavior

Newline-delimited UTF-8 JSON-RPC 2.0 over stdio supporting MCP protocol versions
`2025-11-25`, `2025-06-18`, and `2025-03-26` (`initialize`, `notifications/initialized`,
`ping`, `tools/list`, `tools/call`). All tools declare `outputSchema` and emit both
JSON text content and `structuredContent` on `2025-06-18`+.
