# Chimera v2.0 — Handover / Continuation

## Where things live

- Repo: https://github.com/Khushalzz/Chimera
- Integration branch: `v2/android-recompiler` (pushed from WSL `~/chimera`).
- Worker branches: `v2/worker-a-linux`, `v2/worker-b-windows`.
- `main` remains v1.7.0 (`10ba1dc`) and must not receive v2 development commits.

## Environment (WSL2 Ubuntu 24.04, user `etamania`)

```bash
# Python reference oracle deps
~/venvs/lifter/bin/python -m unittest discover -s tests -v   # run inside v2/lifter/
# Zig cross compiler (0.17.1) from venv package:
~/venvs/lifter/lib/python3.12/site-packages/ziglang/zig
# QEMU-user oracles
qemu-aarch64 --version
# Rust
~/.cargo/bin/cargo --version   # 1.88.0
```

From the Windows host, scripts are piped into WSL through `wsl_run.py` (base64) to avoid
`wsl.exe` quote/heredoc mangling. File tools can access WSL paths via `\\wsl$\Ubuntu\...`.

## Recovering the archived lifter

The archived lifter tree is `archive/lifter-research/` on `main` but is **missing** `chimera/__main__.py`,
`chimera/runner.py`, `chimera/metadata.py` (left behind by `7010b7d`). The complete tree is at commit
`61113d6460851e469bd3572de4cfa5685ea522a9`, restored verbatim to `v2/lifter/`.

## Exact continuation commands

```bash
# Baseline tests (v2/lifter)
cd ~/chimera/v2/lifter && PATH="$HOME/.local/bin:$PATH" ~/venvs/lifter/bin/python -m unittest discover -s tests -v

# musl probes
cd ~/chimera/v2/lifter && ~/venvs/lifter/bin/python scripts/probe_libc_string.py --out /tmp/probe-string
cd ~/chimera/v2/lifter && ~/venvs/lifter/bin/python scripts/probe_libc_owned.py --out /tmp/probe-owned

# Rust workspace
cd ~/chimera/rust && ~/.cargo/bin/cargo test --workspace --locked
```

## Known external blocker

No physical ARM64 Android device or ADB connection is available in this session. The `v2.0.0-preview.1`
release criteria require physical Android/Termux execution evidence; do not publish a release claiming it.
