# Chimera v2.0 — Progress Log

## 2026-12-26

### Branch & recovery (Main)
- Created `v2/android-recompiler` from `main` @ `10ba1dc` (v1.7.0). `main` untouched.
- Recovered complete archived lifter from commit `61113d6460851e469bd3572de4cfa5685ea522a9`
  into `v2/lifter/` (commit `f1b0bbe`). Reason: `7010b7d` archive quarantine moved the lifter into
  `archive/lifter-research/` but left `chimera/__main__.py`, `chimera/runner.py`, `chimera/metadata.py`
  at the repository root; running the archived tests without them produces 33+ `No module named 'chimera.__main__'`.
- `archive/lifter-research/` preserved unchanged.
- Created isolated worker worktrees/branches:
  - Worker A: `v2/worker-a-linux` @ `~/worktrees/worker-a`
  - Worker B: `v2/worker-b-windows` @ `~/worktrees/worker-b`
- WSL2 environment provisioned: Python venv with pinned archived deps, qemu-user, rustup 1.88.0, gh auth for pushes.

### Baseline reproduction (in progress)
- Running untouched archived suite at `61113d6` (via `v2/lifter/`) — see `docs/v2/BASELINE.md` (Worker A).
- Known environment delta found on first run from `archive/lifter-research/` (without `__main__.py`): GCC 13.3 default
  `-fcf-protection=full` emits `endbr64`, which the x86 lifter rejects. To be fixed/documented honestly.

### Rust recompiler foundation (Main)
- (pending commit) `chimera-ir`: shared architectural state + typed IR + JSON bridge + reference interpreter.
- (pending commit) `chimera-codegen`: AArch64 native emitter + ELF64 writer.
