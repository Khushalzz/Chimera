# Chimera v2.0 — Progress Log

## 2026-12-26

### Sprint II — checked dispatch integration (2026-12-26)
- Recovered clean WSL checkout; GitHub and fetched remote head both `b64f06f`.
- Fixed finite target-set propagation through full-width register copies.
- Added bounded read-only table dispatch for unknown runtime indices; checked loads and explicit target-mismatch failure remain mandatory. Stop enumeration at the first non-executable table entry.
- Dispatch remains explicitly gated by `allow_linux_runtime`.
- Added binary-derived tests for joined calls/jumps, copied targets, read-only computed jumps, unknown-target rejection, corrupt returns, stack bounds and candidate caps. C-lowered native x86 and AArch64 outputs compared to IR/native x86 observations.
- Focused regression: 32 tests passed (`PYTHONPATH=.:tests`; bounded_dispatch, x86_singleton_target, owned_stack_facts, owned_stack_alias, linux_guest_abi, flag_optimization, scalar_width_oracle, model_rewrites). Historical test import requires the tests directory on PYTHONPATH; no dependency installation needed.
- Genuine musl string probe: original native/QEMU behavior agrees for hello/world/empty, but translation still rejects `0x10018ba call r14`. No musl compatibility claimed.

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

## 2026-12-26 (solo compiler sprint)

### x86 lifter admission work (`v2/lifter/chimera/x86_lifter.py`)

Implemented:
- Bounded candidate-value analysis in `Facts` (`candidates` field, union at joins, dropped on
  unknown writes, `MAX_CANDIDATES = 16`).
- Bounded runtime-checked indirect dispatch for `call`/`jmp` (`_dispatch`, `lower_multi`,
  `Synth` allocator): comparison chain over proven candidate targets using existing IR
  (`Alu xor` + zero flag + `Branch`), explicit fail-closed fault block (stderr
  `CHIMERA: guest indirect target mismatch` + status 125), read-only jump/pointer-table
  candidate enumeration, injected read-only message segment.
- `endbr64` admission (exact `F3 0F 1E FA`, no architectural state read/written).
- `BSR`/`BSF` admission with branch-free SWAR popcount and `Select` on the zero source case
  (destination unchanged, only ZF defined), so no conditional definedness is required.

Verified (reference IR evaluation vs native execution on x86-64 host):
- `endbr` fixture: exit 7 == native.
- `bsr`/`bsf` fixture: exit 15 == native.

Not yet verified (do not claim as working):
- Bounded dispatch and jump-table fixtures: first run failed with
  `0x7e000005: instruction outside executable bytes` because synthetic blocks' internal edges
  were enqueued as real nodes; that wiring bug is fixed in this commit but the fixtures were
  NOT re-run before the session stopped.
- Targeted regression subset (`tests.test_cli`, `test_superopt`, `test_owned_stack_facts`,
  `test_owned_stack_alias`, `test_linux_guest_abi`, `test_flag_optimization`,
  `test_scalar_width_oracle`, `test_model_rewrites`) was started but interrupted; run it before
  relying on this change set.

Deferred commands:
```
cd ~/chimera/v2/lifter && ~/venvs/lifter/bin/python -m unittest -q tests.test_cli tests.test_superopt tests.test_owned_stack_facts tests.test_owned_stack_alias tests.test_linux_guest_abi tests.test_flag_optimization tests.test_scalar_width_oracle tests.test_model_rewrites
python scripts/probe_libc_string.py --out /tmp/probe-string
python scripts/probe_libc_owned.py --out /tmp/probe-owned
```
