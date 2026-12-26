# Chimera v2.0 — Progress Log

## Sprint III, 2026-12-26

Four musl binaries matched original x86, Python and generated Linux ARM64 under QEMU in 24 cases. One translation per application handled all arguments. String used 651 blocks, argv/stdio 22,442, malloc/free 22,303 and binary stdin with argc-sized allocation 2,184. The latter three used explicit unsupported-path traps. Eight over-budget starts were rejected. The ARM64 Android PIEs linked with 16 KiB segment alignment. No device was attached.

Implemented full-width division and guest faults, SSE2 lane and store fixes, ADC/SBB, MUL high bits, guarded call-context worklist, runtime argv, checked FS/futex/writev, synthetic CPU affinity and split arena unmaps. See [verification and limitations](../../evidence/v2/sprint3/README.md).

## 2026-12-26

### Sprint II — musl semantic expansion milestone
- Added exact conditional flag state for CL shifts (masked counts, count-0 preservation, CF, count-1 OF, undefined AF), typed DIV/IDIV with zero/overflow traps, locked XADD/CMPXCHG, XCHG, virtual FS stores, and bounded runtime-checked object-field dispatch.
- Added MOVD/MOVQ lane transfers, memory/register MOVDQA, PAND/POR memory forms, PMULUDQ, PUNPCKLDQ, PCMPGTD, PANDN and vector lane extraction across Python IR/reference/C and Rust ARM64 codegen.
- Added nonblocking single-thread futex-wait policy: mismatched value returns EAGAIN; a matching wait fails closed instead of blocking.
- Added recovery worklist for loop-carried may-defined registers; constants remain must-defined and every runtime read retains definedness checks.
- Verification: 19 focused Python tests passed; Rust workspace/native build passed; Python syntax checks passed. Genuine allocator advances past DIV/vector/TLS code to the separate static call-depth limit at `0x1003367`; argv advances past XADD to vector admission. Full native musl parity is not yet claimed.

### Sprint II — final credit-limited checkpoint
- Pushed milestones: `f4ca545` checked dispatch; `f9bbdd1` genuine musl C-AOT + Rust/Windows/Android foundation; `9ddb3a9` genuine musl Rust-native NEON/TLS/runtime output.
- Added exact locked CMPXCHG memory encodings for the explicit single-thread/private-memory runtime; preserve the full accumulator on successful 32-bit compare-exchange and require checked read/write access. No general multithreaded atomic execution claimed.
- Added CL-count 32/64-bit shifts with x86 count masking. Conditional shift flags remain conservatively unavailable: later flag reads require another defining instruction. Added register/immediate BT with CF and preserved ZF.
- Final narrow check: 4 owned binary instruction cases (CMPXCHG success/high accumulator, failure, variable shift, BT CF/ZF) agree across native x86, Python IR and C output.
- Real allocator advanced past CL shift and locked byte CMPXCHG to `0x1005c84 div ecx` (unsupported). Stdio advanced past locked CMPXCHG to BT, now implemented; the complete stdio probe has NOT been rerun after BT, so no success claim.
- Rust Windows stream app was reverified with byte-definedness tracking: 3 independent input cases pass.
- User requested stopping and committing due remaining credits. Broad regression, larger musl admission and physical Android validation are deferred.

### Sprint II — genuine musl through Rust-native ARM64
- Rust backend now executes the genuine 663-block musl string application: hello/status 0, world/status 3, empty/status 3 match original native x86 and Python oracle. No generated C in this path.
- Added ARM NEON lowering for admitted vector loads/stores/registers, MOVD, unpack, logical operations and shuffles; guest-local FS loads, ARCH_SET/GET_FS, set_tid_address, bounded 16 MiB anonymous arena, exact secure-stdio poll and explicit open/ioctl policies.
- Added stack-byte initializedness checks and write tracking. Native stdin marks only actual transferred bytes, not the requested buffer tail. mmap exposes only the allocated high-water region; existing region permissions and guards remain.
- Fixed ARM64 short test-bit branch range failure seen at real musl code size by using a signed compare/conditional branch.
- Real musl Android output produced through the same Rust backend using official NDK API 28 driver; linked/ELF-validated, NOT device-executed.
- Evidence: `evidence/v2/musl-rust-sprint2.json`. Earlier C-backend receipt remains an independent comparison, not the native backend.
- Next genuine application barriers: argv/stdio reaches LOCK CMPXCHG at `0x1002f4e`; allocator reaches SHL r14,CL at `0x1005c1b`. Both currently rejected, not claimed compatible.

### Sprint II — real musl, Rust ARM64 and Android milestone
- Genuine static-musl string application now lifts (663 blocks) and matches original native x86 output for `hello` (exit 0), `world` (exit 3), empty input (exit 3). Python reference and C-backend x86/AArch64 outputs all agree. `tools/v2/verify_musl_native.py` performs focused AOT checks without requiring the blocked 512-block DBT route.
- Saved-value history is a bounded, incomplete dispatch whitelist, NOT an exact stack fact. Unknown writes still invalidate constant facts; a restored value only becomes exact after a successful runtime target comparison. Known overlapping writes and unknown RSP changes invalidate the historical slot. Corruption tests reject the overwritten runtime value.
- New functional Rust `chimera-codegen` crate: shared-IR ARM64 instruction selection, architectural register masks/flags, checked mapped memory, stack/call/return guards, scalar arithmetic/casts/selects, native read/write adaptation, bounded execution, relocatable object and executable linking through Zig/Clang. No generated C or Python runtime in native outputs.
- Verified Rust-produced ARM64 outputs for Linux `exit42`, `loop`, `memory`, `nested_call`, `logical`; Windows `pe_hello`, `pe_dynamic`, and new variable-input `pe_stream` (3 inputs including NUL/empty), with independent byte-transform checks. QEMU observes translated ARM64 output, never original guest execution in the translation path.
- Windows: corrected STD_INPUT_HANDLE (-10), synchronous ReadFile, correct BOOL/count separation (including zero-byte success), explicit rejection of overlapped I/O through FALSE, actual transferred count storage, and import-call relowering after joins. Added memory-destination integer RMW based on the real PE compiler output.
- Android: downloaded official NDK r30, verified published SHA1. NDK API 28 driver emits real ARM64 PIE, `/system/bin/linker64`, Bionic `libc.so`/`libdl.so`, Android ident note and 16 KiB LOAD alignment. Linux memory and Windows stream artifacts produced. Physical execution NOT performed.
- Current Rust native subset does NOT yet cover musl vector effects, virtual TLS, mmap/poll/open services. Real musl ARM64 success currently uses the independent historical C backend; next migrate these requirements into Rust.
- Focused saved-target/stack regressions: 17 tests passed. Rust crate: 2 unit tests and standalone CLI build passed offline. Broad historical regression and hardware validation remain deferred.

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
