# Chimera v2.0 — Android-First Native Binary Recompiler Roadmap

## Sprint III update, 2026-12-26

Compile-once Linux ARM64 execution is demonstrated for four musl programs with checked runtime argv and input. See [scope and test commands](../../evidence/v2/sprint3/README.md). Next close strict x87 and service gaps, complete regression testing, then verify existing licensed ELF and PE tools with independent execution, followed by a terminal game. Android hardware remains a release gate. No performance claim.

Branch: `v2/android-recompiler` (integration). `main` stays the stable v1.7.0 release and is never touched by v2 work.

## Pipeline

```text
Windows PE / Linux ELF
  -> binary inspection (existing chimera-binary)
  -> instruction decoding + lifting (x86-64 / AArch64 -> typed IR)
  -> typed architectural IR (chimera-ir)
  -> verified optimization passes (chimera-opt, Z3 / bitvector proofs + differential)
  -> architecture code generation (chimera-codegen: AArch64 native)
  -> OS ABI adaptation (chimera-abi: Linux syscalls, Android bionic/Termux, Win32 import model)
  -> Android-compatible executable (aarch64-linux-android / Termux preview)
  -> standalone APK (later phase)
```

No QEMU, Box64, FEX, Rosetta or other external CPU emulator may perform final guest execution.

## Crate boundaries (reasoning)

| Crate | Responsibility | Why separate |
|---|---|---|
| `chimera-core` (exists) | typed metadata models, structured errors, candidate ranking | stable since v1.7; reused unchanged |
| `chimera-binary` (exists) | bounded ELF/PE/Mach-O/APK/WASM/DOS inspection | unchanged; feeds loader with validated metadata |
| `chimera-ir` (v2) | shared architectural state (GPRs, partial-register policies, flags + undefined state, memory permissions, stack, faults), typed block-local SSA IR mirroring `v2/lifter/chimera/ir/schema.py`, JSON bridge | single contract between lifters, optimizers, codegen and the Python reference oracle |
| `chimera-lift` (v2) | frontends: x86-64, AArch64, PE/ELF loaders, Win64/SysV ABI entry adaptation | isolates source-ISA decoding from target codegen |
| `chimera-opt` (v2) | verified optimizations (constant folding, dead flag/reg elimination, redundant load elimination) with proof/differential obligations | must never silently alter observable semantics |
| `chimera-codegen` (v2) | AArch64 machine-code emitter + ELF64 writer (direct backend), plus C-lowering bootstrap path | architecture-specific, no OS policy |
| `chimera-abi` (v2) | Linux/Android syscall ABI + Win32 import model | OS interface independently testable |
| `chimera-android` (v2) | Android/Termux executable packaging, later APK | platform integration |
| `chimera-bindings` (exists) | PyO3 ABI3 bridge | extended incrementally |

## Phases

- **A — Recovery & foundation (in progress).** Restore archived lifter from `61113d6` into `v2/lifter/` (done, `f1b0bbe`). Reproduce 383-test baseline and record environment deltas. Blocker ledger from real failures. Rust `chimera-ir` state model.
- **B — Real executable admission.** musl/glibc static ELF: `call r14` indirect targets, stack-relative aliases across memset/loop joins, conditional register definedness, bounded runtime-checked dispatch (existing IR `Branch`/`Goto` + `CheckTarget`, explicit failure block for unknown targets). No removal of checks.
- **C — Native ARM64 codegen.** Direct AArch64 machine-code emitter + ELF64 writer; C lowering retained as bootstrap/reference. Verified under `qemu-aarch64` on x86 host (labeled as host observation, not Android hardware).
- **D — Verified optimization & performance.** Z3/bitvector proofs + differential testing; benchmark cold/warm, code size, memory separately; report regressions honestly.
- **E — OS adaptation.** Linux syscall/bionic/Termux compatibility; Windows PE loading/relocations/imports + Win32 compatibility library (Wine-based only as library where legitimate, never x86 emulator inside Wine as "translation").
- **F — Android executable output.** `chimera compile ./app --target aarch64-linux-android --output ./app-android`; Termux execution; physical device evidence required for any "Android verified" claim.
- **G — First real game demo.** Small open-source terminal/SDL PC game, compiled x86-64 binary as input only.
- **H — Bounded Chimera-owned JIT fallback** sharing IR/memory/ABI semantics with AOT.
- **I — Standalone APK.**

## Ownership matrix (exclusive)

| Owner | Branch / worktree | Files |
|---|---|---|
| Main | `v2/android-recompiler` @ `~/chimera` | `rust/crates/chimera-ir/**`, `rust/crates/chimera-lift/**`, `rust/crates/chimera-opt/**`, `rust/crates/chimera-codegen/**`, `rust/crates/chimera-abi/**`, `rust/crates/chimera-android/**`, `tools/v2/**`, `docs/v2/{ROADMAP,PROGRESS,BLOCKERS,HANDOVER}.md`, `evidence/v2/main/**` |
| Worker A (Linux-to-Android) | `v2/worker-a-linux` @ `~/worktrees/worker-a` | `v2/lifter/chimera/{x86_lifter,elf,linux_guest_abi,virtual_linux_runtime,virtual_linux_stdio,virtual_linux_tls,c_lowerer}.py`, new `v2/lifter/chimera/{indirect_targets,stack_alias,tls_model}.py`, new `v2/lifter/tests/test_{indirect,musl,stack_alias}_*.py`, `v2/lifter/scripts/**`, `docs/v2/BASELINE.md`, `docs/v2/worker-a/**`, `evidence/v2/worker-a/**` |
| Worker B (Windows-to-Android) | `v2/worker-b-windows` @ `~/worktrees/worker-b` | new `v2/lifter/chimera/{pe_loader,pe_reloc,win32_abi,win32_imports}.py`, new `v2/lifter/tests/test_pe_*.py`, `v2/lifter/tests/fixtures/pe_*`, `v2/lifter/scripts/pe/**`, `docs/v2/worker-b/**`, `evidence/v2/worker-b/**` |

Shared IR contract (`v2/lifter/chimera/ir/schema.py`, `ir/reference.py`, `rust/crates/chimera-ir`) is Main-owned. Workers request changes via `docs/v2/worker-*/SHARED-REQUESTS.md` and otherwise express behavior with existing IR nodes.

## Environment (WSL2 Ubuntu 24.04, x86-64)

- Python venv: `~/venvs/lifter/bin/python` (capstone 5.0.9, ziglang 0.17.1, llvmlite 0.47.0, z3-solver 5.5.0.0, pefile, pytest).
- `qemu-aarch64`, `qemu-riscv64`, `qemu-x86_64` (qemu-user 8.2.2), gcc 13.3, make, rustc/cargo 1.88.0 (rustup).
- No physical ARM64 Android device / ADB attached at session start — physical Android verification is an explicit external blocker, not to be claimed.
