# CHIMERA

**Binary-first, adaptive cross-architecture execution.**

CHIMERA is an experimental compiler/runtime project: take an existing compiled executable, without its source code, and translate it ahead of time for other CPU architectures. Where full ahead-of-time translation is not possible, a future compatible runtime can dynamically translate uncovered code while preserving guest architectural state and OS ABI semantics. Unsupported inputs must be rejected explicitly.

## Goal

- Input: an existing x86-64 Linux ELF executable.
- Initial target outputs: genuine native-format AArch64 and RV64 Linux ELF executables, plus an x86-64 reference path.
- Later: hybrid AOT/JIT coverage, guest dynamic loading, threading, and measured execution planning.
- Long-term: optional GPU or tensor-core lowering of independently validated computational regions. Arbitrary CPU instructions do not automatically become profitable accelerator kernels.

## First milestone (planned, not yet implemented)

Translate a stripped, static, non-PIE, freestanding x86-64 ELF with a small supported integer/control-flow instruction subset to native machine code for both target ISAs. Confirm target machine headers, disassembly and observable behavior in cross-ISA emulation; use physical target hardware for performance claims. The source of the guest program is not supplied to the translator. Document supported instructions and reject unsupported features.

## Research baseline

Arancini ([ASPLOS 2026](https://github.com/binary-translation/arancini-exploration)) already combines static and dynamic cross-ISA translation. [ElevatorII](https://arxiv.org/abs/2611.19577) demonstrates fully static x86-64 to AArch64 recompilation with a substantial code-size tradeoff. [QEMU TCG](https://www.qemu.org/docs/master/devel/tcg.html), [Remill](https://github.com/lifting-bits/remill), FEX and Box64 are additional foundations and comparators. Cross-ISA translation itself is not a new invention. CHIMERA will investigate compact portable translation artifacts, explicit correctness coverage and adaptive execution strategies against these baselines.

## Current status

Research and bootstrap. No compatibility, acceleration or speedup claim has been established. Only user-authorized or open-source benchmark executables should be used. Never commit credentials, private inputs or provider secrets.
