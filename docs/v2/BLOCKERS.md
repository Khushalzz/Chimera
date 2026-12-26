# Chimera v2.0 — Blocker Ledger

Ordered by impact on real executable admission. Each entry: status, evidence, next action.

| ID | Blocker | Status | Evidence | Owner |
|---|---|---|---|---|
| B1 | Archived lifter incomplete after `7010b7d` archive move (`__main__.py`, `runner.py`, `metadata.py` absent from `archive/lifter-research/chimera/`) | **Resolved** (`f1b0bbe` restored from `61113d6` into `v2/lifter/`) | `docs/v2/BASELINE.md` | Main |
| B2 | Static musl ELF admission: `call r14` indirect call target facts lost across 304-byte stack memset and loop joins (`0x10018ba` string probe, `0x1002acb` argv probe) | Open — Worker A | `docs/sprint-application-3.md`, `sprint-musl-string-probe.json` | Worker A |
| B3 | Conditional register definedness at joins (e.g. BSR zero-input: destination undefined, only ZF defined) | Open — Worker A | `NEXT-AGENT-HANDOFF.md` | Worker A |
| B4 | DBT 512-block cap blocks larger guests (mini-libc argv 1566 blocks, alloc 652 blocks) | Open — design: per-block/resource limits preserved; needs verified scaling | `sprint-application-3.md` | Worker A / Main |
| B5 | GCC emits `endbr64` | Resolved in restored v2 lifter (`b64f06f`); archive unchanged | exact encoding no-op admission | Solo |
| B6 | TLS / static TLS loader not integrated into main admission path | Open — audit `origin/feat/static-tls-loader` | git branches | Worker A |
| B7 | Windows PE loading, relocations, imports, Win64 ABI and Win32 APIs | Limited foundation integrated (`d1fccdb`); real application compatibility open | v2/lifter/chimera/{pe_loader,pe_reloc,win32_abi,win32_imports}.py | Solo |
| B8 | Native ARM64 (AArch64) code generation from IR: only C-lowering bootstrap exists | Open — Main (`chimera-codegen`) | — | Main |
| B9 | Android (Bionic/Termux) ABI compatibility and Android executable emission (`aarch64-linux-android`) | Open | — | Main |
| B10 | Physical ARM64 Android device / Termux hardware evidence unavailable in this environment (no ADB device attached) | **External blocker** — must not be claimed as verified | environment audit | Main |
| B11 | `v2.0.0-preview.1` release acceptance criteria cannot be fully satisfied without B10 (physical device execution) | Blocked by B10 | — | Main |

## Non-negotiable correctness rules
- Never drop admission/validation checks to make unsupported binaries appear compatible.
- Unknown indirect targets, unknown states and violated resource limits fail explicitly.
- QEMU-user on x86 host is an independent observation oracle only; never the translation mechanism, never Android evidence.
