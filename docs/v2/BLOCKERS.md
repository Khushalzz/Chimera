# Chimera v2.0 — Blocker Ledger

Ordered by impact on real executable admission. Each entry: status, evidence, next action.

| ID | Blocker | Status | Evidence | Owner |
|---|---|---|---|---|
| B1 | Archived lifter incomplete after `7010b7d` archive move (`__main__.py`, `runner.py`, `metadata.py` absent from `archive/lifter-research/chimera/`) | **Resolved** (`f1b0bbe` restored from `61113d6` into `v2/lifter/`) | `docs/v2/BASELINE.md` | Main |
| B2 | Musl saved-register target lost across memset/joins | String probe resolved with bounded historical-target whitelist and runtime guards; argv/allocation expansion pending | evidence/v2/musl-aot-sprint2.json | Solo |
| B3 | Conditional register definedness at joins (e.g. BSR zero-input: destination undefined, only ZF defined) | Open — Worker A | `NEXT-AGENT-HANDOFF.md` | Worker A |
| B4 | DBT 512-block cap blocks larger guests (mini-libc argv 1566 blocks, alloc 652 blocks) | Open — design: per-block/resource limits preserved; needs verified scaling | `sprint-application-3.md` | Worker A / Main |
| B5 | GCC emits `endbr64` | Resolved in restored v2 lifter (`b64f06f`); archive unchanged | exact encoding no-op admission | Solo |
| B6 | TLS / static TLS loader not integrated into main admission path | Open — audit `origin/feat/static-tls-loader` | git branches | Worker A |
| B7 | Windows PE loading, relocations, imports, Win64 ABI and Win32 APIs | Limited foundation integrated (`d1fccdb`); real application compatibility open | v2/lifter/chimera/{pe_loader,pe_reloc,win32_abi,win32_imports}.py | Solo |
| B8 | Rust native ARM64 backend | Functional scalar/vector/NEON/TLS/startup runtime and executable emission; genuine musl string native parity achieved; broader instruction/runtime migration pending | rust/crates/chimera-codegen; native receipts | Solo |
| B9 | Android NDK/Bionic executable emission | API 28 ARM64 PIE artifacts produced with official NDK r30; physical execution and broader OS compatibility open | Android ELF ident/interpreter/dependency validation | Solo |
| B10 | Physical ARM64 Android device / Termux hardware evidence unavailable in this environment (no ADB device attached) | **External blocker** — must not be claimed as verified | environment audit | Main |
| B11 | `v2.0.0-preview.1` release acceptance criteria cannot be fully satisfied without B10 (physical device execution) | Blocked by B10 | — | Main |

## Latest semantic milestone

- Original `SHL r14,CL`, `DIV ECX`, locked byte CMPXCHG, XADD and FS-store barriers are lowered. Allocator now stops at the independent static call-depth limit (`0x1003367`, depth 8); argv has advanced through XADD into vector admission.
- CL-shift AF and count>1 OF remain conditionally undefined; later reads are rejected unless a defining instruction intervenes. DIV/IDIV zero and overflow are explicit traps.
- Full native argv/allocator execution and compile-once runtime arguments remain open. No physical Android claim.


- Real musl string: working through Python frontend + Rust native ARM64 backend (3 input cases); Android NDK artifact linked, hardware not verified.
- Broader musl: allocator reaches unsupported `DIV ECX` at `0x1005c84`; stdio requires a new admission run after tested BT/LOCK CMPXCHG support.
- Dynamic CL shifts do not yet expose conditional flag-definedness; any flag use before another defining instruction is rejected.
- Rust frontend still consumes Python-exported binary IR. Linux process arguments remain compile-time embedded. Windows OS model remains standard-stream-only and single-threaded; no general DLL/file/heap/Win32 compatibility claim.
- NDK artifacts do not resolve B10/B11. Original Windows executable execution is still unverified.

## Non-negotiable correctness rules
- Never drop admission/validation checks to make unsupported binaries appear compatible.
- Unknown indirect targets, unknown states and violated resource limits fail explicitly.
- QEMU-user on x86 host is an independent observation oracle only; never the translation mechanism, never Android evidence.
