# Wave 18: actual vector XOR and exact saved-slot reload

**363/363 regression tests passed, zero skips (195.167 s).** Six independent worker reviews, focused native/translated checks all green.

- New typed VXor operation for exact, explicitly gated legacy SSE2 register-only PXOR. It XORs all 16 bytes and preserves scalar flags. Both operands must currently be fully defined; memory-source, MMX/VEX and unsupported encodings still reject. Reference, both native DBT engine modes, C-generated x86-64/AArch64/RV64 executables match original self-authored x86 fixture: 16 bytes of FF then 16 bytes of zero, status 0, empty stderr; actual target ELF headers checked. Foreign execution observed with QEMU-user, not physical foreign hardware. No SIMD speed claim.
- Exact 64-bit reload may recover only an already push-proven stack qword at an existing bounded relative offset, with actual checked IR Load retained. New stack stores do not manufacture facts. Three owned positive cases and conservative overlap/index/unknown SP/unproven store negatives pass; default admission unchanged.
- Exact mmap scalar store readback added to independent positive tests, exit17 across native original/reference/both DBT modes and x86/ARM AOT. No negative native execution.
- Fifty owned NOT/NEG cases test signed boundaries, AL/AH/AX/EAX/RAX writes, flag preservation and exact CF/OF/SF/ZF/PF bytes across reference/native/both DBT modes/emitted C.
- Four owned memory permission/cross-region fixtures on all three emitted targets preserve earlier output and match reference exact fault/status. Twelve fixture executions; no host pointer passthrough.
- Added standalone Wave17 engineering report, explicitly pinned to its 353-test historical checkpoint. All fresh-run timing figures remain earlier measured results, not a new speedup.

## Actual owned libc hurdle (read-only admission trace)

Rebuilt both fixed owned static musl binaries with Zig0.17.1, same exact SHA256 as Wave16. Native and QEMU original stdout/stderr/status match (37). CHIMERA still refuses at call r14 (argv 0x1002acb, alloc 0x1002d62). Instrumented the abstract state only, no unsupported execution.

The argv main pointer 0x1002820 becomes known in R14 and is saved by push at 0x10028c7. The allocation probe's corresponding known value 0x1002a40 is saved at 0x1002b5e. In both cases the abstract saved-slot proof is conservatively discarded at unknown-address vector stores: argv 0x1005860 and 0x10058b0; alloc 0x1006170 and 0x10061c0. The current partial pointer provenance cannot establish those writes disjoint from the saved guest stack slot. This is a measured reason to retain rejection, not permission to assume ABI preservation or ignore writes. Full libc compatibility remains unproven.
