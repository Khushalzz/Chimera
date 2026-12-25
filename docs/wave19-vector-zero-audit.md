# Wave 19 — legacy SSE2 zero idiom

Base: `50599b4ef195d8784a10765d76c230ec0de4d5ea` (363 passing tests).

A legacy register-only PXOR using the exact same XMM register as both operands
does not depend on prior vector state: every bit is zero. The x86 lifter now
emits the already checked 16-byte VConst instead of reading the old register.
All scalar flags remain unchanged. Distinct-register PXOR still requires both
inputs defined; memory forms, MMX, VEX, malformed prefixes and the default
no-vector profile remain rejected. No changes to runtime memory/control
admission or backend representation.

The new owned assembly fixture zeroes initially undefined XMM0 and XMM15,
checks carry and zero flags in both states, overwrites 32 nonzero bytes and
writes the result to stdout. The original native ELF, IR evaluator, both
native DBT engine modes, and three C-lowered target ELF binaries match 32
zero bytes, empty stderr, exit 0. ELF headers checked; foreign executions
observed under QEMU-user as an independent oracle, not physical hardware.

Four focused tests passed (27.514 s), including the earlier distinct-input
XOR test. Explicit negatives cover undefined distinct operands, memory,
MMX, VEX and repeated prefix forms. The VirtuMera README also now gives
the pinned Zig alternative for rebuilding the original ARM fixture.

This is one scoped compiler correctness improvement; no SIMD acceleration
or full-libc execution is claimed. The previous Wave 18 owned libc admission
blocker is unchanged by this patch.

Full candidate regression suite: **365/365 passed, zero skips, 187.617 s.**
