# Application sprint — bounded C-library and native instruction support

Base dea7694d3046d231cc32858948be9a9af1818c01 (378 tests).

The original repository-owned argv_stdio.c and libc_alloc.c sources are
unchanged. They are compiled and statically linked with a separate owned
minimal C library providing bounded allocation, freeing, formatter and
standard output operations; the translator sees only stripped guest ELF.
A third separately compiled reuse fixture verifies actual disjoint slot
allocation, capacity, checks, freeing and reuse. Native original, IR
reference, and AOT x86/AArch64/RV64 match on all three (nine emitted target
executions). Stdout/stderr/exit:
- argv: argc=3|hello world|--literal newline; fixture stderr newline; 37
- alloc: sum=10480 argc=2 newline; empty stderr; 37
- reuse: empty stdout/stderr; 37

The reuse fixture also passes both DBT modes. The argv and alloc programs
have 1566 and 652 IR blocks, above the current checked DBT limit 512;
they are correctly refused there, not reported as JIT success. Existing
bounds and admission checks remain. This is not a host-side library shim
and is NOT musl/glibc binary compatibility.

Focused existing candidate instruction work: exact opt-in legacy XORPS
register-only (including self-zero), flags unchanged, no memory/VEX.
Three tests passed including native/reference/DBT/three AOT targets.
Exact process-entry stack alignment residue and bounded known index
and add/sub alias facts: two focused tests passed; legacy admission
unchanged. This does not establish a loop invariant.

Actual genuine static musl string app probe (pinned Zig 0.17.1):
4696-byte stripped ELF SHA256 5a92e886364bf2c0dd77a8c1f57195a14f3e8df8fc74946b47b75f8375a2bd82.
Three input cases (hello, world, empty) match native and QEMU original
exactly. CHIMERA still refuses the static call r14 at 0x10018ba.
Earlier fixed original argv fixture still rejects call r14 at 0x1002acb.
The exact report is sprint-musl-string-probe.json. No translated musl claim
on this main candidate.

A separate Astra High task reported a smaller true musl program matching
on three architectures and progress beyond call r14. It hit the account's
usage limit before a branch/commit or patch could be exported; these
results are worker-reported only, not part of this validated main.

No arbitrary app/physical ARM/GPU performance claim. Foreign executions
use QEMU-user only as an independent observation oracle.

Final combined regression: **383/383 tests passed, zero skips, 156.714 s.**
The complete mini-libc verifier was rerun on this combined candidate and all nine emitted target binaries matched.
