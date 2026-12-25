# Wave 16: exact stack aliases, cached-region rechecks and output parity

**343/343 tests passed, zero skips (190.190 s).** Cold cloud environment reconstructed from exact previous main; dependency versions and QEMU Debian package checksum verified. Nine new tests; focused suites 2/2 stack alias, 3/3 independent native/ref/DBT alias, 3/3 cache audit, 4/4 virtual stdio AOT/DBT (including earlier tests).

- Explicit Linux-runtime stack facts now recognize only bounded full-width MOV/LEA-derived RSP aliases. Known SP changes adjust offsets; unknown SP writes, partial register writes, uncertain indices, unequal joins, or unbounded address arithmetic discard aliases. Exact disjoint scratches preserve saved qwords; overlapping and unknown writes invalidate. Own positive fixtures execute natively, in reference and DBT; negatives are admission-only. The actual guarded singleton target check remains mandatory.
- Cached native-region checks are reapplied on later visits: undefined CF or insufficient remaining steps causes pre-mutation fallback with exact original fault, steps and PC hits. Distinct Programs sharing PC addresses compile independently; engine cleanup verified. No speed claim and no DBT region core change.
- Fixed a diagnostic mismatch for oversized ordinary write following valid writev: explicit virtual runtime now reports exactly the reference/C fault, including the already committed byte; legacy scalar diagnostics unchanged. Same output cap and validation order; no host fd passthrough.
- README now documents the actual demo builder, bounded scope, executable architecture checks, interpretation of QEMU and native JIT, and the owned libc probe.

Fresh Zig 0.17.1 builds of both fixed owned musl fixtures: native and plain QEMU exact stdout/stderr/exit parity (37). CHIMERA static-admission reports remain refusals, not translated execution:

| Fixture | First runtime-profile refusal | Owned ELF SHA256 |
|---|---|---|
| argv | 0x1002acb call r14: indirect target not statically singleton-proven | bd05af282a2e6efa76b4430d41f40ab0368d812d367b5a7e8933b0c487fa5152 |
| alloc | 0x1002d62 call r14: indirect target not statically singleton-proven | 3430968e60aa49a485879bb8fbbd4a2121d3a111f547948ba4172f43bfe01432 |

Default allocator loader still rejects TLS. Explicit metadata/runtime profile reaches the bounded control-flow refusal. Instruction addresses are build-specific; do not claim actual libc compatibility. No unknown ELF was executed, no real ARM hardware was used, and no new performance improvement is inferred.

Independent generic WorkBuddy Kimi-K3.2-Flash final result observed 3m29s, zero credits used. Its useful transactional-overlap test suggestions were reviewed; general Linux poll semantics and a different output errno are not substituted for CHIMERA's deliberately stricter virtual contracts.
