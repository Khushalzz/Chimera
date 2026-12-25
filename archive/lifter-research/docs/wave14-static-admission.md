# Wave 14: guarded constants and static TLS metadata

Verified on x86-64 Linux: **327 tests passed, zero skips (137.023 seconds)**.

- Explicit Linux-runtime mode only: singleton-proven near register jumps/calls have a typed runtime CheckTarget guard; memory-indirect and unknown targets remain rejected.
- Fully known CMP/TEST conditions can prune a statically impossible path, but an actual runtime condition check faults before the chosen terminator on disagreement. Default mode still explores both edges. Conservative joins discard differing constants.
- C and native DBT lower CheckTarget, with mismatch-before-control-transfer negative tests and positive owned fixture parity.
- Static TLS metadata is only exposed with explicit static x86 Linux entry/runtime opt-in. No extra host TLS allocations, arbitrary syscall passthrough, or host FS access. Existing PT_LOAD mappings and legacy rejection remain unchanged.
- A fixed, repository-owned musl argv/stdio binary advances to static admission refusal at call r14 (0x1002acb). The fixed allocator probe now admits validated PT_TLS metadata and stops at a similar call r14 (0x1002d52). Neither musl binary has yet completed CHIMERA translation or execution.
- Negative admission checks remain enforced. No performance claim or native ARM hardware claim.
