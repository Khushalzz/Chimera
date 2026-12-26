# Wave 15: conservative saved-register facts and owned probe reporting

**334 tests passed in 143.439 seconds, zero skips.** Targeted relative-stack cases 2/2, independent assembly regressions 3/3, owned libc probe reporting 7/7.

- Explicit runtime-mode abstract facts track at most 64 exact qword values relative to current guest RSP. Balanced push/pop and direct call/return preserve values only where proven; known bounded SP deltas update offsets, unknown SP assignments clear. Joins retain only matching facts.
- Overlapping or unknown-address stores clear potentially stale facts. Existing runtime CheckTarget still guards singleton targets.
- Independent owned fixture saves/restores a scalar through nested direct calls; native/reference/DBT status 42. Direct relative-stack fixture includes a guarded known R14 return to a known owned target. Overlap and unproven aliases are negative admission-only cases.
- Fixed owned musl probes expose a separate TLS metadata/runtime admission profile while preserving default loader rejection. The actual argv and allocation fixtures still fail closed at a call through R14, at 0x1002acb and 0x1002d52 respectively. Static diagnostic instrumentation shows frequent loss of proof at unknown-address scalar/vector stores. No improvement claimed for these two binaries.
- Future work: demonstrate safe disjointness on owned small fixtures before considering more precise memory provenance. Do not infer ABI preservation or ignore potentially aliasing stores.
