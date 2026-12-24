# VirtuMera and Wave 3 demo integration

Combined suite: 122 passed in 35.138 seconds (zero skips). Tested on x86-64 Linux. `--guest-entry` opt-in for static x86 AOT/DBT embeds bounded explicit argv (host environment not forwarded); legacy no-argv policy remains default. Tested both `hello` and `world` against native, no trust flag and non-AOT/DBT guest-entry rejected.

Original grid puzzle VirtuMera from a stripped x86 ELF generated three target ELF executables: x86-64 (759944 bytes), AArch64 (1461160), RV64 (1707408). All compute nine frames, collect three stars, intentionally collide with one wall and solve with matching full stdout/stderr/status. Original/native x86 direct; AArch64/RV64 executed via standalone QEMU user-mode *only* as target oracle; translations themselves are CHIMERA AOT with independent Python game-engine validation. Source, reproducible instructions and verified replay are in examples/virtumera. No claim of interactive input yet for the replay and no native ARM hardware measurements.

`vector_c.py` fixed-buffer slice compiler tests: all five targeted passed, 768 full-vector outputs compared across 3 owned SSE2 cases and 4 host/target modes. It decodes fixed known vector slices into bounded scalar or compiler-vector C; not arbitrary guest SIMD ELF, no hardware atomics, no actual ARM silicon claim.
