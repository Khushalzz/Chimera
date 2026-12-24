# Wave 3 initial integration (2026-12-25)

Verified against Wave 2 commit `8282ad04657a9be6378d6fcd321e6045c536125c`. **109 tests passed in 28.200 s, zero skips.** This is an initial integration, not completion of the full Wave 3 roadmap.

| Track | Isolated commit | Full branch suite | Actual evidence |
|---|---|---:|---|
| Linux ABI reference | `23c7db022999a0a09b1dedb709c6f9c03ebfeaa3` | 81 | bounded entry stack, captured input/output, anonymous guest memory; rejects out-of-bounds and unmapped access |
| Superoptimizer | `0f529ef95a205eb8b6ab7c3791da4c9d8d0a700a` | 83 | 21 proven local rewrites and exact native output parity on CRC32/sort/bits O2; wrong rewrite rejected, cache reverified |
| Runtime DBT | `c03d95ea02cc9d4bb2a53df39249f7ad77487c61` | 86 | 10 owned ELF fixtures run through real in-process LLVM JIT, no AOT/QEMU fallback; undefined state and memory effects rejected |
| SIMD/reference | `a991182ea706ac4411e32daf4f56eafb252a2049` | 13 targeted | 23 universal formula proofs, 5,000 deterministic lane comparisons; invalid alignment/length, permissions/unsupported atomics rejected |

The combined suite ran the existing 77 tests plus 32 new tests. JIT covers x86 exit42, logical, loop, write, flag_bench, flags_partial, and AArch64 exit, width, loop, write; outputs and statuses match original native x86 and independently QEMU-executed ARM guests. No claim of physical ARM hardware testing yet. JIT uses block cache and hot counters, rejects loads/stores and calls/returns for now. Local rule superoptimizer scored CRC32 243→215, sort 325→293, bits 146→121 IR structural cost (not measured performance). Recursive fib default path rejects static recursive call; opt-in dynamic follow-up pending verification. Actual Linux static libc program translation, runtime argv, vectorized guest ELF execution, TSO/NEON native lowering and LLM-provider integration remain future work. SC litmus is a reference model, not a hardware memory-order equivalence claim.
