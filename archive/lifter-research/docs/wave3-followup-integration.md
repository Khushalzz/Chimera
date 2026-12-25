# Wave 3 follow-up integration

115 tests passed, zero skips (31.436 s) on the combined candidate. Bounded DBT scalar memory callbacks now honor guest permission checks and initialized stack bytes. Own volatile C bitcount fixture matches native, reference and DBT; invalid stack reads and memory faults stop execution. The opt-in x86 entry-state API passes native/C/IR/JIT parity for argv[1] = `hello`, and undefined stack payload remains rejected. This does not yet provide full Linux libc or runtime argv CLI forwarding.

Superoptimizer now admits checked recursive call dispatch with explicit `--dynamic-calls`, legacy default remains unchanged. All four owned GCC O2 fixtures match original output/status. 50 alternating warm launches, GCC 14.2.0, static linked text sizes:

| Fixture | IR score | .text bytes before/after | Launch median ms before/after | Candidate records |
|---|---:|---:|---:|---:|
| CRC32 | 243→215 | 479609 / 479609 | 0.611 / 0.634 | 7 |
| Sort | 325→293 | 480057 / 480057 | 0.663 / 0.665 | 8 |
| Bits | 146→121 | 479545 / 479545 | 0.636 / 0.661 | 7 |
| Recursive fib | 200→174 | 480569 / 480569 | 0.594 / 0.575 | 7 |

IR score reductions did not produce .text shrink or reliable latency improvements. Startup dominates these tiny process runs; do not claim speedups. Raw samples included in benchmark JSON. Native ARM64 Modal validation prepared four owned translated ELF binaries, but connection failed before observable VM creation; no native ARM result claimed.
