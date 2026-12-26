# Wave 2 integration audit (2026-12-25)

**Final full regression gate: 77 tests passed, 0 skips (26.209 seconds).**

Exact candidate test sequence: Wave 1 49 passed, Z3 verifier merge 55 passed, ARM64 guest lifter merge 62 passed, verified optimization/model-artifact merge 71 passed, expanded C/round-trip candidate 77 passed. No silent fallback in native translation tests. QEMU-user is used only to execute a real foreign target or independent original reference on the x86 test host.

## Measured optimization on all freestanding C fixtures

| Fixture | GCC | Changed/proven | Counterexample | Unsupported (unchanged) | C LOC before→after | .text bytes before→after | Median warm launch ms before→after |
|---|---|---:|---:|---:|---:|---:|---:|
| crc32 | O1 | 14 | 0 | 0 | 462→322 | 479609→479609 | 0.731→0.685 |
| crc32 | O2 | 15 | 0 | 0 | 475→325 | 479609→479609 | 0.701→0.670 |
| sort | O1 | 14 | 0 | 6 | 633→491 | 480057→480057 | 0.620→0.596 |
| sort | O2 | 16 | 0 | 6 | 619→457 | 480057→480057 | 0.734→0.691 |
| fib_recursive | O1 | 7 | 0 | 1 | 506→440 | 480761→480761 | 0.615→0.607 |
| fib_recursive | O2 | 7 | 0 | 1 | 487→421 | 480569→480569 | 0.592→0.588 |
| bits | O1 | 8 | 0 | 1 | 337→258 | 479545→479545 | 0.573→0.598 |
| bits | O2 | 8 | 0 | 1 | 330→251 | 479545→479545 | 0.608→0.596 |

Total: **89 changed blocks proven equivalent; zero counterexamples among accepted candidates; 16 unsupported candidates retained unchanged**. The JSON log records each attempted block PC, context, proof status, reason, live flags, and measured timing. Only PROVEN_EQUIVALENT candidates are installed. Every result matched native fixture and reference evaluator. No measurable .text size reduction in this snapshot. Warm launch includes startup and output capture; numbers are not evidence of a general speedup or bare CPU cycles.

## Mandatory real binary-only round trip

Owned C source compiled once using native GCC with no libc, then processed as ELF bytes only. Default libc-linked AArch64 output was initially outside the narrow ARM admission set. An explicit opt-in `--freestanding` AArch64 output bridge now lowers typed IR-generated C with raw Linux syscalls and no C startup or interpreter. The resulting ARM ELF is independently re-lifted from machine bytes and lowered to native x86-64. No original-source replay or precomputed output, and no QEMU fallback during either translation. QEMU-user is only the independent oracle for the intermediate ARM ELF. Verified output exact `CHIMERA roundtrip\n`, stderr empty, exit 42, original and recompiled native x86.

| Artifact | ELF machine | Example bytes | SHA-256 (observed development run) |
|---|---|---:|---|
| Original GCC executable | 62 | 8,720 | 5046fbc5c4e21a688d7360d3af2cc2d874ce7bd8917b6b1988ebb71cc44841dd |
| Intermediate freestanding ARM | 183 | 840 | 6ae9951bcccfe08d1b832d7b362cde046ea29790859469878bd1559b59e79f06 |
| Retranslated x86 executable | 62 | 754,344 | 3d07ea47f0ab706d6904fb1b2a06a2b79133ef178dd5cc33aab3573a97a718c5 |

The bridge is intentionally limited and its opt-in diagnostic formatting is limited (raw format text); ordinary backend and previous negative admissions are preserved. Output size compares two different link modes; not a compression benchmark. The fixture is tiny, not arbitrary generated ARM C code compatibility.

## Freestanding C and return policy

Four real authored C programs (CRC32, signed short sorting, unsigned bit manipulation, recursive Fibonacci) compiled at GCC -O1 and -O2, translated to x86-64, AArch64 and RV64 with and without verified optimization: **48 target executions** in the regression suite. x86 target directly native; ARM/RV target QEMU-user oracle. All exact stdout/stderr and exit 42 parity. Recursive Fibonacci runs using the distinct opt-in `--dynamic-calls` mode with context-insensitive per-owner admission, checked shadow return sites and guest-stack semantics. Default static call analysis retains its previous rejections. Dynamic mode rejects modified return continuations, ambiguous code ownership and nonterminating resource exhaustion; cap 128 live calls and one million block transitions. These are deliberate resource bounds, not unrestricted recursion.

## New research directions (later, after Wave 3 gates)

- Hardware idiom recognition: find verified whole-algorithm CRC or arithmetic loops and choose matching instruction/accelerator only when the polynomial, widths, memory overlap, exceptional behavior and all observable state match. CRC32 and CRC32C are not interchangeable. Benchmark a genuinely runtime-varying input with hardware feature checks and software fallback selected before execution.
- Adversarial fixture gym: generate original bounded arithmetic, partial-register, memory overlap, overflow, SIMD and memory ordering tests, differential compare against authorized native/oracle runs, and preserve every failure as a regression.
- Content-addressed proof carrying optimization cache and atomic hot-block replacement only at defined safe points, with independently validated proof, target feature, memory/effect and ABI keys; no unsafe code-cache pointer swaps.
- GPU placement for originally authored deterministic data-parallel matrix/image kernels; verify dependencies and include all launch/transfer/synchronization costs.
- Later: only verified thread-local isolation may remove redundant fences. Whole-process migration needs a portable guest state plus OS resource strategy (file descriptors, signals, TLS, kernel state); no claims until demonstrated.
- Later: a local research model may train on generated verified IR rewrite pairs, with held-out equivalence and measured performance; do not treat solver outcomes as a universal judge outside the proof contract.
