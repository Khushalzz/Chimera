# Wave 5: measured coverage, Linux metadata, and standalone proof regions

**184 tests passed, zero skips (48.799 s)** on exact combined x86-64 Linux candidate.

- ELF PHDR metadata derived only from complete unique readable file-backed table; native owned auxv fixture parity. Inspection-only PT_TLS metadata checks and default execution parser still rejects TLS. No fabricated mapping, no libc runtime claim.
- Standalone legacy SSE2 MOVD, PUNPCKLBW, PSHUFLW and PSHUFD reference forms with independent exhaustive immediate tests and 256-input native SSE2 comparison; all six new tests pass. Direct culprit traced from owned static musl fastMemset. Not yet integrated in whole guest AOT/JIT. Scalar admission unchanged.
- Pure-region extraction prototype follows bounded reachable unique-predecessor Goto chains, rejects memory/stack/control/external ingress, renumbers block-local SSA, retains effect order and definedness. Five tests pass after correcting a duplicate-ID test fixture; standalone differential extraction (10k cases) and independently proof-gated local rewrite proposal, not automatic CFG installation or native performance claim.
- Fixed owned-fixture coverage profiler: 7 new tests, actual default run 6 original/reference/DBT parity entries and one rejection-only CPUID fixture not executed. Raw JSON included. VirtuMera 170 compiled blocks / 7,431 visits, lift ~0.0165 seconds, total JIT compile+dispatch ~0.687s. Other JIT totals x86 loop .058s, bitcount .048s, direct call .028s, ARM loop .029s, ARM memory .018s. This is one measurement, not a speedup claim.

Next observed objective: consolidate safe hot blocks/caching and widen actual vector/ABI support through independently proven bounded changes. A full static musl owned app still rejects first unsupported vector instruction; no claim of general native app or Android/Windows support.
