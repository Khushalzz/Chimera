# Bootstrap validation (2026-12-25)

Environment: Linux x86-64; GCC 14.2.0, Capstone 5.0.9, Zig 0.17.1; QEMU-user 10.0.13 (Debian package, checksum verified). All guest inputs were self-authored freestanding static x86-64 test ELF executables, stripped by the linker. Translation accepted only binary input. No proprietary program or original source was provided to CHIMERA.

| Guest fixture | Native x86 translation | AArch64 under QEMU-user | RV64 under QEMU-user |
|---|---|---|---|
| exit42 | exit 42 | exit 42 | exit 42 |
| integer loop | exit 42 | exit 42 | exit 42 |
| stdout write | exact `CHIMERA AOT\n`, exit 0 | same | same |

All native target ELF headers and executable entry points were checked. `python -m unittest discover -s tests -v` reported 9 tests, all passing, no skips at the first commit. After adding the compatibility inspector, 10 tests passed with no skips. After implementing the independent guest-memory reference model, 15 passed with no skips. This reference model is not yet integrated into generated native C. The three per-target tests each cover three distinct original binary fixtures. Additional checks reject unsupported opcodes, malformed ELF layouts, and accidental input/output overwrites. No arbitrary application compatibility or native AArch64/RISC-V performance claim is made.

## Remaining correctness boundaries

No indirect flow/call/return, guest memory load/store/stack, general syscalls, TLS or dynamic loading; no FP/SIMD, guest faults/signals/threads or JIT. The emitter tracks only zero flags for admitted branches and rejects undefined register use. Write emulation is restricted to explicitly mapped readable bytes in one segment and stdout/stderr. The prototype should not be used with untrusted or production binaries.

## Research record

Six independent Dot reviewers contributed the loader, lifter, CLI, tools, test design and prior-art research. DeepSeek 1214 (`reasoning_effort=max`) ran round 1 successfully: 11,375 total tokens, 6,593 reported reasoning tokens, 71.9 seconds. The second review initially returned HTTP 503 then HTTP 429. A resumed Max request returned HTTP 200 with 14,000 reasoning tokens and zero answer tokens, reaching its output cap; no review conclusion is claimed. The design document is a proposed roadmap and not a substitute for tested code.

A more focused DeepSeek Max request completed with 8,380 total tokens (6,668 reasoning tokens), 60.9 seconds. See [memory design plan](deepseek-max-memory-plan.md). The official Harness then ran four tool calls but stopped at its max-token limit without writing the requested files; the reference module was implemented and tested independently after that incomplete run. The focused plan is not an implemented CALL/RET capability.

## Native memory milestone

The native C emitter now emits checked little-endian guest loads/stores and maps mutable data/BSS in bounded byte arrays. New benign stripped guest fixtures check zero-filled BSS, 64-bit store/load, byte mutation visible in stdout, and 32-bit scaled index addressing. Five positive fixtures × three architectures passed (15 target executions; foreign targets under QEMU-user). A separate intentional write to read-only guest memory is refused with an explicit diagnostic and exit 125 on the three targets; this is **not exact x86 SIGSEGV emulation**. The full regression suite reported 16 tests passed, no skips. Guest stack/call/return and dynamic runtime remain future work.

## Native stack and direct-call milestone

The second overnight regression suite reported **18 tests passing, no skips** (10.693 seconds after warm cross-compiler caches). Twelve stripped original fixture executables ran on each of three architectures: **36 matching output/exit-status results**. Native x86-64 and AArch64/RV64 QEMU-user were used; this is not physical cross-hardware performance evidence.

New fixtures cover nested calls, reused call targets with different continuation PCs, stack-local memory and saved registers, PUSH/POP RSP and sign-extended immediates, caller-specific register constants, non-returning functions, register AND/OR/TEST and ZF. No x86 opcode decoder runs in emitted native code. Static return contexts are bounded to depth eight; recursion is deliberately rejected, not unrolled indefinitely. Synthetic stack bytes must have been written before reading; native process-entry arguments and absolute stack addresses are not reproduced. Runtime checks refuse undefined stack reads, underflow and return mismatch with exit 125 on all three targets (nine additional rejection executions). Static checks reject recursive paths, entry RET and undefined register use without emitting an executable.

Six native Dot workers contributed scoped code and test ideas, integrated and validated centrally. Earlier incomplete model calls are not counted as code contributions.

## Multi-format intake and explicit external execution

28 tests passed with no skips (13.107 seconds with warm compiler caches). The preceding three-target AOT fixtures remain green. A real C libc-linked static application was compiled separately for x86-64, AArch64 and RV64, then run through explicit native/QEMU-user backends. All three preserved argv argument boundaries (including whitespace and literal options), exact stdout/stderr and exit 37. The foreign executables used **external QEMU-user**, not CHIMERA-generated native code. The same libc fixture was explicitly refused by the narrow AOT backend, without rerunning it. Additional checks verify trust acknowledgement, no execution during planning and no automatic fallback. Synthetic PE, Mach-O (thin and universal), ELF and APK metadata probes check bounded headers; they do not establish executable compatibility or signature validity.

DeepSeek V4.1 Flash 1214 Max-effort public design pass completed in 45.2s, with 6,198 total tokens (3,948 reasoning, 2,103 answer tokens); independently guided backend policy and tests. Six further native Dot workers provided executable backend, metadata, test and compatibility suggestions. Tencent Hy4.1 Flash produced a zero-credit architecture review; its suggestions are research, not proof of compatibility.

## Shared pure IR leaf proof (staging; not Wave 1 complete)

41 tests passed, zero skips (14.466s) after the compatibility milestone. The original 36 whole-program AOT target executions remain green. The pure leaf pipeline separately validates x86-64 and AArch64 raw instruction bytes, maps supported integer register operations into the shared typed IR, evaluates it, and emits LLVM JIT host-native functions or ELF relocatable objects for x86_64/AArch64/RV64. Six linked target execution combinations (two guest source ISAs × three output ISAs) each matched 128 outputs from independently assembled original functions (768 output comparisons); the original ARM and foreign outputs ran under QEMU-user. Two host JIT functions also matched all 128 output lines each (256 comparisons), plus 4,000 deterministic independent pure-arithmetic differential trials. This is a limited pure-function cross-ISA proof, not general ELF ARM lifting, whole guest DBT or physical target hardware performance.

The focused official DeepSeek Harness successfully produced the bitvector add/sub reference module; independent exhaustive 8-bit and deterministic randomized wider-width checks passed 143,072 cases. This reference is not yet wired into architectural flag effects of the full guest IR. Wave 1 must freeze a shared typed SSA/basic-block guest contract, refactor whole-program AOT, and add a guest-level reference evaluator with 12-fixture parity before the four parallel Wave 2 tasks.

## Wave 1 — frozen whole-guest IR contract

**49 tests passed with no skips** (17.078s with warm caches). Existing 28-test baseline and 41-test staged pure JIT proof are preserved. Every original fixture is now lifted to typed whole-guest IR before independently lowering to target C. The original 12 fixtures were also interpreted with the separate deterministic IR reference evaluator, and each of the 36 original AOT target executions matched its reference stdout, stderr and exit status. Existing malformed input/static/runtime rejections remain green.

The arithmetic flags module incorporates two actual DeepSeek Harness-generated reference modules and checks all six semantic flags across 143,072 independently derived oracle comparisons (exhaustive 8-bit, deterministic wider widths). Synthetic typed IR checks include partial-register merge and 32-bit zero-extension, undefined state, mistyped/duplicate SSA values and independently C-compiled flag observations for signed overflow, unsigned carry and borrow. The C lowerer produces flag assignments and explicit definedness checks independently, with no new branch admission beyond ZF in the x86 frontend. See [IR v1 contract](ir-contract-v1.md).

The shared whole-program IR is now the contract for Wave 2; ARM64 ELF guest lifting, SMT verification, expanded freestanding-C semantics, and dead-flag optimization are not yet included.

## Wave 2 B and A — verifier and first reverse whole-ELF translation

The exact verifier branch tree passed **55 tests, no skips** (16.762s), six new tests beyond Wave 1. Z3 proves valid rewrites and rejects wrong CF vs OF, wrong 32-bit zero-extension, and disappearing undefined-register faults; 10,000 deterministic differential checks are separately reported as tests, never proof.

The ARM64 guest ELF candidate atop verifier passed **62 tests, no skips** (18.720s). Six stripped, self-authored AArch64 ELF fixtures ran under QEMU-user for independent original results, then CHIMERA translated each to native x86-64 and RV64, producing 12 matching target executions (six executed natively on x86, six RV64 under QEMU-user), with matching IR reference. The narrow ARM64 frontend explicitly models register links BL/RET without emulating x86 stack pushes; it maps ARM subtraction C to !borrow. Negative tests reject malformed/alignment-invalid ELF, unsupported instructions, recursive BL and changed link-return continuation. This is genuine reverse ELF translation, not a complete same-process DBT or physical RV64 hardware proof.

Reviewed guest IR extension: typed Select; only 32/64-bit masked shift result ops (no exposed generic arithmetic flags); LinkCall/LinkRet. Verifier explicitly rejects new unsupported operations until modeled. These extensions do not relax x86 instruction admission.

## Wave 2 D — verified optimizer integrated

Exact combined ARM+verifier+optimizer tree: **71 tests passed, no skips** (19.277s). Nine new tests (five optimizer, four model-rewrite tests). The standalone optimizer benchmark recorded 4 proven rewrites, generated C 132→89 lines, .text unchanged 478,713 bytes, and 0.768→0.718 ms single-run 50-launch medians (includes process startup; not reliable speedup evidence). Explicit --opt-verify output matched original fixture exit 246.

Qwen3.8-Max (6,029 tokens) and Command A+ (7,107 tokens) free review suggestions were turned into executable verifier tests: cancellation and identity preserving defined reads pass 10,000-case deterministic fuzz plus Z3; removal of undefined-sensitive reads, incorrect AL high-bit zero extension, and wrong borrow polarity must produce counterexamples. Model prose is not code or proof, and unverified rules are not installed.

## Wave 2 C and mandatory round-trip

77 tests passed, zero skips (26.209s). All four freestanding C fixtures at -O1/-O2 matched native results on x86, AArch64 and RV64 with and without verified optimization (48 output executions), with opt-in bounded dynamic call dispatch for Fibonacci. New positive round-trip compiles original C to native x86 ELF, translates to libc-free generated ARM ELF, re-lifts the emitted ARM file, and translates to native x86 with exact stdout/stderr and exit status. Prior static recursion and malformed/undefined/memory rejection tests remain green. Dynamic negative tests caught corrupted return PCs and recursion depth exhaustion. See [Wave 2 exact audit and benchmarks](wave2-audit.md), including 89 proven block changes and 16 unsupported unchanged cases.
