# CHIMERA Round 1 Design

## 1. Position and honest differentiator

CHIMERA is a binary-first translator: its input is an executable, not source. The primary product is a **content-addressed multi-target package containing real native ELF executables**. Each executable contains translated native code plus a small runtime; it must not be an interpreter or a launcher that merely hides the original x86 program. A future DBT path can translate unsupported blocks into the same process, but only through the same guest-state and guest-memory engine. If a block cannot be translated correctly, CHIMERA must stop with a precise guest PC and reason, not restart an externally effectful process on another backend.

The prior art substantially overlaps the obvious version of this idea. Arancini is reported to already provide x86-64 Linux AOT plus runtime DBT for x86-64, AArch64 and RV64G, including TSO handling. ElevatorII is reported to provide fully static x86-64-to-AArch64 translation, with limitations including single-threading, generated code and exceptions, and large output. Therefore “AOT plus DBT,” “cross-ISA translation,” or “support three targets” are not CHIMERA’s novelty claims.

The testable differentiator is narrower:

> **An evidence-bearing, per-region translation plan and portable artifact that places each guest region among AOT, JIT/DBT fallback, refusal, and later accelerator execution under one precise guest-state contract, and measurably improves the code-size/performance/coverage frontier over all-AOT and AOT-plus-unconditional-fallback policies.**

That claim is not established yet. It requires comparison with Arancini when legally and technically available, with ElevatorII where artifacts/code permit, and with QEMU. A single policy or metadata format is not enough; the research result must be empirical. Future GPU/tensor work is an optional optimization of regions proved pure, never a prerequisite.

## 2. Bootstrap decision

For the first 48 hours, build a **clean, narrow independent prototype**, not a fork of Arancini. This avoids making an unaudited or poorly understood engine a dependency, keeps the semantic contract visible, and produces a demonstrable native-code artifact quickly. We will separately evaluate Arancini for integration after inspecting its actual license, maintenance status, host requirements, tests and runtime assumptions. No license or maintenance claim is assumed here. If Arancini is compatible and robust, it may become a backend/runtime component or a comparison baseline; it should not silently define CHIMERA’s semantics.

Existing components to reuse where their licenses and behavior are verified:

- `pyelftools` or equivalent for ELF parsing; Capstone or iced-x86 for decoding;
- Clang/LLD or GNU assemblers/linkers for assembling and linking generated target code;
- Linux system-call ABI documentation and QEMU-user as an **external test oracle**;
- Remill or another lifter only after validating flags, faults and memory-order behavior;
- Arancini/QEMU/FEX/Box64 as possible baselines or later engines, subject to license and availability checks.

CHIMERA must implement:

- the explicit guest-state/memory contract;
- a semantics IR that preserves guest PC, flag definedness, memory effects and fault order;
- support classification and per-region plans;
- the package format and provenance;
- native target code generation/runtime glue for the chosen prototype subset;
- precise PC/state metadata;
- the same-process fallback dispatcher and compatible code-cache rules;
- the adaptive placement/cost model and later purity boundary.

LLVM IR will not be used as the universal semantic representation. Guest address layout, explicit flags, fault restart, ABI state and memory order are not preserved by generic LLVM IR. LLVM may be used later as a backend after CHIMERA has represented those semantics itself.

## 3. Guest model and target paths

A `GuestState` must explicitly contain the general registers, guest PC, defined flag bits, vector/FP state when supported, TLS/segment bases, and runtime-owned metadata. Guest memory is a separate object containing mapped guest virtual address ranges, permissions, bytes and lazy-loading state. Host pointers never become guest pointers implicitly.

Every translated instruction carries:

- guest PC and length;
- explicit reads/writes, including flags;
- ordered memory reads/writes and fault point;
- control-flow target;
- supported/unsupported classification.

Native code may cache guest registers inside a region, but must commit according to the metadata before a fault, syscall, signal, helper call or region exit. Guest faults must identify the originating guest PC and whether restart is valid. This is necessary for later signals, page faults and DBT fallback.

The target paths are:

- **x86-64:** translated or relocatable native code using the same runtime and explicit TSO rules; never assume byte identity is sufficient.
- **AArch64:** explicit acquire/release and barrier mappings; x86 TSO must not be weakened merely because most prototype fixtures are single-threaded.
- **RV64G/RISC-V:** RV64G code with Linux ABI support where practical; AMOs/fences and alignment handling must preserve guest behavior. Toolchain-produced RV64GC executables must be labeled as RV64GC platform binaries even if CHIMERA-emitted instructions are RV64G.

Arancini’s reported formal TSO work should be reused or independently validated before claiming threaded correctness. In the prototype, concurrency is out of scope but the semantic representation must not erase atomics, barriers or ordered I/O.

Linux ABI compatibility is a later gate, not something supplied by mapping native glibc. It requires guest `PT_LOAD`, load bias, BSS, stack with `argv/envp/auxv`, syscall and errno translation, then dynamic linker behavior, relocations, TLS, symbol versioning, `dlopen`, threads and signals. Native-library thunks are explicit ABI bridges and are never assumed valid merely because the host also has a `libc.so`.

## 4. Architecture and interfaces

Initial modules:

1. `image`: ELF validation, `PT_LOAD`/entry/BSS model, build-ID/hash, segment intervals.
2. `decode-x86`: bounded instruction decode plus support classifier; unsupported instructions produce a structured diagnosis.
3. `sem`: explicit effect IR with registers, flags, memory, control flow and fault points.
4. `plan`: region discovery and disposition (`AOT`, `JIT`, `FALLBACK`, `REFUSE`, later `ACCEL`), with evidence and cost estimates.
5. `codegen/{x86_64,aarch64,rv64}`: target code and per-instruction metadata.
6. `runtime`: loader, bounded guest memory, state transitions, helpers, syscalls, exact refusal, dispatcher.
7. `dbt`: later block translator using the same decoder/IR/runtime and same live `GuestState`.
8. `artifact`: deterministic package/manifest creation and verification.
9. `purity-accel`: later analysis and device bridge; not in the first milestone.

Key internal interfaces are:

- `load_guest_image(bytes) -> GuestImage`
- `decode_block(image, pc) -> SemRegion | Unsupported(pc, opcode, reason)`
- `plan(image, profiles?) -> TranslationPlan`
- `compile(region, target_features) -> NativeRegion + Metadata`
- `enter_region(state, memory, native_region) -> ExitReason`
- `dispatch(state, memory, pc) -> …`, choosing AOT, JIT, or refusal from the same state object
- `map/read/write/fetch` operations that enforce guest mappings and report guest faults

A `NativeRegion` ABI receives the shared state/memory handles and returns one of `NEXT_PC`, `SYSCALL`, `GUEST_FAULT`, `UNSUPPORTED`, or `EXIT`. It cannot create a hidden copy of guest state. This is also the foundation of safe partial translation.

A DBT block cache key includes at least: guest image SHA-256 or build ID, guest page contents/version, guest PC, target ISA and host features, translator/runtime version, codegen options and plan hash. A cached block is never reused when any part differs. Fallback occurs within the running process and only at a metadata-defined boundary.

## 5. Package and executable format

A `.chimera` package is not a single conventional fat ELF. It is a deterministic container: magic/version, canonical JSON manifest, length-prefixed payloads, and SHA-256 digests. Linux distribution is a package containing one native ELF per target plus an optional selector/installer; this avoids claiming that an ordinary ELF can execute on every architecture.

Manifest fields include:

- schema and package IDs;
- guest ELF hash, class, machine, type, entry, segment map and build ID if present;
- target variants: triple, ELF machine/ABI, required ISA features, executable hash;
- per-region plan: guest range, disposition, backend, evidence, metadata digest;
- runtime version and options;
- optional guest-image payload for future DBT, explicitly marked non-executable;
- provenance and license notices.

Each target ELF contains native translated `.text`, constants, runtime/helpers and a `.chimera.meta` section mapping guest PCs to target offsets, state commitment points, fault descriptors and plan entries. An AOT-only executable does **not** contain executable original x86 code. If a later executable includes a guest image for fallback, it is data used by the same-process translator and is clearly reported in the manifest; it is not a wrapper that “runs” the original by interpretation.

Labels must be literal: `AOT`, `JIT/DBT`, `REFUSE`, with target/backend and coverage ranges. A package must never describe fallback or a QEMU-invoking path as translated AOT code.

## 6. The coherent 48-hour prototype

Choose the **smallest useful subset**:

- freestanding, statically linked, non-PIE x86-64 `ET_EXEC`;
- single thread;
- scalar integer registers, stack operations, direct branches/calls and returns;
- bounded memory loads/stores, comparisons and conditional branches;
- Linux `write` and `exit` system calls;
- no signals, dynamic linking, TLS, self-modifying code, SIMD, exceptions or atomics.

The prototype translator will be Python using ELF parsing and Capstone, emitting AArch64 and RV64G assembly templates and per-instruction metadata. Clang/LLD or the cross toolchain assembles and links a native ELF containing generated code plus a small C/assembly runtime. Memory accesses initially go through checked runtime helpers: this is slower but preserves bounded memory, guest addresses and fault reporting. Flags are represented explicitly or computed by helpers rather than borrowed blindly from the host. Optimization comes later.

Fixture construction is separate from translation: a small `_start`-based C/assembly program is compiled to stripped x86-64 static `ET_EXEC`. It performs a loop/checksum over bounded memory, uses the stack and conditional branches, writes a deterministic result, and exits with a nontrivial code. A negative fixture contains an unsupported instruction and must be rejected at its exact PC before producing an executable. The translator never reads fixture source.

The 48-hour demo is:

1. verify original input with `readelf` (`x86-64`, `ET_EXEC`, static) and disassembly;
2. translate it to an AArch64 ELF and an RV64G/RV64GC-platform ELF;
3. verify target `e_machine` and native disassembly; verify that AOT executables do not carry executable x86 code;
4. execute original under `qemu-x86_64`, and target ELFs under `qemu-aarch64`/`qemu-riscv64`;
5. compare stdout and exit status; verify unsupported-injection rejection and manifest hashes.

QEMU-user is a cross-execution correctness check, not evidence of native performance. Performance claims wait for physical AArch64/RISC-V hardware.

## 7. Construction order and gates

Construction must proceed through explicit gates:

- **G0 — Input:** accept only recognized ELF layouts; report unsupported machine/type/features.
- **G1 — Instruction semantics:** unit tests for each supported instruction, including defined flags and memory-fault order.
- **G2 — Artifact reality:** target ELF contains target machine code; manifest hashes verify; no hidden interpreter.
- **G3 — Differential behavior:** stdout/exit and targeted defined-state checks match QEMU on fixtures. Undefined x86 flags are never compared.
- **G4 — Refusal:** every unsupported opcode fails loudly at translation time or at a certified runtime boundary, never silently.
- Later: guest faults/signals and restart, syscall/errno compatibility, TSO/atomic litmus tests, dynamic linking/TLS, and concurrency.

The prototype must favor explicit refusal over optimistic translation. If memory checking or flag reconstruction is incomplete, that construct is unsupported.

## 8. Two-to-six-week expansion and hypotheses

Weeks 1–2 broaden scalar integer control flow, stack, calls, direct memory modes and support classification; add the x86-64 target path; make the package deterministic and auditable. Weeks 3–4 add a Linux process environment for static binaries—`argv/envp/auxv`, segment mapping, common syscalls—and a same-process DBT fallback for blocks that can be translated at runtime. Weeks 5–6 add precise fault/restart metadata tests, stronger TSO atomics, code-size measurements and the first adaptive plan. Dynamic linking, TLS, signals and threads are staged separately; they must not be advertised as complete merely because simple fixtures pass.

Research hypotheses and falsification:

- **H1, adaptive placement:** region-level AOT/JIT/refuse placement improves the size/performance/coverage frontier relative to all-AOT and unconditional fallback. Falsify H1 if, across three or more fixtures and at least one real target, no configuration reduces code size by 20% without more than 5% runtime regression, or improves runtime by 10% without more than 10% size growth, versus the best fixed policy.
- **H2, precise partial translation:** exact PC/fault metadata permits fallback and fault restart without changing defined outputs. Falsify if any defined test differs, if fallback requires restarting or duplicating guest memory, or if metadata/helper overhead dominates the measured gain.
- **H3, compactness:** support-aware compact sections reduce ElevatorII-style code expansion without an unacceptable latency cost. This is measured, not inferred from published averages.
- **H4, later purity acceleration:** only after effects, aliasing and memory versions are proved can a region be offloaded. Falsify whenever transfers/synchronization exceed CPU time or outputs differ; CPU fallback remains the default. This is not a Round-1 milestone.

Benchmarks begin with self-authored fixtures: integer loops, branches, recursion/stack, byte/word memory, checksum/memcpy-like kernels, syscall output and refusal cases. Baselines are native target `-O3` built from the fixture source, QEMU-user running the original, and Arancini/FEX/Box64/ElevatorII only where legally and technically runnable on identical inputs. Native timing is collected only on physical hardware. No aggregate speedup is claimed from QEMU timings.

## 9. Licensing and claims discipline

Before incorporating Arancini, Remill, FEX, Box64, QEMU code or generated-runtime support, record its exact license, version, notices, dependency obligations and supported hosts. QEMU used only as an external verification process should remain external unless license compatibility is deliberately resolved. No proprietary code or copied snippets are embedded. Public claims must distinguish “implemented and measured,” “reported by prior work,” and “planned.” The strongest defensible Round-1 claim is a small binary-to-native prototype with explicit rejection and verifiable target ELFs; the research claim remains open until the adaptive-plan hypothesis survives comparison and falsification.