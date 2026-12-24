# CHIMERA

**Binary-first, adaptive cross-architecture execution.** Take an existing executable without access to its source, translate it into target-native machine code ahead of time, and eventually add compatible dynamic fallback for uncovered regions. Initial OS: Linux. Initial input architecture: x86-64. Long-term targets include other CPUs, and optionally GPUs/tensor accelerators for independently validated regions.

## Working bootstrap (2026-12-25)

CHIMERA currently accepts a deliberately narrow subset of stripped, statically linked, non-PIE x86-64 ELF files. It decodes reachable instructions, validates a small register/control-flow semantic model, lifts into the typed whole-guest IR with explicit state effects, lowers that IR to C containing direct control flow, and compiles it to actual x86-64, AArch64 or RISC-V machine code using a native or cross compiler. There is no x86 instruction decoder or interpreter in the generated executable. It is not a recovered original source program.

Verified on an x86-64 Linux test host: twelve guest executables (integer loops, stdout writes, memory, nested/reused direct calls, stack semantics, logical operations, caller-specific facts and non-returning callees) translated to three architectures; all 36 target/fixture combinations produced the original output and exit status. A compatibility-inspection command also reports admitted inputs and rejection reasons without executing them. The foreign-target executables were run with QEMU-user, not on native ARM/RISC-V hardware. Unsupported instructions and unsupported ELF layouts are rejected; no throughput or arbitrary-program compatibility claim.

| Feature | Status |
|---|---|
| Static ELF64 x86-64 and AArch64 parsing | Narrow verified subset |
| AOT native x86-64, AArch64, RISC-V ELF | Verified on fixtures |
| 32/64-bit register mov, xor, add, sub, cmp, test, and, or; ZF branches, direct jump, RIP-relative LEA | Narrow documented subset |
| Linux `write` to stdout/stderr and `exit` | Narrow shim |
| Guest-memory reference model: bounded byte mappings, permissions, BSS, little-endian access, synthetic stack | Implemented and unit-tested |
| Native AOT memory load/store: direct and scaled-index addressing, RIP-relative, little endian, bounded readable/writable guest segments, BSS | Implemented for admitted mov forms; verified on fixtures |
| Native translated stack and direct calls/returns | 64-KiB synthetic stack; 64-bit register/immediate push and register pop; context-sensitive direct calls up to depth eight; checked return continuation |
| Recursive/indirect calls and jumps, process-entry argc/argv/envp/auxv, SIMD, TLS, threads, signals/exceptions, dynamic linking, PIE | Not implemented |
| Runtime JIT/DBT fallback, accelerator offload, cross-OS ABI | Research goals only |

## Reproduce

Python 3.10+, Capstone, GNU x86-64 binutils and a static compiler. On a Linux x86-64 host, optionally use Zig via its Python wheel and install QEMU-user for foreign-target execution.

```sh
python -m pip install -r requirements.txt -r requirements-cross.txt
as --64 -o /tmp/chimera-exit.o tests/fixtures/exit42.S
ld -m elf_x86_64 -s -static --build-id=none -o /tmp/chimera-x86 /tmp/chimera-exit.o
python -m chimera.inspect /tmp/chimera-x86
python -m chimera /tmp/chimera-x86 --target aarch64 -o /tmp/chimera-arm
python -m chimera /tmp/chimera-x86 --target riscv64 -o /tmp/chimera-rv
readelf -h /tmp/chimera-arm
readelf -h /tmp/chimera-rv
qemu-aarch64 /tmp/chimera-arm; echo $?
qemu-riscv64 /tmp/chimera-rv; echo $?
python -m unittest discover -s tests -v
```

Use new output paths; CHIMERA explicitly refuses to overwrite existing output or input files. Only use benign binaries you own or have authorization to translate. The limited runtime rejects unsupported operations rather than pretending to be a complete Linux guest environment.

## Explicit compatibility execution (Linux)
 
For benign binaries you own, CHIMERA can inspect format metadata and select an installed execution backend without compiling or running the guest during planning.

```sh
python -m chimera probe /path/to/application
python -m chimera plan /path/to/application --backend native -- arg1 arg2
python -m chimera run /path/to/application --backend native --trust-input -- arg1 arg2
python -m chimera plan /path/to/foreign.elf --backend qemu --sysroot /path/to/guest-root
python -m chimera run /path/to/foreign.elf --backend qemu --trust-input --sysroot /path/to/guest-root -- arg1
```

The native backend requires compatible CPU/OS; QEMU-user is an **external** installed compatibility runner, not CHIMERA AOT or a sandbox. Explicit AOT runs are available with `--backend aot` for the currently admitted subset and do not support guest arguments. No post-launch fallback, implicit downloads, or automatic installs. Plan admission is advisory, not proof of execution or safety. ELF, PE, Mach-O and APK metadata probes are read-only, with no archive extraction; **PE/Mach-O/APK execution is not yet implemented.**

## Experimental shared-IR leaf JIT (staging proof)

A separate pure leaf-function pipeline now supports explicit raw function bytes lifted from x86-64 SysV or AArch64 AAPCS64 into the same typed 32/64-bit bitvector IR. It provides defined-register validation, a Python reference evaluator, LLVM host-native JIT and native target relocatable object emission. No memory, flags observable by the caller, indirect control flow, or automatic ELF function discovery. The pure-function IR remains distinct from the new whole-program guest IR; this is **not production DBT**. A focused whole-ELF ARM64 input path also supports direct branches, scoped register arithmetic, bounded link-aware calls, basic loads/stores and Linux write/exit. Six original ARM64 binaries translated to x86 and RV64 produced matching behavior; physical ARM64 host performance is unverified.

```sh
python -m pip install -r requirements-jit.txt
python -m chimera leaf owned-function.bin --guest x86_64 --argc 2 --backend jit --args 40 2
python -m chimera leaf owned-function.bin --guest x86_64 --argc 2 --backend object --target aarch64 --output new-leaf.o
```

The input is exact raw bytes of a known admitted pure function including its terminal return, not an arbitrary executable. The object is relocatable, not a standalone application. The native JIT uses internally generated verified LLVM IR, not externally supplied code.

## Whole-guest IR contract (Wave 1)

The [typed guest IR contract](docs/ir-contract-v1.md) separates instruction admission, reference execution and C lowering. All six arithmetic flags are represented explicitly; wider instruction/branch coverage remains a future step.

## Verified local optimization

Install the pinned optional Z3 dependency using `requirements-verify.txt`. The opt-in `--opt-verify` mode uses proven local dead-flag elimination and constant folding; unsupported or non-equivalent rewrites remain unchanged. See [measured benchmark](docs/verified-optimization.md).

## Freestanding C and round-trip verification
 
`--dynamic-calls` enables a bounded checked direct-call and runtime return-site mode for the admitted x86-64 subset (128 live calls; one million block transitions; original static default unchanged). Real GCC `-O1/-O2` CRC32, sort, bit-manipulation and recursive Fibonacci fixtures pass. `--freestanding` is an opt-in AArch64 output bridge with no libc startup; it is used for a genuine x86 → generated ARM → native x86 round-trip. See [Wave 2 validation and measurements](docs/wave2-audit.md).

## Research roadmap

Arancini ([ASPLOS 2026](https://github.com/binary-translation/arancini-exploration)) already combines static and dynamic cross-ISA translation. [ElevatorII](https://arxiv.org/abs/2611.19577) demonstrates fully static x86-64 to AArch64 recompilation with a substantial code-size tradeoff. [QEMU TCG](https://www.qemu.org/docs/master/devel/tcg.html), [Remill](https://github.com/lifting-bits/remill), FEX and Box64 are additional foundations and comparators. Cross-ISA translation itself is not a new invention.

CHIMERA will investigate evidence-bearing translation plans, compact multi-target artifacts, explicit correctness coverage and adaptive execution strategies. [Design notes](docs/deepseek-max-round1.md) are research proposals, not implemented features. Next: expand guest semantics and add a compatibility runner using existing licensed backends. The ultimate goal is binary-only execution/packaging across CPUs and operating systems; converting the instruction set alone does not replace Windows, Linux, macOS or Android APIs. Native AOT is a narrow fast path, not arbitrary app compatibility.

No credentials, private inputs, or provider secrets belong in this repository.
