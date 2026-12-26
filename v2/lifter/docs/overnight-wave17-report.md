# CHIMERA overnight engineering report — Wave 17 checkpoint

**Verified checkpoint:** `00a89d9dd53edb23bfcf33e863ec11446b0506de` (04:48 IST, 25 December 2026). **353/353 regression tests passed, zero skips, 187.074 seconds.** This report records that checkpoint, not changes made after it.

## ELI5: what we built

Imagine a program is written in a language one CPU understands. CHIMERA reads the compiled machine-code bytes (not the original source), translates supported instructions into a shared intermediate language, then turns that language into instructions for another CPU. Unlike a conventional always-interpreted emulator, the AOT route produces an executable that contains target machine code; the DBT route lazily compiles admitted guest blocks into host-native functions at run time. Neither route yet provides universal application compatibility.

```text
Original owned ELF (x86-64 / restricted AArch64)
          ↓ admit + decode machine bytes
Typed guest IR: registers, flags, checked memory, control flow
          ├── reference evaluator (correctness baseline)
          ├── equivalence-checked local/region optimization
          ├── generated C → native compiler → x86 / ARM64 / RV64 ELF
          └── LLVM native block JIT → checked guest runtime
```

The project now has a defined IR contract, bidirectional x86/AArch64 lifting for a narrow subset, bounded native stack/call and return semantics, checked guest-memory effects, selected guest-process entry/virtual Linux services and limited x86 v128 handling. Z3 and concrete differential tests protect supported optimization contracts; uncertainty is rejected rather than silently bypassing the checks.

## Real demos (source-owned, binary-only translation)

- **VirtuMera:** a terminal puzzle with an actual mutable grid and player movement, wall collisions, scores and three collectible stars. The original program was compiled and stripped; the translator consumes only its ELF. All nine boards are computed from state. Fresh default winning replay: **749 exact stdout bytes**, empty stderr, exit 0 in original native x86 and all three translated targets (x86-64, AArch64, RV64). The alternate `RDL` replay legitimately exits 1, matching across targets. The user can provide a bounded move string; AOT captures the argv snapshot at translation time, while a separate DBT path accepts explicit finite stdin bytes, not live keyboard input.
- **Reverse demo:** independently authored AArch64 VirtuMera → CHIMERA → native x86-64, matching the independently calculated replay. ARM original is executed under QEMU-user for comparison.
- **MiniVM:** an actual small nested interpreter with a fixed original 22-byte instruction stream and original sprite. It fetches and decodes instructions, mutates 16 virtual registers and an 8×8 display, rendering four varying frames with collisions 0, 0, 0, 1; native, independent Python oracle, translated ARM/RV64 and native DBT match. Not a GBA emulator or full CHIP-8 implementation; no external ROM loader, keyboard, sound or timers.

There is also a real x86 → generated freestanding AArch64 ELF → re-lifted native x86 binary-only round trip (the intermediate machine code is the second input), output `CHIMERA roundtrip\n`, status 42. The earlier 12 owned x86 fixture matrix verified 36 cross-target executions; four freestanding C workloads at GCC O1/O2 with/without verified optimization produced 48 target executions in the earlier suite. No translation fallback was used. QEMU-user executes foreign binaries for observation on an x86 host; it is not CHIMERA's translation mechanism. No physical ARM/RISC-V benchmark or execution claim.

## Demonstrated measurements

Earlier independently rechecked raw medians, 10 alternating fresh-run pairs each, exact fixture parity. Shared native JIT engine vs independent engine:

| Owned fixture | Before (ms) | After (ms) | Ratio |
|---|---:|---:|---:|
| Scalar loop | 38.9198 | 28.4741 | 1.367× |
| Bitcount | 74.1000 | 51.7870 | 1.431× |
| Calls | 55.3996 | 38.9250 | 1.423× |
| VirtuMera | 906.2424 | 655.0818 | 1.383× |
| Vector fill | 111.4119 | 84.1079 | 1.325× |
| Virtual runtime | 153.8064 | 100.2096 | 1.535× |
| MiniVM | 817.0519 | 534.5114 | 1.529× |

These are fresh-run setup + lazy compilation + dispatch + teardown timings, **not** steady-state program throughput, physical foreign-machine speed, nor general native-vs-emulator performance. One independently measured isolated verified region's relocatable object code shrank 437 → 231 bytes (47.14%); no latency measurement for that region. Earlier AOT warm-launch medians were mixed. The 17 audited native-region hits/checks with zero fallback demonstrate correctness under deliberately shadow-checked execution, not speed.

## Current limitations and next milestone

The goal of arbitrary Windows/Linux/macOS/Android application translation is **not finished**. The present engine targets constrained original static Linux executable subsets; no complete libc, dynamic linking, PE/Mach-O/APK execution, Win32/Android API compatibility, general indirect dispatch, general SIMD/FP, threads, GPU placement or full application runtime. It is not a sandbox for unknown binaries.

The two real repository-owned static musl probes (argv/stdio and allocation) run correctly as original native/QEMU references with exit 37, but CHIMERA still refuses admission at an indirect call whose singleton target cannot be established. That is concrete evidence of the current boundary, not a translated libc success. We should pursue sound proof and tested runtime compatibility, not relax admission to pretend the app runs. The next meaningful checkpoint is successful full execution of a larger independently compiled owned program, matched against exact native output/status, followed by widening the supported input and ABI contracts one verified step at a time.

## Reproduce

On x86-64 Linux with pinned Python dependencies, GCC/binutils, cross-compilers or Zig and QEMU-user:

```sh
python -m pip install -r requirements.txt -r requirements-cross.txt -r requirements-jit.txt -r requirements-verify.txt
python -m unittest discover -s tests -v
python scripts/build_virtumera.py --out ./virtumera-build
python scripts/build_virtumera.py --out ./virtumera-my-moves --moves RDL
```

Use fresh output directories. Builder manifests record exact ELF and output hashes/size, compiler versions, argument snapshots and execution methods. Reproducing the same hashes requires matching toolchain and paths. See [README](../README.md), [Wave 17 audit](wave17-arena-demo-audit.md), [Wave 2 audit](wave2-audit.md), [game](../examples/virtumera/README.md) and [MiniVM](../examples/virtumera/MINI_VM.md).

