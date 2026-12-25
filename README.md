# CHIMERA

**Binary-first, adaptive cross-architecture execution.** CHIMERA translates an admitted existing executable from machine bytes into typed guest IR, then either emits native target code ahead of time or executes admitted blocks through a native JIT. The long-term goal is cross-ISA and cross-OS compatibility; the current implementation is a bounded Linux research prototype, not a general emulator or a sandbox.

## What works today

| Capability | Current scope |
|---|---|
| Static ELF input | Narrow Linux x86-64 and AArch64 ET_EXEC subsets; strict structural and instruction admission |
| AOT output | Actual x86-64, AArch64 and RV64 machine code via generated C and a native/cross compiler; no guest instruction interpreter in the output |
| Whole-guest IR/reference | Explicit registers, known-bit/flag state, scalar ALU, checked memory/stack, direct control flow, return continuations |
| Native-block DBT | Lazy LLVM compilation of admitted blocks; checked guest state; independent or run-local shared engine; no arbitrary guest native pointers |
| Calls | Static context-sensitive calls, opt-in bounded dynamic-return AOT, and limited singleton-proven indirect targets in the Linux runtime profile; not general indirect dispatch |
| Linux process entry | Opt-in x86-64 argc/argv/envp/auxv snapshot; validated PHDR and opt-in static TLS metadata; generated AOT artifacts embed arguments at translation time |
| Virtual input | Explicit bounded DBT stdin bytes via `--stdin-text`; no inherited keyboard/host stdin or interactive terminal |
| Vectors | Explicit limited legacy x86 v128 subset via `--allow-vector`; not general SSE/AVX/FP coverage |
| Virtual Linux runtime | Explicit `--linux-runtime` for bounded x86 memory, TLS-pointer/TID state and selected synthetic stdio services (including denied open, nonterminal ioctl and bounded writev); no arbitrary host syscall passthrough |
| External compatibility | Explicit native/QEMU-user execution for trusted compatible guests; ELF, PE, Mach-O and APK metadata inspection only outside supported execution paths |

Default admission stays narrow. Unsupported instructions, layouts and operations fail closed. The runtime does not model arbitrary files, networking, threads, signals, dynamic linking, PIE, full TLS/libc or normal OS process state. Static TLS metadata is not a prebuilt TCB. External executable targets are not automatically downloaded or used as a fallback. The x86 runtime profile and the separate AArch64 freestanding bridge have different admitted subsets; combinations not implemented are rejected.

Historical verified bootstrap: twelve owned x86 fixtures translated to three architectures, all 36 target executions matched output and exit status. Foreign targets were executed under QEMU-user on the x86 host, not on physical ARM/RISC-V hardware. [Bootstrap validation](docs/validation.md) and [Wave 2 audit](docs/wave2-audit.md) record those earlier measurements; use the current regression suite for the current tree.

## Reproduce the demos

On x86-64 Linux, use Python 3.10+, GNU GCC/binutils, static cross compilers or Zig and QEMU-user. Install pinned Python dependencies in a virtual environment:

```sh
python -m pip install -r requirements.txt -r requirements-cross.txt \
  -r requirements-jit.txt -r requirements-verify.txt
python -m unittest discover -s tests -v
```

### COBS serial packet round trip

```sh
python -m scripts.build_cobs --out cobs-demo --hex 11220033ff
```

Build the upstream MIT-licensed cobs-c encoder and decoder into a stripped x86-64 ELF. Check the framed packet and recovered bytes against an independent oracle across native execution, CHIMERA IR, DBT and x86-64, AArch64 and RV64 AOT. [Demo instructions and provenance](examples/cobs/README.md) cover variable input, the argv snapshot and QEMU execution of the foreign outputs.

### VirtuMera: binary-only translation of an original game

```sh
python scripts/build_virtumera.py --out ./virtumera-build
python scripts/build_virtumera.py --out ./virtumera-my-moves --moves RDL
python -m unittest discover -s tests -p test_virtumera.py -v
```

Use fresh output directories. The builder compiles and strips the owned x86 game once, translates its ELF to x86-64, AArch64 and RV64, verifies target ELF headers and executes each to compare exact stdout, stderr and exit status. The manifest records each hash, size, argv snapshot and execution method. QEMU executes only the emitted foreign binaries as an independent oracle, not as a translator. Default moves are `RRDRDDRD` (win, exit 0); `RDL` is a legitimate unfinished puzzle (game exit 1, builder exit 0 if the outputs match). A new AOT artifact is needed for a different argument snapshot. [Full demo commands](examples/virtumera/README.md) include the independent ARM guest, reverse translation to native x86, and scripted DBT stdin.

The same regression file also contains a self-authored **MiniVM** demonstrator: a fixed-ROM, CHIP-8-inspired interpreter with four actual display updates, collision results `0,0,0,1` and final `VM halted\n`, exit 0. Tests compare the original guest, independent Python oracle, AOT target executions and native-block DBT. No external ROMs, proprietary titles or arbitrary CHIP-8 compatibility.

### QOI image encoding from a stripped binary

```sh
python -m scripts.build_qoi --out tile-demo
```

Encode an 8×8 RGBA tile with the upstream MIT-licensed QOI encoder. The builder checks all 64 pixels with an independent decoder and compares complete QOI files across native, CHIMERA IR, DBT and three AOT targets. [Input format, provenance and CLI examples](examples/qoi/README.md) explain how to encode your own tile.

### Small cross-ISA AOT smoke test

```sh
D="$(mktemp -d)"
as --64 -o "$D/exit.o" tests/fixtures/exit42.S
ld -m elf_x86_64 -s -static --build-id=none -o "$D/x86" "$D/exit.o"
python -m chimera.inspect "$D/x86"
python -m chimera "$D/x86" --target aarch64 -o "$D/arm"
python -m chimera "$D/x86" --target riscv64 -o "$D/rv"
readelf -h "$D/arm"
readelf -h "$D/rv"
qemu-aarch64 "$D/arm"; echo $?
qemu-riscv64 "$D/rv"; echo $?
```

Both examples should exit 42 with no output. Translation refuses to overwrite existing outputs.

### Explicit trusted execution modes

```sh
python -m chimera plan ./virtumera-build/virtumera-source-x86 --backend aot --guest-entry -- RRRDDRD
python -m chimera run ./virtumera-build/virtumera-source-x86 --backend dbt --guest-entry --shared-engine --trust-input -- RRRDDRD
```

The winning replay ends with `Solved: all stars collected.\n`, status 0. Planning is static and does not execute the guest. `run` requires explicit `--trust-input`; selected backends are not sandboxes. A separate DBT-only stdin entry fixture appears in the game README. Vector/runtime CLI flags are explicit; `--stdin-text` currently cannot combine with the entry/vector/runtime CLI profiles.

For metadata or external compatibility, select the backend explicitly:

```sh
python -m chimera probe /path/to/owned-application
python -m chimera plan /path/to/owned-application --backend native
python -m chimera plan /path/to/owned-foreign.elf --backend qemu --sysroot /path/to/guest-root
```

For trusted Windows x64 console applications on Linux x86-64, put a matching
wine64 (or wine) and wineserver64 (or wineserver) on PATH. From the intended
working directory, use the following commands with Chimera on PYTHONPATH.

    python -m chimera explain /path/to/7z.exe -- h -scrcCRC32 License.txt
    python -m chimera run /path/to/7z.exe --trust-input --timeout 95 -- h -scrcCRC32 License.txt

[Wine compatibility and validation](docs/wine.md) describes the tested build,
private prefix and limitations. Native, Wine and QEMU-user execution are distinct
from CHIMERA AOT/JIT conversion. Mach-O and APK remain metadata-only.

## Owned libc hurdle probe (not translated execution)

```sh
python scripts/probe_libc_owned.py --fixture argv
python scripts/probe_libc_owned.py --fixture alloc
```

The script accepts only these repository-owned C fixtures, builds static x86-64 musl executables using installed Zig, measures their native result and optionally records QEMU's external execution/syscall trace. It then reports CHIMERA's static admission separately, including legacy rejection and the explicit TLS+entry+vector+runtime profile when available. Expected native fixture results:

| Fixture | stdout | stderr | Exit |
|---|---|---|---:|
| argv | `argc=3\|hello world\|--literal\n` | `fixture stderr\n` | 37 |
| alloc | `sum=10480 argc=2\n` | empty | 37 |

The report deliberately never executes a CHIMERA-translated libc fixture. A successful native or QEMU reference does not demonstrate libc compatibility; an `admitted_not_executed` report is also not an execution result. Record the actual first rejection at the checked compiler/version rather than extrapolating from older probes. These are the current research hurdles, not a claim arbitrary applications work.

## Additional research paths

- [Typed whole-guest IR](docs/ir-contract-v1.md), [static TLS metadata](docs/static-tls-loader.md), [program-entry registers](docs/linux-entry-registers.md).
- [Verified local optimizer](docs/verified-optimization.md): opt-in `--opt-verify` installs independently proven local rewrites only; unsupported candidates remain unchanged. No general performance claim.
- [Wave 2 exact audit](docs/wave2-audit.md): historical four freestanding C workloads at GCC -O1/-O2, bounded recursive Fibonacci and real x86 → freestanding ARM → native x86 binary round trip; output `CHIMERA roundtrip\n`, exit 42.
- Separate pure-function leaf JIT emits native JIT functions or relocatable objects from admitted exact raw x86-64/AArch64 leaf bytes; not a standalone executable or whole-program compatibility path.

```sh
python -m chimera leaf owned-function.bin --guest x86_64 --argc 2 --backend jit --args 40 2
python -m chimera leaf owned-function.bin --guest x86_64 --argc 2 --backend object --target aarch64 --output new-leaf.o
```

The input above must be known admitted pure leaf-function bytes, not an arbitrary executable. See [compatibility roadmap](docs/compatibility-backends.md). Prior art includes [Arancini](https://github.com/binary-translation/arancini-exploration), [ElevatorII](https://arxiv.org/abs/2611.19577), [QEMU TCG](https://www.qemu.org/docs/master/devel/tcg.html), and [Remill](https://github.com/lifting-bits/remill). Cross-ISA translation itself is not novel. General OS/API compatibility, wider ISA support, accelerator placement and automatic hybrid fallback are research goals, not measured achievements.

No credentials, private inputs or provider secrets belong in this repository.
