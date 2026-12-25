# Track 1 Multi-Architecture Fixture Build Notes (`lab/w1`)

Source: `lab/w1/src/arch_test.c` (self-authored, BSD-0/public-domain-style test code, stdlib libc only).
Workload: parses integer `argv[1]` (default `12345`), computes reflected IEEE CRC32 (`poly 0xEDB88320`, init/xor `0xFFFFFFFF`, identical to Python `zlib.crc32`) of ASCII `"Chimera:<seed>"`, reads guest endianness via a `union`, prints:
`ARCH_TEST_OK crc=<8hex> bits=<32|64> endian=<le|be>` and exits `0` (or `42` when given `--exit42`).

Expected output for default seed `12345` is deterministic and checked in `lab/w1/run_and_record.py` against Python `zlib.crc32`, plus exact `bits` and `endian` fields — a wrong-endian or wrong-bitness execution fails `observable_output_match` even if exit code is 0.

## Exact compiler commands (static default; cross-libc sysroot not required for `-static`)

All cross compilers below are GNU cross GCC frontends on Debian/Ubuntu (`qemu-user` / `qemu-user-static` run the outputs):

| Canonical `guest_arch` | Cross compiler | Exact command | Typical `PT_INTERP` (dynamic build) | QEMU binary candidates |
|---|---|---|---|---|
| `x86_64` | `x86_64-linux-gnu-gcc` | `x86_64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_x86_64` | `/lib64/ld-linux-x86-64.so.2` | `qemu-x86_64` |
| `x86` (i386) | `i686-linux-gnu-gcc` (or host `gcc -m32 -static`) | `i686-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_x86` | `/lib/ld-linux.so.2` | `qemu-i386` |
| `aarch64` | `aarch64-linux-gnu-gcc` | `aarch64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_aarch64` | `/lib/ld-linux-aarch64.so.1` | `qemu-aarch64` |
| `arm` (hard-float) | `arm-linux-gnueabihf-gcc` | `arm-linux-gnueabihf-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_arm_hf` | `/lib/ld-linux-armhf.so.3` | `qemu-arm` |
| `arm` (soft-float) | `arm-linux-gnueabi-gcc` | `arm-linux-gnueabi-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_arm_sf` | `/lib/ld-linux.so.3` | `qemu-arm` |
| `riscv64` | `riscv64-linux-gnu-gcc` | `riscv64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_riscv64` | `/lib/ld-linux-riscv64-lp64d.so.1` | `qemu-riscv64` |
| `ppc64` (BE) | `powerpc64-linux-gnu-gcc` | `powerpc64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_ppc64` | `/lib/ld64.so.1` | `qemu-ppc64` |
| `ppc64le` | `powerpc64le-linux-gnu-gcc` | `powerpc64le-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_ppc64le` | `/lib64/ld64.so.2` | `qemu-ppc64el`, `qemu-ppc64` |
| `ppc` (BE 32) | `powerpc-linux-gnu-gcc` | `powerpc-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_ppc` | `/lib/ld.so.1` | `qemu-ppc` |
| `mips64` (BE n64) | `mips64-linux-gnuabi64-gcc` | `mips64-linux-gnuabi64-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_mips64` | `/lib64/ld.so.1` | `qemu-mips64` |
| `mips64el` (LE n64) | `mips64el-linux-gnuabi64-gcc` | `mips64el-linux-gnuabi64-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_mips64el` | `/lib64/ld.so.1` | `qemu-mips64el` |
| `mips` (BE o32) | `mips-linux-gnu-gcc` | `mips-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_mips` | `/lib/ld.so.1` | `qemu-mips` |
| `mipsel` (LE o32) | `mipsel-linux-gnu-gcc` | `mipsel-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_mipsel` | `/lib/ld.so.1` | `qemu-mipsel` |
| `s390x` (BE 64) | `s390x-linux-gnu-gcc` | `s390x-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_s390x` | `/lib/ld64.so.1` | `qemu-s390x` |
| `loongarch64` | `loongarch64-linux-gnu-gcc` | `loongarch64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -static src/arch_test.c -o arch_test_loongarch64` | `/lib64/ld-linux-loongarch-lp64d.so.1` | `qemu-loongarch64` |

Batch build on a Linux/CI host (outputs must go outside git or into an untracked temp dir — never commit `*.elf` or built binaries):
`bash lab/w1/build_fixtures.sh "$TMPDIR/chimera-w1-artifacts"`

Dynamic cross-libc check (exercises `-L <sysroot>` and `PT_INTERP` validation): omit `-static` and pass `--sysroot /usr/<triplet>` after verifying the loader exists at `sysroot/<PT_INTERP>` (see `docs/phase2-integration/w1.md` for cross-libc package list).

## Build & run status on THIS workstation (2026-12-25, Windows 11 `win32`)

- Python: `3.13.12` (`C:\Users\Ketamania\.workbuddy-ai\binaries\python\versions\3.13.12`).
- Cross compilers on Windows PATH (`gcc-*-linux-gnu-gcc`, `clang`, `zig`, `i686-linux-gnu-gcc`): **none found**; Windows `gcc` absent from PATH as well (not probed further because WSL is blocked).
- Native Windows `qemu-*` binaries on PATH: **none found**.
- WSL2 (`wsl.exe -l -q`): **blocked by host sandbox Program Blacklist** (`/c/WINDOWS/system32/wsl.exe: Permission denied`, `PROGRAM BLOCKED BY SECURITY POLICY`, non-bypassable per runtime policy; we did not attempt any workaround).
- Therefore **zero fixtures were cross-compiled here and zero live guest runs were executed**. No compiler versions for cross GCC can be truthfully reported from this host; `build_fixtures.sh` prints exact `$cc --version` lines when run on a real Linux host.
