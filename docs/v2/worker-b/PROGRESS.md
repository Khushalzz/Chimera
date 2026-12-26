# Worker B (Windows-to-Android track) — Progress

Branch: `v2/worker-b-windows` (worktree `/home/etamania/worktrees/worker-b`).

## Implemented (uncommitted milestone being pushed)

- `v2/lifter/chimera/pe_reloc.py` — PE32+ base relocation table parser and bounded
  load-time application. Supports `IMAGE_REL_BASED_DIR64` (10) and
  `IMAGE_REL_BASED_HIGHLOW` (3); `ABSOLUTE` (0) only as padding. Every other
  relocation type, misaligned page RVA, truncated block, DIR64 value outside the
  preferred image, and HIGHLOW 32-bit overflow is rejected explicitly.
- `v2/lifter/chimera/win32_imports.py` — deterministic minimal Win32 model:
  modeled set `kernel32.dll!{ExitProcess, GetStdHandle, WriteFile, lstrlenA}`,
  deterministic synthetic stub addresses at `0x70000000 + 0x10*index`, explicit
  `UnmodeledImportError` for anything else (including all ordinal imports),
  deterministic `STD_*` DWORD to synthetic HANDLE mapping and stream fd mapping.
- `v2/lifter/chimera/pe_loader.py` — strict bounded PE32+ (AMD64 EXE) loader:
  DOS/PE/COFF/optional-header validation, section mapping into
  `chimera.elf.Segment` tuples with PF_R/PF_W/PF_X (W+X rejected), BSS zero-fill,
  SizeOfImage/SectionAlignment/FileAlignment checks, data-directory admission
  (TLS/bound/delay/CLR/security rejected), base relocation application at a
  non-preferred base, import directory parsing (by-name and by-ordinal, INT
  fallback to IAT), IAT binding to synthetic stubs. `PeImage` exposes
  `entry`, `segments`, `machine=62`, `tls=None`, `read_exec`, `read_static`.
- `v2/lifter/chimera/win32_abi.py` — `lift_win32_image(image)`: Win64 process-entry
  facts (RSP = STACK_TOP-8 = 8 mod 16, 32-byte caller shadow space, synthetic
  zeroed GPRs, defined return-address sentinel), reuses unmodified
  `x86_lifter.decode/lower/Facts` for all ordinary instructions, and expands
  modeled import calls into existing IR nodes/effects only:
  - `GetStdHandle` -> deterministic handle constants (constant-folded when the
    argument is statically known, otherwise runtime compare/select),
  - `WriteFile` -> handle validation branch, DWORD store of bytes-written when
    `lpNumberOfBytesWritten != NULL`, `ir.Syscall('write', (fd, buf, len))` with
    volatile-register + RFLAGS clobbers, FALSE return for invalid handles,
  - `ExitProcess` -> `ir.Exit(rcx)` (also accepts compiler tail-call `jmp [iat]`),
  - `lstrlenA` -> static fold from readable PE mapping, otherwise a bounded
    runtime byte-scan loop using declared hidden scratch registers.
  Recognized call forms: `call/jmp qword ptr [rip+disp32]` and register-indirect
  `call/jmp r64` when the register is statically known to hold a bound stub
  (constant propagated from `mov r64, [rip+iat]` since the loader patched the
  IAT bytes). Call-site stack alignment is enforced (0 mod 16 at call, 8 at
  tail-call jmp). No host API passthrough, no guest code patching.
- Fixtures: `tests/fixtures/pe_hello.c`, `pe_exit.c`, `pe_dynamic.c`,
  `pe_reloc.c`, `pe_oob.c`, `pe_bad_import.c`, `pe_hello_linux.c`.

## Verified manually (before this commit)

Built with Zig 0.17.1 (`zig cc -target x86_64-windows-gnu -nostdlib -O2
-fno-stack-protector -fno-builtin -mno-sse -mno-sse2 -mno-mmx
-fno-tree-vectorize -fno-asynchronous-unwind-tables -fno-unwind-tables
-Wl,--entry=entry -Wl,--subsystem,console ... -lkernel32`):

| fixture | path | result |
|---|---|---|
| pe_hello.exe | reference interpreter | exit 42, stdout `hello from PE\n`, stderr `pe stderr\n`, 40 blocks, 174 steps |
| pe_hello.exe | emitted C, gcc x86_64 native | exit 42, identical stdout/stderr |
| pe_hello.exe | emitted C, zig aarch64 + qemu-aarch64 (x86-host observation) | exit 42, identical stdout/stderr |
| pe_exit.exe | reference + native C (tail-call jmp to ExitProcess) | exit 7, empty output |
| pe_dynamic.exe | reference + native C + aarch64 qemu (runtime lstrlenA loop, dynamic-length WriteFile, invalid-handle FALSE) | exit 0, stdout `dynamic buffer\n` |
| pe_reloc.exe | preferred base and alternate base 0x180000000 (1 DIR64 applied) | exit 42, stdout `reloc ok\n` |
| pe_oob.exe | reference + native C | exit 125, `guest memory fault` (unmapped 0x1000) |
| pe_bad_import.exe | loader | rejected: `unmodeled Win32 import KERNEL32.dll!Sleep` |

## Not yet done / next

- Unit tests `tests/test_pe_*.py` (crafted PE helper + reloc/import/admission
  cases) not yet written.
- `scripts/pe/verify_pe_console.py` end-to-end receipt script and
  `evidence/v2/worker-b/` schema-1 receipt JSON not yet written.
- No external Windows/Wine execution of the PE fixtures (not available on host);
  all claims are static mapping + reference interpreter + emitted C.

## Continuation

```
cd /home/etamania/worktrees/worker-b/v2/lifter
~/venvs/lifter/bin/python -m pytest tests/test_pe_*.py -q -c /dev/null --rootdir=.
~/venvs/lifter/bin/python scripts/pe/verify_pe_console.py --out <dir>
```
