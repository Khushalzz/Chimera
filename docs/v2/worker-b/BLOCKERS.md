# Worker B — Blockers

- Unit tests (`tests/test_pe_*.py`) and the receipt-producing verification
  script (`scripts/pe/verify_pe_console.py`) are not written yet; only manual
  end-to-end runs were performed before this checkpoint commit.
- No Windows or Wine runtime is available in this environment, so the PE
  fixtures were never executed by a real Windows loader. Verification is
  limited to: (a) the in-repo reference interpreter on lifted IR, (b) emitted C
  compiled natively for x86-64 Linux and run on host, (c) emitted C compiled for
  AArch64 and run under `qemu-aarch64` (x86-host QEMU observation only, not
  Android hardware), and (d) a native Linux C reference for the expected output.
- Unsupported and explicitly rejected by design: PE32 (non-+), non-AMD64
  machines, DLL images, W+X sections, TLS/bound/delay/CLR/security data
  directories, unsupported relocation types, non-preferred load base without a
  relocation directory, ordinal imports, all unmodeled Win32 imports,
  tail-calls to non-noreturn imports, calls through import thunks reached via
  `jmp [rip+iat]` to non-noreturn functions, indirect calls whose target is not
  statically a bound stub, and call sites whose 16-byte stack alignment is not
  statically proven.
- Hidden IR scratch registers (`w32_t0..w32_t3`) are declared in
  `Program.registers` to carry state across synthetic expansion blocks; this is
  legal under the existing schema but should be recorded in SHARED-REQUESTS.md
  for review if a shared schema evolution later restricts register names.
