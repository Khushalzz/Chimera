# Track 1 Evidence Status — `evidence/w1/` (No live receipts on this machine)

This directory intentionally contains **no `<route>.json` execution receipts** because no live cross-architecture guest process was executed on this machine. Per the shared contract, runtime discovery, PATH lookup, `--version` probes, static ELF header inspection, dry-run plans and mocked subprocess calls are **never** application execution and **never** justify `"Verified"`.

## Why no live runs were possible (verified facts, not assumptions)

1. **Host OS / ISA:** Windows (`win32`), x86-64 host, Python 3.13.12. QEMU linux-user targets Linux syscall ABI and cannot execute Linux ELF guests natively on Windows without WSL2 or a Linux VM.
2. **No native QEMU binaries on Windows PATH:** checked `shutil.which` for `qemu-aarch64`, `qemu-aarch64-static`, `qemu-ppc64`, `qemu-s390x` and `bwrap` → all `None`.
3. **WSL2 blocked by sandbox policy:** read-only probe `wsl.exe -l -q` failed with:
   ```
   /c/WINDOWS/system32/wsl.exe: Permission denied
   PROGRAM BLOCKED BY SECURITY POLICY - The sandbox prevented a program on the configured Program Blacklist from starting:
     - wsl.exe (C:\WINDOWS\system32\wsl.exe)
   This block cannot be approved or bypassed from the current command. Do NOT retry this program...
   ```
   Exit code 126. In compliance with the runtime security policy we did **not** retry `wsl.exe` via another shell, script or indirect launcher. No package installers, `sudo` or system modifications were run.
4. Consequently WSL cross compilers and cross libc sysroots could not be inspected or used either.

## What IS verified (unit-level only — not guest execution evidence)

- `python -m unittest discover -s tests` on `phase2/worker-1` (run from worktree root):
  - Before changes (commit `e0e339a`): **Ran 82 tests — 1 failure, 4 errors, 15 skipped** (all 5 failures/errors are pre-existing Windows-only issues: `test_microvm_backend.test_no_digest_bypass`, `test_binfmt.test_pinned_wrapper`, `test_setup_runtime.test_relative_links_and_data`, `test_wine.test_cli_argv_cwd_and_private_prefix`, `test_wine.test_timeout_and_failed_setup_never_retry`).
  - After changes: **Ran 106 tests — 1 failure, 4 errors, 15 skipped**, with the **exact same 5 test names** failing/erroring. Zero new failures or errors; 24 additional passing unit tests.
- Synthetic ELF32/ELF64 BE/LE unit tests cover every new machine ID and endianness, adversarial truncations and bounds errors, sysroot loader identity and traversal checks, SHA-256 managed profile pins, same-ISA refusal and 32-bit x86 policy, `run_qemu_plan` no-retry/timeout behavior against a local host Python subprocess (explicitly a harness test, not cross-arch evidence), and `get_mesh_routes()` schema/JSON serialization.

## How to generate valid receipts on a real Linux / WSL2 / GitHub Actions host

Use `lab/w1/build_fixtures.sh` and `lab/w1/run_and_record.py` (documented in `lab/w1/BUILD.md` and `docs/phase2-integration/w1.md`). Each receipt is written only after an actual subprocess execution and sets `observable_output_match` by comparing the real stdout line against an independently computed CRC32 + `bits` + `endian` value. Commit each receipt to `evidence/w1/<route_id>.json` from the exact commit whose `commit_sha` is recorded inside it, then have the matrix builder verify the file's existence, schema and internal consistency before labeling a route `"Verified"`.
