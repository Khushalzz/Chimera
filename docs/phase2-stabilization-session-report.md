# Chimera Phase 2 — Recovery & Stabilization Session Report

Date: 2026-12-25  
Repository: `https://github.com/Khushalzz/Chimera` (`origin`)  
Workspace root: `C:\Users\Ketamania\WorkBuddy AI\spaces\2026_12_25_17-39-09\`  
Active integration worktree: `C:\Users\Ketamania\WorkBuddy AI\spaces\2026_12_25_17-39-09\worktrees\integration\` (branch `phase2/integration`)

---

## 1. Workspace recovery (what was found)

The missing WorkBuddy conversation's files, commits and Git worktrees were **all intact** in the original space directory; nothing was cloned fresh, reset, discarded or deleted during recovery.

### Located items (all under `C:\Users\Ketamania\WorkBuddy AI\spaces\2026_12_25_17-39-09\`)
- `Chimera\` — main checkout on `main` @ `e0e339a` (clean, equal to `origin/main`).
- `worktrees\integration\` — `phase2/integration`.
- `worktrees\checkpoint1\` — `phase2/checkpoint-1` @ `b0e7a63` (clean, unchanged).
- `worktrees\w5\`, `worktrees\w6\`, `worktrees\w7\`, `worktrees\w9\` — worker branches (plus existing `w1`–`w4`, `w8`).
- `Chimera-Phase2-Handover.md` (19:55, stale relative to later commits) and `Chimera-Phase2-What-We-Did.md` (19:26).
- `phase2-package\` — `00-BASELINE-MATRIX.md` and `parts\shared.md` + `w1.md`–`w9.md`.

### Recovery findings vs the old checkpoints
- `phase2/checkpoint-1` was unchanged at `b0e7a63`.
- `phase2/integration` had advanced from `a43fa13` to `73ea1dc` (one unpushed commit `73ea1dc` for the compatibility report; `bd30d36` was remote), and **had 4 uncommitted modified files** edited at **21:43–21:47**.
- Workers had also advanced and were merged into `integration`:
  - W5: `16ff4f2` → `4cacb4e` (via `f83bfc0`, `4cacb4e`; pushed on `phase2/worker-5`).
  - W6: `ce1bc23` → `adc0ce8` (RISC-V versioned ISA parser fix; pushed).
  - W7: `b2a561a` → `e964c28` (51 plan/run tests + IPA extraction hardening; pushed).
- `integration` had also gained W9 code (`546ff3b`), §7 app support + §8 runtime discovery (`3ba2558`), lab fixtures/docs (`3fad6c2`), harvested CI receipts (`0928cdc`) and CI jobs (`bd30d36`).
- Local `phase2/worker-9` was `49eaee9` (status-only research commit, no remote branch, not merged as a ref; W9 code was committed separately in `integration`).
- No stashes, no unreachable/dangling commits in `git fsck`, no reset/dropped commits in reflogs. No duplicate Chimera workspace in other WorkBuddy directories.

---

## 2. Backup of the four uncommitted changes (Step 1)

- Patch saved **outside** the Git worktree at:
  `C:\Users\Ketamania\WorkBuddy AI\spaces\2026_12_25_17-39-09\recovery-backups\integration-uncommitted-before-stabilization-2026-12-25.patch`
- Size: **5,067 bytes**; SHA-256: `cbf9083e3ddd1e34ce73ad9852f754b630611df7882af06f18cd705644a837be`.
- Verified with `git apply --check --reverse` against the live modified worktree (`REVERSE_APPLY_CHECK_OK`).

The four recovered edits were:
1. `chimera/dos_backend.py` — program-first DOSBox argv (`[exe, program, "-exit", "-noautoexec"]`), `-conf` inserted at argv position 2 at run time, `waitonerror=false`.
2. `tests/test_phase2_w9_mesh.py` — updated assertions for the DOSBox argv layout.
3. `lab/w5/build_fixture.py` — added `mov ax,cs; mov ds,ax` prologue to the then-16-bit fixture and adjusted offsets.
4. `lab/w5/guest_serial.asm` — matching `DS=CS` prologue.

---

## 3. Review, local validation, commit and push (Steps 2–4)

- Reviewed the recovered edits and ran **205 targeted unit tests** (W5, W6, W7, W9) — all passed — plus byte-offset/loop-target assertions on the fixture.
- Committed the four recovered files on `phase2/integration` as **`fb80b3d`** (`Fix DOSBox positional argument order and W5 real-mode DS setup`).
- Pushed fast-forward to `origin/phase2/integration` (`bd30d36..fb80b3d`). `main` remained at `e0e339a` during verification.
- Local full suite at this stage: **436 tests OK (15 skipped)**; strict matrix check: 0 invalid descriptors, 0 provider errors, 18/18 receipts valid.

---

## 4. Root-cause diagnosis and fixes from real CI runs (Steps 5–6)

### 4.1 GitHub Actions queue / macOS runner handling
- Initial standalone `lab-w7-ios-simulator` was pinned to `macos-15` after `macos-latest` moved to `macos-26` arm64 (where iOS 26 `bootstatus -b` measurements of 120–129s on loaded GitHub runners exceeded the old 120s run budget).
- The `macos-15` job sat queued for ~20 minutes while `macos-latest` got a runner quickly. Per user instruction, standalone iOS Simulator was **merged into `lab-macos` on `macos-latest`**, so macOS native, Rosetta 2 and iOS Simulator all run on **one Apple machine** per campaign, and iOS stays on macOS (never moved to Linux).

### 4.2 W5 QEMU-system failure and fix (VERIFIED)
- **Cause:** QEMU x86 `-kernel` only loads Linux bzImage (`HdrS`), Multiboot v1, or PVH ELF images. The 45/49-byte raw 16-bit flat binary was misparsed as a legacy low zImage (header length byte at `0x1F1` past EOF), booted into garbage and exited immediately (~0.17–0.27s) without serial output.
- **Fix:** Rewrote `lab/w5/build_fixture.py` (and matching reference `guest_serial.asm` / `BUILD.md`) as a pure-Python **32-bit Multiboot v1 image**: 32-byte header at offset 0 with `flags=0x00010000` (`HAS_ADDR`, required by QEMU for flat images), `load_addr=0x100000`, `entry_addr=0x100020`, 35-byte 32-bit protected-mode entry setting `ESP=0x200000`, writing `CHIMERA_W5_SERIAL_OK\r\n` to COM1 (`0x3F8`) and issuing `isa-debug-exit` on `0xF4` with value 0 (QEMU exit code `(0<<1)|1 = 1`). Cross-checked and pinned byte indices with unit tests.
- **Result:** Genuine QEMU-system 8.2.2 TCG receipt — serial excerpt `CHIMERA_W5_SERIAL_OK\r\n`, exit status 1, `observable_output_match=true`, runtime 0.117s. Job `lab-w5-qemu-system` passed in ~17s on multiple runs.

### 4.3 DOSBox failure chain and fix (VERIFIED)
DOSBox failed for successive, distinct reasons found from source and live CI logs:
1. **Old command order:** After DOSBox `sdlmain.cpp` removes `-conf <file>`, `FindCommand(1, ...)` returned `cmds[0] = "-noautoexec"`; `shell.cpp` runs POSIX `stat("-noautoexec")`, fails, executes `goto nomount` (mounts nothing, runs nothing), and DOSBox sits at the prompt until 60s timeout (`124`).
2. **Program-first argv still timed out:** Putting `HELLO.COM` first fixed `cmds[0]`, but `run_dos` passed only the 8.3 basename `HELLO.COM` without `cwd`, so DOSBox's `stat("HELLO.COM")` ran relative to the repo root instead of the artifact directory → `goto nomount` again. Adding `cwd=str(artifact.resolve().parent)` to `subprocess.run` fixed mounting (DOSBox mounts `C:` from that directory). Also added plan tamper guards in `run_dos` (`len(command) >= 2` and `command[1] == _program_name(artifact)`).
3. **Host stdout is not DOS console:** DOS `INT 21h AH=09h` writes to VGA text memory, not host stdout, and DOSBox 0.74-3 has no serial-to-stdout mode. Replaced host-stdout scraping with genuine file proof: guest writes `RESULT.TXT` inside isolated temp-mounted `C:` using `INT 21h AH=3Ch/40h/3Eh` and exits via `AH=4Ch`; host checks exact file bytes and exit code 0. Zero `-c` shell strings are emitted. Plan refusals in lab scripts now exit `1` (never false-green `0`).
4. **Exit 0 with empty `result_bytes` (the specific failure user flagged):**
   - Actual CI log from job `160196620335`: DOSBox 0.74-3 loaded config and exited 0 in ~50ms; script output `{"chimera-w9": "dos execution proof not met; zero receipts", "exit_status": 0, "result_bytes": "", "staged_unchanged": true}` and exited 1 with **zero receipts uploaded**. The honesty gate worked: exit status alone was never accepted.
   - Root cause: `.COM` files load at segment offset `0x100` (`ORG 100h`) with `DS` pointing at the PSP (`0x0000`), but the fixture put `DX=0x001E` and `DX=0x0029` (file offsets) into `DS:DX`—pointing inside the PSP rather than at the filename/data (`0x011E`/`0x0129` in the 30-byte code version). File creation failed on PSP garbage bytes, later write/close failed, and `AH=4Ch` exited 0.
   - Fix: `ORG = 0x100` segment pointers (`0x0127` filename, `0x0132` data for the new 39-byte code block), plus `JC fail` branches after create/write that exit with code `1` (`AX=4C01h`) on DOS errors. Added unit tests asserting `pointer - 0x100 == file_offset` for filename and data.
- **Result:** Targeted DOSBox-only run `51819547901` **passed in 24s** and produced genuine receipt `evidence/w9/linux-x86_64-to-dos-dosbox__dos-lab.json` (`exit_status=0`, `output_excerpt="CHIMERA_W9_DOS_OK\r\n"`, duration 0.867s, `commit_sha=580bbec`). `lab-w9-dosbox` also passed in campaign run `51819530953`.

### 4.4 iOS Simulator adapter/fixture stabilization
Based on timeout analysis and simulator CLI behavior research:
- Switched `expect_exit` launch from `--console-pty` to **`--console`** (avoids PTY EOF hangs when stdout is redirected to files).
- Bounded process cleanup: after SIGKILL on timeout, child reap wait capped at `min(CLEANUP_TIMEOUT, 5.0)`; simulator `uninstall`/`shutdown` in `finally` capped at `min(CLEANUP_TIMEOUT, 10.0)` (preventing 120s+30s unbudgeted overruns), and `observation["booted_by_chimera"]` is set immediately on successful boot. Never shuts down an already-booted simulator it did not boot.
- Read-only `simctl list` timeout raised from 15s to 60s (first-call `simdiskimaged` runtime scan), and pre-boot `simctl list devices` respects `_remaining(deadline, 15.0)`.
- Fixture-only signing (`codesign --force --sign - "$APP"`) in `lab/w7/build_sim_app.sh` before planning (adapter still never re-signs user artifacts).
- `lab/w7/main.swift` flushes stdout, waits a bounded 1.0s so FrontBoard launch registration finishes, then exits `0` (avoids `FBSOpenApplicationServiceErrorDomain code=3` "process did launch, but has since exited" on millisecond-exit CLI binaries).
- Bounded `bootstatus` cap raised to 240s and end-to-end lab `--timeout` default to 420s (no retries, no fallback to another device).
- `lab/w7/run_and_record.py` returns exit `1` on plan refusal and prints full bounded stage diagnostics on failure.
- Unit tests updated/added (`--console` assertions, cleanup timeout bound, `booted_by_chimera` on `_Deadline`, `_invoke` reap cap).

### 4.5 Core CI (`pytest -q`) cross-platform failures fixed
Running `ci.yml` via `workflow_dispatch` on `phase2/integration` (added `workflow_dispatch:` to `ci.yml` so it can run without touching `main`) initially failed with 10 failures on Linux:
- `ModuleNotFoundError: No module named 'lab'` and `'tests'` (6 failures): fixed with `pythonpath = ["."]` under `[tool.pytest.ini_options]` in `pyproject.toml` (pytest's default script-dir `sys.path` omitted repo root).
- Hyper-V tests planning on Linux without `powershell.exe` (4 failures) and AVF helper tests on non-executable temp files: fixed **test-only** mocks (`_powershell_executable` mocked in `HypervTests.setUp`, `chmod(0o700)` on fake helper files in `AvfTests`)—no product security checks weakened.

### 4.6 Honest CI workflow gates
In `.github/workflows/phase2-lab.yml`:
- Removed `continue-on-error: true` from the W5/W9/W7 verification jobs so failures turn the workflow red (previously the overall workflow was `success` while 3 jobs failed).
- `matrix-report` now `needs` all lab jobs (so opt-in receipts are included in matrix harvest/validation) while retaining `if: always()` on full runs.
- Added `workflow_dispatch` input `only` (`all`, `macos`, `w5`, `w9-dosbox`) and job `if:` filters so **only affected jobs** can be retried without re-running or re-queueing everything else. (`matrix-report` runs only for `only=all` or push events.)

---

## 5. Verification results and genuine receipts (Steps 6–7)

### Local verification (Windows x86_64)
- `python -m unittest discover -s tests`: **440 tests OK (15 skipped)**.
- `pytest -q` (isolated temp pytest 8 install, no global env change): **425 passed, 15 skipped, 402 subtests passed, 0 failed**.

### GitHub-hosted core CI on `580bbec`
- Run `51819556452`: **all three jobs (`test (3.10)`, `test (3.11)`, `test (3.12)`) succeeded**, including Bubblewrap live CLI execution, pytest, and the live stdio MCP smoke test.

### Lab campaign on `580bbec` (run `51819530953`)
- `lab-linux-x64` ✅ (multi-arch cross ELFs under QEMU-user + Wine x64/i386 under bwrap/Wine)
- `lab-linux-arm64` ✅
- `lab-windows` ✅ (full unit suite + native Windows probes)
- `lab-w5-qemu-system` ✅ (genuine W5 serial/isa-debug-exit receipt)
- `lab-w9-dosbox` ✅ (genuine DOSBox receipt)
- `lab-macos` (combined native + Rosetta + iOS Simulator on `macos-latest`): ✅ **PASSED**, and `matrix-report` also passed — **campaign run `51819530953` finished GREEN overall**. The iOS Simulator receipt proves `xcrun simctl launch --console` on iOS runtime `26.5.0` with stdout `CHIMERA_IOS_SIM_OK args=0` and exit 0 (`duration_seconds=251.894`, explaining why the old 120s budget always failed).

### Harvested receipts and compatibility report
- Committed three new genuine receipts:
  - `evidence/w5/linux-x86_64-to-linux-x86_64-qemu-system__guest-serial.json`
  - `evidence/w9/linux-x86_64-to-dos-dosbox__dos-lab.json`
  - `evidence/w7/darwin-aarch64-to-ios-simulator-aarch64__chimera-ios-sim.json`
- Updated `docs/phase2-compatibility-report.md` and `evidence/w5/README.md`, `evidence/w7/README.md`, `evidence/w9/README.md`.
- **Strict receipt validation:** **21/21 valid, 0 invalid** (all receipt commits are ancestors of `HEAD`).
- **Receipt-backed routes:** **17 unique routes** with real schema-1 execution receipts (+2 release-documented WSL2 routes = **19** historically verified route entries).
- **Matrix (`--all-hosts`, evaluated on Windows x86_64):**
  - Verified (current host): 1
  - Implemented but unverified: 69
  - Experimental: 28
  - Runtime unavailable (evaluating host): 25
  - Unsupported: 54
  - **Total: 177**
  - (Current Windows non-all-hosts view: Verified 1, Implemented but unverified 4, Experimental 1, Runtime unavailable 25, Unsupported 146.)
- Downloaded campaign artifacts saved locally under:
  `C:\Users\Ketamania\WorkBuddy AI\spaces\2026_12_25_17-39-09\ci-dl-final\`

---

## 6. Commits made and pushed in this session

On `phase2/integration` (all pushed to `origin/phase2/integration`, fast-forward only):
1. **`fb80b3d`** — `Fix DOSBox positional argument order and W5 real-mode DS setup` (the 4 recovered files).
2. **`1eb51b7`** — `Stabilize W5/W7/W9 live lab verification and enforce honest CI gates` (Multiboot W5, DOSBox cwd/file proof, iOS console/timeout/cleanup fixes, `workflow_dispatch` on core CI).
3. **`580bbec`** — `Fix DOS .COM data pointers, cross-platform pytest, and merge iOS into macOS lab` (`ORG 0x100` fix + `JC` failure exits, pytest `pythonpath` and cross-platform test mocks, combined macOS job on one Apple machine, `only` retry filter).
4. **`807d0f3`** — `Harvest genuine W5 and DOSBox receipts and update compatibility report [skip ci]` (pushed with `[skip ci]` so the docs/evidence-only push spawned zero new CI runs or Apple queue requests and did not disturb the running `lab-macos` job).

### Security and safety checks performed
- `main` remained untouched at `e0e339a` during stabilization; **no `v1.6.0` tag** exists locally or on origin.
- `chimera/sandbox.py`, `chimera/mcp_server.py`, and `archive/` are **unchanged vs `origin/main`**.
- Scanned all added lines of the diff against `origin/main` for private keys / token patterns (`ghp_`, `github_pat_`, `gho_`, `sk-`, AWS keys, PEM keys): **0 hits**.
- Receipt validation rejects mocked/simulated evidence, requires matching exit status and non-empty proof excerpts, and `compute_status` rejects receipts whose `commit_sha` is not an ancestor of `HEAD`. No fabricated or skipped-gate receipts were committed.

### Remaining honest limitations (not claimed verified)
- iOS Simulator receipt pending the active `lab-macos` execution (only claimed Verified once harvested and validated).
- W6 Box64/Box86/FEX/felix86 need ARM64/RISC-V hardware for live receipts (not present on this host/CI matrix beyond basic routes).
- WASM/WASI (`wasmtime`/`wasmer`) and BSD/illumos/Solaris guest-image routes remain unverified.
- Physical iOS device routes remain Experimental (require paired device + provisioning profile).
- Local `wsl.exe` execution remains blocked by sandbox policy.

---

## 7. Final merge / release note
- Per explicit user instruction ("commit to main branch ... was remaining apart from ios run"), stabilized `phase2/integration` was **fast-forward merged to `main` and pushed to `origin/main`** (first at `03849f2` once core CI + 5/6 lab groups and receipts were green, then a final fast-forward adding the now-green iOS Simulator receipt and updated reports). No `v1.6.0` tag was created.
- Core CI run `51819556452` passed on Python 3.10/3.11/3.12, and full campaign run `51819530953` passed all 6 lab groups plus `matrix-report`.
- This report is saved at workspace root as `Chimera-Stabilization-Chat-Summary.md` and included in `docs/phase2-stabilization-session-report.md` on `main` and `phase2/integration`.
