# Chimera v2.0 — Handover / Continuation

## Sprint III checkpoint, 2026-12-26

Use this section ahead of older notes. Recovered WSL edits in eda682d. Integration a2aa9f7 passed four compile-once musl checks. ea9f17f and 42ae0e4 preserve receipts, the stdin fixture, legacy profile checks and unmap tests. Workers sprint/a and sprint/b stopped cleanly. Their implementation commits were cherry-picked, excluding synchronization commits. Use the integration branch.

See [commands, revisions and evidence](../../evidence/v2/sprint3/README.md) and [Termux instructions](TERMUX-SPRINT3.md). Native runtime argv is the default for Linux guest entry plus Linux runtime. Use --specialize-argv only for fixed inputs. The stack permits 128 strings and 16 KiB including NULs, an empty environment, 16-byte alignment, synthetic guest pointers, validated PHDR metadata and getrandom for AT_RANDOM. Musl sets up its own TLS through the virtual runtime. There is no general TLS loader.

Next reproduce strict rejection using the commands in BLOCKERS.md. Separate true HLT from unimplemented instruction traps in diagnostics, add x87 semantics or prove paths unreachable, and rerun the historical suite. External CLI, Windows, game and hardware acceptance remain open.

## Where things live

- Repo: https://github.com/Khushalzz/Chimera
- Integration branch: `v2/android-recompiler` (pushed from WSL `~/chimera`).
- Worker branches: `v2/worker-a-linux`, `v2/worker-b-windows`.
- `main` remains v1.7.0 (`10ba1dc`) and must not receive v2 development commits.

## Environment (WSL2 Ubuntu 24.04, user `etamania`)

```bash
# Python reference oracle deps
~/venvs/lifter/bin/python -m unittest discover -s tests -v   # run inside v2/lifter/
# Zig cross compiler (0.17.1) from venv package:
~/venvs/lifter/lib/python3.12/site-packages/ziglang/zig
# QEMU-user oracles
qemu-aarch64 --version
# Rust
~/.cargo/bin/cargo --version   # 1.88.0
```

From the Windows host, scripts are piped into WSL through `wsl_run.py` (base64) to avoid
`wsl.exe` quote/heredoc mangling. File tools can access WSL paths via `\\wsl$\Ubuntu\...`.

## Recovering the archived lifter

The archived lifter tree is `archive/lifter-research/` on `main` but is **missing** `chimera/__main__.py`,
`chimera/runner.py`, `chimera/metadata.py` (left behind by `7010b7d`). The complete tree is at commit
`61113d6460851e469bd3572de4cfa5685ea522a9`, restored verbatim to `v2/lifter/`.

## Latest semantic milestone / immediate continuation

- Preserved recovered checkpoint `24fc478`, then added shift flag-state, DIV/IDIV traps, XADD/XCHG, FS stores, futex policy, object-field dispatch, loop recovery and vector lane/arithmetic support.
- Focused checks: 19 Python tests passed; Rust native build/workspace tests passed; `py_compile` passed.
- Current genuine allocator blocker: static call depth 8 at `0x1003367 call 0x100337c`. Current argv probe advances past XADD; rerun after the latest PAND/POR encoding fix before claiming a specific next blocker.
- Reproduce:
  `~/venvs/lifter/bin/python tools/v2/ir_export.py --elf build/sprint2/musl-alloc-original --guest-entry --guest-arg x --allow-vector --linux-runtime --out build/sprint2/resume-alloc.ir.json --evaluate`
  `~/venvs/lifter/bin/python tools/v2/ir_export.py --elf build/sprint2/musl-argv-original --guest-entry --guest-arg 'hello world' --guest-arg=--literal --allow-vector --linux-runtime --out build/sprint2/resume-argv.ir.json --evaluate`


- User paused work for credits. Pushed milestones: `f4ca545`, `f9bbdd1`, `9ddb3a9`; final instruction-admission checkpoint follows them on the same branch. `main`/archive unchanged; no subagents used.
- Latest code adds tested single-thread memory LOCK CMPXCHG, CL shifts (conditional flags conservatively unavailable) and register/immediate BT. Allocator currently reaches unsupported `0x1005c84 div ecx`. Stdio must be rerun after BT admission; do not assume the full argv app works.
- Native outputs: `build/sprint2/musl-rust/{0,1,2}-rust-arm64`, `build/sprint2/musl-rust/musl-string-android`; Windows `build/sprint2/native-stream/pe_stream/{native-arm64,native-android}`. Android artifacts linked with NDK/Bionic but NOT physically run. Windows original PE has NOT been executed on Windows/Wine; independent byte-transform/reference/native-output parity is available.
- Linux process argv/envp are still embedded by the Python process-entry frontend at translation time. Windows stream stdin is runtime-variable. Native CLI currently consumes shared IR JSON; the proposed direct `chimera compile BINARY` interface is not implemented.
- Next narrow checks:
  `cd ~/chimera && ~/venvs/lifter/bin/python tools/v2/ir_export.py --elf build/sprint2/musl-argv-original --guest-entry --guest-arg 'hello world' --guest-arg=--literal --allow-vector --linux-runtime --out build/sprint2/argv-next.ir.json --evaluate`
  `cd ~/chimera && ~/venvs/lifter/bin/python tools/v2/ir_export.py --elf build/sprint2/musl-alloc-original --guest-entry --guest-arg x --allow-vector --linux-runtime --out build/sprint2/alloc-next.ir.json --evaluate`
- Highest impact: sound DIV/IDIV lowering with zero/overflow traps; next actual stdio instruction/service; migrate binary decoding/frontends to Rust; runtime Linux argv; independent real Windows execution; physical Android/Termux.

## Latest Rust-native real-musl milestone

- `tools/v2/verify_musl_native.py --elf build/sprint2/musl-string/libc-string-original-x86 --out <fresh-dir> --rust-native --skip-c --ndk-cc build/sprint2/android-ndk-r30/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang` verifies real musl Rust ARM64 outputs for hello/world/empty and produces the Android artifact.
- Rust now owns NEON lowering and virtual Linux startup/TLS/mmap/poll policies; no C backend in the Rust-native path. Source binary frontend/export remains Python.
- `evidence/v2/musl-rust-sprint2.json`: three native parity passes, Android link/validation pass; hardware unavailable.
- Real next barriers: argv/stdio `0x1002f4e lock cmpxchg DWORD [rdi],r9d`; allocator `0x1005c1b shl r14,cl`, followed by a byte LOCK CMPXCHG. Preserve single-thread/private-memory contract if modeling atomics; do not claim general threaded execution.

## Sprint II latest milestone

- Genuine static-musl string ELF: 663-block IR; hello/world/empty match original native x86 + Python reference + C-lowered x86/AArch64. Saved-stack historical values are runtime-checked whitelists only; constants remain invalidated on uncertain writes.
- Functional Rust native backend: `rust/crates/chimera-codegen`, CLI `chimera-native INPUT.ir.json --output OUTPUT --cc <zig>`; `--target aarch64-linux-android --cc <official NDK aarch64-linux-android28-clang>` uses Bionic CRT and validates Android PIE/interpreter. Python binary frontend remains temporary, no generated C in Rust backend outputs.
- Windows ReadFile/WriteFile support now handles variable stdin, byte-count/BOOL distinction and empty I/O. New `pe_stream.c` passes independent XOR-byte oracle (3 inputs). Arbitrary file handles, async/overlapped I/O, DLL execution and full Win32 remain unsupported.
- Durable build/NDK cache: `~/chimera/build/sprint2/`; official NDK r30 under `android-ndk-r30/` (SHA1 verified). Not `/tmp`.
- Receipts: `evidence/v2/{musl-aot-sprint2,native-stream-sprint2,native-foundation-sprint2}.json`. Foundation receipt records the earlier PE relowering failure; stream receipt supersedes that one failed case after the fix.
- Highest impact next: Rust NEON lowering of admitted vector IR; virtual FS/TLS, mmap_anon, poll_stdio/open_denied services needed by real musl; then genuine musl argv/stdio and allocation admission.
- Deferred: broad historical suite, external execution of original Windows PE and physical ARM64 Android/Termux. No production release.

## Sprint II continuation

- Solo agent resumed from clean `b64f06f`; no workers spawned or stable-main changes.
- Dispatch wiring now exercised; full-width register copies retain candidate sets and unknown-index read-only tables use bounded runtime-validated dispatch.
- Focused 32-test subset passed. Command:
  `cd ~/chimera/v2/lifter && PYTHONPATH=.:tests ~/venvs/lifter/bin/python -m unittest -q tests.test_bounded_dispatch tests.test_x86_singleton_target tests.test_owned_stack_facts tests.test_owned_stack_alias tests.test_linux_guest_abi tests.test_flag_optimization tests.test_scalar_width_oracle tests.test_model_rewrites`
- String probe remains rejected at `0x10018ba call r14`; next investigate stack-write intervals across memset loops. Probe artifacts: `/tmp/chimera-sprint2-string` (ephemeral; regenerate if absent).
- Rust direct/native backend and Android output remain next implementation priorities, not completed milestones.

## Exact continuation commands

```bash
# Baseline tests (v2/lifter)
cd ~/chimera/v2/lifter && PATH="$HOME/.local/bin:$PATH" ~/venvs/lifter/bin/python -m unittest discover -s tests -v

# musl probes
cd ~/chimera/v2/lifter && ~/venvs/lifter/bin/python scripts/probe_libc_string.py --out /tmp/probe-string
cd ~/chimera/v2/lifter && ~/venvs/lifter/bin/python scripts/probe_libc_owned.py --out /tmp/probe-owned

# Rust workspace
cd ~/chimera/rust && ~/.cargo/bin/cargo test --workspace --locked
```

## Known external blocker

No physical ARM64 Android device or ADB connection is available in this session. The `v2.0.0-preview.1`
release criteria require physical Android/Termux execution evidence; do not publish a release claiming it.
