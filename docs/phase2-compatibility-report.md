# Chimera v1.6.0 — Compatibility Report

Release documentation is based on the completed Phase 2 campaign; the final metadata
and documentation commit is validated by core CI before tagging. See
[release notes](release-v1.6.0.md) for the release validation results.

Generated from `python -m chimera capabilities --matrix --all-hosts` and strict receipt
validation on `phase2/integration`. Current-host capability and historical verification
are kept separate; no mocked test, `--version` probe, dry-run plan or compilation is
counted as execution evidence.

## 1. Safety and branch state

- `main` remained at `e0e339a` throughout stabilization and CI verification; after all
  cross-platform gates passed it was fast-forward merged with explicit user instruction.
  The subsequent v1.6.0 publication is separately authorized and gated by final core CI.
- `phase2/integration` contains W1–W4 + W8 (`phase2/checkpoint-1`), W5, W6, W7, W9,
  application support (§7), unified runtime discovery (§8), lab fixtures and docs,
  plus post-checkpoint stabilization fixes (`fb80b3d`, `1eb51b7`, `580bbec`).
- Stabilization baseline local Windows suite: **440 tests, OK (15 skipped)**; isolated `pytest -q`:
  **425 passed, 15 skipped, 402 subtests passed, 0 failed**.
- Core CI run `51819556452` on commit `580bbec`: **all jobs green** on Python 3.10, 3.11,
  3.12 (pytest, CLI smoke, Bubblewrap live execution and live stdio MCP smoke test).
- Strict receipt validation: **21/21 valid, 0 invalid** (every receipt `commit_sha` is an
  ancestor of `HEAD`).
- Sandboxing, allowed-root enforcement, path containment, digest verification, sanitized
  child environments, MCP tool schemas and legacy lifter refusals are preserved
  (`chimera/sandbox.py`, `chimera/mcp_server.py`, and `archive/` unchanged vs `main`).

## 2. Compatibility matrix (`--all-hosts`, evaluated on Windows x86_64)

| Status | Routes |
|---|---:|
| Verified (current host, Windows x86_64) | 1 |
| Implemented but unverified | 69 |
| Experimental | 28 |
| Runtime unavailable (on evaluating host) | 25 |
| Unsupported | 54 |
| **Total** | **177** |

Without `--all-hosts` (current Windows host view): Verified 1, Implemented but unverified 4,
Experimental 1, Runtime unavailable 25, Unsupported 146 (total 177).

**Historical verification:** 19 route entries have recorded evidence — **17 with real
schema-1 execution receipts** and 2 release-documented WSL2 routes without receipt files.
Historical verification never implies availability on the evaluating machine.

## 3. Genuinely verified routes (real execution receipts)

| Route | Host | Runtime | Proof |
|---|---|---|---|
| `windows-x86_64-to-windows-x86_64-native` | local Windows + GitHub Windows | native | `whoami.exe`, `hostname.exe` |
| `linux-x86_64-to-linux-x86_64-native` | GitHub `ubuntu-24.04` | native | static `CHIMERA_LAB_OK` |
| `linux-aarch64-to-linux-aarch64-native` | GitHub `ubuntu-24.04-arm` | native | static `CHIMERA_LAB_OK` |
| `darwin-aarch64-to-macos-aarch64-mac-native` | GitHub `macos-latest` | macOS native | static `CHIMERA_LAB_OK` |
| `darwin-aarch64-to-macos-x86_64-rosetta-macos` | GitHub `macos-latest` | Rosetta 2 | static `CHIMERA_LAB_OK` |
| `linux-x86_64-to-windows-x86_64-wine` | GitHub `ubuntu-24.04` | Wine 9.0 | static `CHIMERA_LAB_OK` |
| `linux-x86_64-to-windows-i386-wine` | GitHub `ubuntu-24.04` | Wine 9.0 (new WoW64, win64 prefix) | static `CHIMERA_LAB_OK` |
| `linux-to-linux-aarch64-qemu` | GitHub `ubuntu-24.04` | qemu-aarch64-static 8.2.2 | static `CHIMERA_LAB_OK` |
| `linux-to-linux-arm-qemu` | GitHub `ubuntu-24.04` | qemu-arm-static 8.2.2 | static `CHIMERA_LAB_OK` |
| `linux-to-linux-i386-qemu` | GitHub `ubuntu-24.04` | qemu-i386-static 8.2.2 | static `CHIMERA_LAB_OK` |
| `linux-to-linux-mips64-qemu` | GitHub `ubuntu-24.04` | qemu-mips64-static 8.2.2 | static `CHIMERA_LAB_OK` |
| `linux-to-linux-ppc64le-qemu` | GitHub `ubuntu-24.04` | qemu-ppc64le-static 8.2.2 | static `CHIMERA_LAB_OK` |
| `linux-to-linux-riscv64-qemu` | GitHub `ubuntu-24.04` | qemu-riscv64-static 8.2.2 | static `CHIMERA_LAB_OK` |
| `linux-to-linux-s390x-qemu` | GitHub `ubuntu-24.04` | qemu-s390x-static 8.2.2 | static `CHIMERA_LAB_OK` |
| `linux-x86_64-to-linux-x86_64-qemu-system` | GitHub `ubuntu-24.04` | QEMU-system 8.2.2 (TCG) | 32-bit Multiboot probe serial `CHIMERA_W5_SERIAL_OK` + guest `isa-debug-exit` status 1 (`serial_excerpt`) |
| `linux-x86_64-to-dos-dosbox` | GitHub `ubuntu-24.04` | DOSBox 0.74-3 | guest `RESULT.TXT` written via INT 21h in isolated mounted `C:`, exact `CHIMERA_W9_DOS_OK\r\n` bytes verified by host (`output_excerpt`) |
| `darwin-aarch64-to-ios-simulator-aarch64` | GitHub `macos-latest` (arm64) | iOS Simulator runtime 26.5.0 (`xcrun simctl`) | `simctl launch --console` stdout `CHIMERA_IOS_SIM_OK args=0` and clean exit 0 (`stdout_excerpt`) |

All receipts live under `evidence/integration/`, `evidence/w8/github-actions/`,
`evidence/w5/`, `evidence/w7/` and `evidence/w9/`, and record the route, host environment, runtime version,
command, expected and actual exit status, captured proof excerpt, commit SHA, duration
and honest limitations.

## 4. Campaign status and implemented-but-unverified scope

- **Campaign run `51819530953` (commit `580bbec`) finished GREEN overall (`gh run watch`
  exit 0)**: Linux x64, Linux ARM64, Windows, W5 QEMU-system, W9 DOSBox, the combined
  `lab-macos` job (native + Rosetta 2 + iOS Simulator on one Apple machine), and
  `matrix-report` all passed.
- **iOS Simulator execution proof**: runtime `26.5.0` took `251.894s` end-to-end on the
  macOS runner (explaining why the original 120s budget timed out). With `--console`,
  bounded cleanup and a 420s budget it printed `CHIMERA_IOS_SIM_OK args=0` and exited 0.
- **W5 remaining scope**: KVM/Hyper-V/AVF/microVM and non-x86_64 QEMU-system routes still
  need host-specific receipts. W5 qemu-system receipts prove bare-metal boot only.
- **W6 accelerated translation**: Box86 (ELF32 reader), per-translator host/guest pairs,
  fixed RISC-V versioned ISA parser, sanitized env + digest recheck. Needs an ARM64
  host receipt (Box64/Box86); FEX/felix86 need AArch64/RISC-V hosts.
- **W7 remaining scope**: physical iOS device (`devicectl`) is Experimental and unverified;
  Simulator status updates only from a harvested Simulator receipt.
- **W9 remaining scope**: WASI preview1 (`wasmtime`/`wasmer`) and BSD/illumos/Solaris OS
  routes still need Wasmtime/guest-image receipts.
- **§7/§8**: application classification + offline graphics capability routing,
  deterministic runtime discovery/ranking/dependency detection and manual install
  recommendations. Descriptive planners, not new execution backends.

## 5. Explicit blockers and limitations

- **Hardware/platform**: no macOS, Xcode, iOS device, ARM64/32-bit ARM/RISC-V host,
  WASM runtime or KVM device on the development Windows host; `wsl.exe` is blocked by
  the sandbox policy (not retried). Zero receipts were fabricated for these routes.
- **Toolchain**: Ubuntu 24.04 apt lacks `loongarch64-linux-gnu-gcc`, so the LoongArch64
  static cross-ELF lab artifact is skipped (1 skipped artifact in build manifest).
- **Graphics**: offline ICD/bridge inventory only; no Vulkan/OpenGL device enumeration
  or game compatibility is claimed.
- **Guest OS vs application**: a successful VM boot or serial probe never establishes
  application-level compatibility inside the guest.

## 6. Release gate (v1.6.0)

Core CI (Python 3.10/3.11/3.12, MCP smoke, Bubblewrap) and all 6 lab verification jobs plus
matrix-report passed on `580bbec` (iOS Simulator receipt harvested and validated).
The release prompt explicitly authorizes v1.6.0 publication after final local validation
and core CI on the release commit. Expensive unchanged runtime jobs are not repeated;
the completed campaign remains the cross-platform execution evidence.
