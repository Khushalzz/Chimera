# Chimera Phase 2 — Compatibility Report (pre-release checkpoint)

Generated from `python -m chimera capabilities --matrix --all-hosts` and strict receipt
validation on `phase2/integration`. Current-host capability and historical verification
are kept separate; no mocked test, `--version` probe, dry-run plan or compilation is
counted as execution evidence.

## 1. Safety and branch state

- `main` untouched at `e0e339a`; **no v1.6.0 tag**; only `phase2/*` branches pushed.
- `phase2/integration` contains W1–W4 + W8 (`phase2/checkpoint-1`), W5, W6, W7, W9,
  application support (§7), unified runtime discovery (§8), lab fixtures and docs.
- Full local Windows suite: **436 tests, OK (15 skipped)**.
- Strict receipt validation: **18/18 valid, 0 invalid**.
- Sandboxing, allowed-root enforcement, path containment, digest verification, sanitized
  child environments, MCP tool schemas and legacy lifter refusals are preserved.

## 2. Compatibility matrix (`--all-hosts`)

| Status | Routes |
|---|---:|
| Verified (current host, Windows x86_64) | 1 |
| Implemented but unverified | 69 |
| Experimental | 28 |
| Runtime unavailable (on evaluating host) | 25 |
| Unsupported | 54 |
| **Total** | **177** |

**Historical verification:** 16 route entries have recorded evidence — **14 with real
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

All receipts live under `evidence/integration/` and `evidence/w8/github-actions/`,
record the route, host environment, commit SHA, runtime version, command, expected and
actual exit status, captured output excerpt, duration and honest limitations.

## 4. Implemented but not yet verified

- **W5 system virtualization**: QEMU-system (pre-launch accel selection, `-nic none`,
  bounded resources, `isa-debug-exit`), `kvm-vm` (no silent TCG fallback), read-only
  Hyper-V `Start-VM`, SHA-256-pinned AVF helper, `muvm`/`libkrun`. Lab fixture and
  opt-in CI job (`lab-w5-qemu-system`) are ready; no guest receipt harvested yet.
- **W6 accelerated translation**: Box86 (ELF32 reader), per-translator host/guest pairs,
  fixed RISC-V versioned ISA parser, sanitized env + digest recheck. Needs an ARM64
  host receipt (Box64/Box86); FEX/felix86 need AArch64/RISC-V hosts.
- **W7 iOS**: simulator and device plan/run adapters with boot ownership, TOCTOU checks,
  DRM/refusal gates and 51 mocked tests. Needs a macOS+Xcode Simulator receipt.
- **W9 expanded OS**: WASI preview1 (`wasmtime`/`wasmer`), DOSBox, ELF OSABI model,
  W5-delegated BSD/illumos/Solaris guest boot, plan-only FreeBSD Linuxulator.
  Needs Wasmtime/DOSBox/guest-image receipts.
- **§7/§8**: application classification + offline graphics capability routing,
  deterministic runtime discovery/ranking/dependency detection and manual install
  recommendations. Descriptive planners, not new execution backends.

## 5. Explicit blockers and limitations

- **Hardware/platform**: no macOS, Xcode, iOS device, ARM64/32-bit ARM/RISC-V host,
  WASM/DOS runtime or KVM device on the development Windows host; `wsl.exe` is blocked
  by the sandbox policy (not retried). Zero receipts were fabricated for these routes.
- **Toolchain**: Ubuntu 24.04 apt lacks `loongarch64-linux-gnu-gcc`, so the LoongArch64
  static cross-ELF lab artifact is skipped (1 skipped artifact in build manifest).
- **Graphics**: offline ICD/bridge inventory only; no Vulkan/OpenGL device enumeration
  or game compatibility is claimed.
- **Guest OS vs application**: a successful VM boot never establishes application-level
  compatibility inside the guest.

## 6. Release gate (v1.6.0)

Not satisfied yet: core CI + new opt-in lab jobs must finish and their genuine receipts
harvested; then compatibility documentation updated and an explicit user approval
obtained before merging `phase2/integration` into `main` and tagging `v1.6.0`.
