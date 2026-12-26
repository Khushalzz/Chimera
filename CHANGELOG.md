# Changelog

## [1.7.0] — Rust Core Foundation — 2026-12-26

- Add an optional CPython 3.10+ ABI3 Rust inspector for ELF, PE, Mach-O, APK, WASM, and DOS MZ metadata. Select the inspector with `CHIMERA_INSPECT_BACKEND`.
- Add locked Rust checks, differential tests, optional platform wheels, and reproducible inspection benchmarks. The standard Python installation continues to use Setuptools.
- Document the large-ELF inspection regression, the Python backend override, and the v1.7.1 selective-read plan.

## [1.6.0] — Universal External Runtime Mesh — 2026-12-25

### Added

- Unified compatibility registry: 177 route descriptors using exactly five labels — **Verified**, **Implemented but unverified**, **Experimental**, **Runtime unavailable**, **Unsupported** — with current-host availability separate from historical evidence.
- 21 valid schema-1 execution receipts covering 17 distinct routes; two additional WSL2 routes are historical release-document records, not receipt files.
- Scoped external mesh integrations for multi-architecture QEMU-user, Android/ADB/Waydroid, macOS/Rosetta/Darling/Lima/OrbStack, Wine/WSL2 graphics bridges, QEMU-system and virtualization/microVM backends, FEX/Box64/Box86/felix86, iOS Simulator/device, DOSBox, WASI and foreign-OS guest-image modeling. An integration is not a verification claim.
- Read-only application classification, dependency/graphics hints, deterministic runtime discovery, policy-based ranking and manual installation recommendations.
- Genuine hosted-runner proof for an x86 QEMU-system bare-metal serial fixture, exact DOSBox guest-written output, and a self-authored ARM64 iOS Simulator app.
- Consistent package, CLI (`chimera --version`), registry and MCP version metadata; three release-metadata regression tests.
- Updated README with pinned zero-clone Git/uvx usage, receipt-linked compatibility, explicit limitations and the preserved dark brand assets.

### Fixed

- QEMU x86 `-kernel` fixture: replaced an invalid raw 16-bit flat image with a 32-bit Multiboot v1 image, correct address/header checksum and expected `isa-debug-exit` status.
- DOSBox positional command order, artifact-directory working directory and plan-target checks. The DOS `.COM` fixture now uses PSP-aware `ORG 0x100` pointers and failure exits, with exact `RESULT.TXT` bytes required for proof. Exit status alone is never accepted.
- iOS Simulator non-PTY console launch, bounded discovery/boot/cleanup, boot ownership reporting, stage diagnostics and realistic fixture timing/signing. User artifacts are not re-signed.
- macOS native, Rosetta and iOS Simulator verification now share one Apple runner; the iOS job remains on macOS.
- Cross-platform pytest imports, Hyper-V test-only PowerShell mocks and AVF fixture executable bits without weakening product checks.
- Lab plan refusals return failure; verification jobs no longer hide failures through `continue-on-error`. Targeted dispatch supports affected-job retries.

### Security

- Preserved explicit execution trust, executable digests, allowed-root/path containment, sanitized child environments, bounded no-shell execution and fail-closed supported Linux Bubblewrap/MCP behavior.
- Preserved archived-lifter refusals and default exclusion of translation research. No Rust migration, new implementation phase, fallback routing or automatic runtime installation.
- Sanitized personal machine paths from public documentation. Three local Windows receipts explicitly mark privacy redactions and retain original stdout digests, artifact hashes, evidence commit SHAs and execution results. Hosted Windows receipts remain unredacted.
- Release tagging and publication are gated by local checks and core CI on the final release commit; existing live cross-platform evidence is reused only for unchanged execution behavior.

### Known limitations

- Most registered routes are not receipt-backed; status depends on host/runtime/device prerequisites. Static descriptors never establish universal compatibility.
- Static CLI fixtures, a bare-metal VM probe and a Simulator app do not demonstrate arbitrary applications, GUI/game compatibility, full guest-OS application support or production iOS compatibility.
- KVM/Hyper-V/AVF, ARM/RISC-V accelerated translators, WASI and BSD/illumos/Solaris guest-image routes still require live host-specific receipts. Physical iOS devices remain **Experimental**.
- WSL2's two historical release records were not rerun in the restricted Windows development environment. No security-policy bypass was attempted.
- LoongArch64 fixture compilation was unavailable in the Ubuntu 24.04 lab toolchain. Graphics discovery/preflight is not comprehensive GPU enumeration or game validation.
- Bubblewrap does not protect Wine, graphics, WSL2 bridges or experimental adapters; trusted unsandboxed execution remains a risk.

### Verification references

- [Completed cross-platform campaign 51819530953](https://github.com/Khushalzz/Chimera/actions/runs/51819530953).
- [Pre-release main core CI 51821697722](https://github.com/Khushalzz/Chimera/actions/runs/51821697722).
- [Release notes and validation](docs/release-v1.6.0.md), [compatibility report](docs/phase2-compatibility-report.md), [execution receipts](evidence/).

## Historical releases

The existing [v1.5.0 release evidence](docs/verification-v1.5.0.md) and its recorded commit SHAs are preserved unchanged as historical records.

[1.7.0]: https://github.com/Khushalzz/Chimera/releases/tag/v1.7.0
[1.6.0]: https://github.com/Khushalzz/Chimera/releases/tag/v1.6.0
