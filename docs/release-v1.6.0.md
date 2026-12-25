# Chimera v1.6.0 — Universal External Runtime Mesh

A deterministic cross-platform execution orchestration engine and sandboxed MCP server.

This release finalizes the completed Python-based external runtime mesh. It does not
restart Phase 2, expand the registry, rewrite backends, migrate to Rust or begin a
new development phase.

## Highlights

- 177 registered route descriptors with exactly five labels: **Verified**,
  **Implemented but unverified**, **Experimental**, **Runtime unavailable**, **Unsupported**.
- 21 valid schema-1 execution receipts across 17 distinct routes; every evidence commit
  is an ancestor of the release lineage. Historical verification remains separate
  from current-host availability.
- Native Windows/Linux/macOS, seven QEMU-user guest ISAs, Wine x64/i386, Rosetta 2,
  QEMU-system bare-metal, DOSBox guest output and iOS Simulator execution proof.
- Two additional WSL2 routes are release-documented historical records without
  schema-1 receipts: 19 historically verified entries in total, not 19 receipt-backed routes.
- Read-only app classification, dependency/graphics hints, unified runtime discovery,
  deterministic ranking and manual installation recommendations.
- Updated README retains the dark banner, embedded logo, terminal recording and core
  architecture asset while documenting the expanded mesh honestly.
- Package, CLI, compatibility output and MCP all identify version **1.6.0**.

## Verification

### Completed execution evidence (unchanged runtime code)

- [Full cross-platform campaign 51819530953](https://github.com/Khushalzz/Chimera/actions/runs/51819530953)
  on `580bbec4c6cb5f5005200eed3d2a1de2432dec75`: all six lab groups and matrix-report green.
  macOS native, Rosetta and iOS Simulator share one Apple runner.
- [Pre-release main core CI 51821697722](https://github.com/Khushalzz/Chimera/actions/runs/51821697722)
  on baseline `50d27847f518bd6bc3b3c5c0767f3411c0d0544f`: Python 3.10, 3.11 and 3.12 all green,
  including CLI, regression and live Bubblewrap-backed stdio MCP.
- [Core CI workflow on main](https://github.com/Khushalzz/Chimera/actions/workflows/ci.yml)
  supplies the final metadata/documentation commit gate. Publication requires its
  success on the exact commit tagged `v1.6.0`; the GitHub Release includes the direct final run link.

### Final local release checks

- Windows/Python 3.13 regression: **428 passed, 15 skipped, 402 subtests passed, 0 failures**.
- Full unittest discovery: **443 tests, OK (15 skipped)**.
- Wheel and source-distribution builds and isolated wheel installation passed. Installed
  package, CLI, registry and MCP consistently report 1.6.0. Local stdio MCP passed
  initialization, tool discovery, inspection, plan-only run and refusal without an
  executable allowlist; hosted Linux CI separately covers live sandboxed execution.
- Strict registry validation: 177 routes, no invalid descriptors, duplicate conflicts
  or provider errors. Strict receipt validation: 21 valid, 0 invalid, 17 unique routes.
- All receipt commits pass ancestry checks; execution metadata remains unchanged and
  privacy-redacted stdout hashes match the original excerpts.
- 54 local documentation links/assets/anchors, JSON/TOML snippets, seven CLI command
  parsers and the pinned MCP example config passed validation.
- No secret/private-key token patterns found; actual personal paths removed. Synthetic
  adversarial test paths and public hosted-runner paths are intentionally retained.
  Security-sensitive execution code and archived assets remain unchanged apart from
  version metadata and a comment-only privacy cleanup.

The three extra tests relative to the stabilization baseline (425 passed) cover CLI
version/help and package/registry/MCP metadata consistency. They add no runtime route.
Platform-dependent skips are not execution evidence.

## What the proofs establish

| Evidence | Scope |
|---|---|
| [Native, QEMU-user, Wine and Apple fixtures](../evidence/w8/github-actions/) | Specific CLI artifacts on recorded hosts; not arbitrary application compatibility. |
| [QEMU-system](../evidence/w5/linux-x86_64-to-linux-x86_64-qemu-system__guest-serial.json) | 32-bit Multiboot bare-metal serial output plus expected exit 1; not full Linux/application boot. |
| [DOSBox](../evidence/w9/linux-x86_64-to-dos-dosbox__dos-lab.json) | Exact guest-written `RESULT.TXT` bytes and exit 0; no exit-only or host-stdout shortcut. |
| [iOS Simulator](../evidence/w7/darwin-aarch64-to-ios-simulator-aarch64__chimera-ios-sim.json) | Self-authored ARM64 app, iOS 26.5.0, stdout marker and clean exit; not production iOS apps. |
| [WSL2 historical documentation](verification-v1.5.0.md) | Two release-documented routes, deliberately outside the schema-1 receipt count. |

## Fixes and security

- Correct Multiboot QEMU fixture layout and DOS `.COM` PSP-relative pointers; deterministic
  DOSBox mounting/argv and exact guest-output verification.
- Non-PTY iOS console launch, bounded cleanup and boot ownership, truthful timeout/failure
  reporting, self-authored fixture signing and launch-settle timing.
- Cross-platform pytest imports/test fixtures; no product security checks relaxed.
- Lab failures no longer hidden by `continue-on-error`; targeted affected-job retries.
- Existing sandbox, explicit trust, digest checks, allowed roots, path containment,
  sanitized child environments, no-shell execution and archived-lifter refusals preserved.
- Personal workstation paths removed from public docs. Three local Windows receipts
  have explicit privacy-redaction metadata and retain original stdout digests,
  artifact hashes, exit statuses, durations and commit SHAs; the placeholders are not
  claimed as literal guest output. Hosted Windows receipts remain unchanged.

## Known limitations

- Only the receipt-linked workloads are proven. 177 descriptors do not mean 177
  verified or locally available execution routes.
- KVM/Hyper-V/AVF, ARM/RISC-V accelerated translators, WASI and foreign-OS guest-image
  routes still require live host-specific receipts. Physical iOS devices remain **Experimental**.
- WSL2 was not rerun through a blocked development-host executable; no policy bypass.
- Missing Ubuntu lab LoongArch64 toolchain; no LoongArch64 fixture claim.
- Graphics discovery/preflight is not universal GPU, GUI or game compatibility.
- Bubblewrap does not protect Wine, WSL2 bridges, graphics or experimental adapters.
  Explicitly trusted unsandboxed execution remains a risk.

## Install the pinned release

```bash
uvx --from git+https://github.com/Khushalzz/Chimera@v1.6.0 chimera --version
uvx --from git+https://github.com/Khushalzz/Chimera@v1.6.0 chimera-mcp --allow-root /path/to/approved/artifacts
```

The approved path is an operator-supplied absolute directory. This Git-based command
requires `uvx` but no manual clone or PyPI release. See the [README](../README.md),
[changelog](../CHANGELOG.md), [full compatibility report](phase2-compatibility-report.md)
and [agent workflow](../SKILL.md).
