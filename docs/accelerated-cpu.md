# Accelerated external CPU translator preflight

This reviewable route implementation is intentionally limited to Linux
AMD64 executables on native AArch64 or RV64 hosts. Admission is a passive
metadata/registry preflight, not measured execution or a performance claim.

* AArch64: prefer FEX, then DynaRec-enabled Box64.
* RV64: prefer felix86 on compatible RVV 1.0/bit-manip hardware, then Box64.
* Otherwise, or if registry/loader/dependency checks block acceleration, select
  the existing QEMU route when its own preflight succeeds. Never rerun a guest
  after a launch failure or timeout. Windows WSL2 foreign-ISA chaining is
  unchanged; the accelerated adapters are **direct Linux** routes.

Provisioning must independently verify and register the exact installed native
translator binary, reviewed release tag, and SHA-256, not a PATH name. Use a
manually verified directory rootfs, not an image that requires mounting or
downloading during explain. For Box64 static ELF only, rootfs may be null.
A directory root is separate from the host root, contains the guest and an
x86-64 /usr/bin/env with its proper loader; absolute symlinks escaping that
directory are rejected. Direct DT_NEEDED names are checked against common
multiarch library paths; transitive libraries and actual runtime binding remain
unverified. Box64's search paths are not a chroot and may use host API wrappers.

Example of ~/.chimera/runtimes/accelerated.json (replace placeholders with
observed real installation values; no installer writes this automatically):

    {
      "schema": 1,
      "backends": {
        "fex": {"path": "/opt/fex/bin/FEX", "version": "FEX-2612.1",
                "sha256": "<observed hex digest>", "rootfs": "/opt/amd64/root"},
        "box64": {"path": "/usr/bin/box64", "version": "v0.4.4",
                  "sha256": "<observed hex digest>", "rootfs": "/opt/amd64/root",
                  "dynarec": true},
        "felix86": {"path": "/opt/felix86/bin/felix86", "version": "26.12",
                    "sha256": "<observed hex digest>", "rootfs": "/opt/amd64/root",
                    "rvv_version": "1.0", "vlen_bits": 128}
      }
    }

Register only the applicable binary independently confirmed for the actual
machine. Box64 DynaRec and felix86 RVV/VLEN values are locally supplied
verification metadata, not inferred from filenames. Only reviewed release tags
are admitted. A changed binary digest, unknown revision, missing registry,
unknown CPU feature, unresolved interpreter, direct library mismatch, or
explicit conflicting --sysroot leaves the route unavailable.

Primary source interfaces reviewed:

* https://github.com/FEX-Emu/FEX/releases/tag/FEX-2612.1
* https://github.com/FEX-Emu/FEX (prerequisites FP/CRC32, AArch64, x86 rootfs)
* https://wiki.fex-emu.com/index.php/Development:Setting_up_FEX
  (FEX executable, FEXInterpreter compatibility alias)
* https://wiki.fex-emu.com/index.php/Development:Setting_up_RootFS
  (directory rootfs and FEX_ROOTFS)
* https://github.com/ptitSeb/box64/releases/tag/v0.4.4
* https://github.com/ptitSeb/box64/blob/v0.4.4/docs/USAGE.md
  (BOX64_DYNAREC, BOX64_NORCFILES, BOX64_LD_LIBRARY_PATH, BOX64_PATH)
* https://github.com/felix86-emu/felix86/releases/tag/26.12
* https://felix86.com/docs/users/supported-devices/
  (RV64GV, Zba/Zbb/Zbs, RVV 1.0, VLEN < 2048)
* https://felix86.com/docs/users/usage-guide/
  (direct executable in guest rootfs)
* https://github.com/felix86-emu/felix86/blob/26.12/src/felix86/common/config.inc
  (FELIX86_ROOTFS and rootfs/config options)

A 4 KiB little-endian host is a deliberate common compatibility policy, not a
claim non-4 KiB hardware can never run Box64. Host capabilities use the
intersection of reported Linux CPU features; felix86 additionally requires a
locally verified RVV version and VLEN. Registry entries are trusted local
setup attestations, not vendor signatures. No binary is run simply to plan.

On an actual ARM64 or RV64 machine, establish the exact installed release,
backend executable digest, hardware extension and page size, guest rootfs,
and first reproduce an existing program (e.g. upstream x86-64 SQLite) on
native x86-64, QEMU, and then the selected external translator. Compare stdout,
exit status and database/checksum artifacts before making any compatibility or
speed claim. Compare wall time across equivalent workloads including cold/warm
translation cache. These planning tests alone do not demonstrate FEX/Box64/
felix86 execution or that any one engine is faster than QEMU for a given app.
