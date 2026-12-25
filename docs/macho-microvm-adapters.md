# Provisioned local Mach-O and microVM adapters (Batch 2 candidate)

Based on unified main 0d2741e9890669d1f0185b080c5f477d9e8f9a80. These
adapters are conditional: neither a missing runtime nor an inaccessible
virtualization device is reported as a successful guest execution. No
downloads, driver changes, package installs, systemwide mounts, privilege
escalation, proprietary OS images or fallback-after-launch.

## Observed owner PC / Ubuntu WSL2, 2026-12-25

- Linux x86-64, WSL2 kernel 6.6.87.2, 4096-byte pages.
- /dev/kvm is a character device owned root:kvm, mode 0660. Calling uid
  1000 is not in kvm group. Opening O_RDWR fails EACCES. No VM created.
- /dev/fuse is accessible; max_user_namespaces reports 56509. These files
  alone do not prove that security policy permits rootless namespace setup.
- Darling, muvm, muvm-guest, krunvm, libkrun, Buildah and Podman were not
  found in the installed tools / system library inventory. APT had no
  Darling/muvm/libkrun/krunvm candidate in the configured repositories.
- Windows is not a native macOS host. No actual Darwin/Rosetta hardware
  or Darling runtime execution verified.

The repository-owned argv_stdio.c was built with host GCC -static as
real x86-64 ET_EXEC and with Zig 0.17.1 x86_64-macos as actual Mach-O,
SHA256 ad87f7eee25a12e5329a75203c50eff0f34f420bcb46db18ed389ec046ac6aab.
Both were inspection-only in these checks:

    CHIMERA_MICROVM=muvm CHIMERA_MUVM_SHARED_ROOT=1 python -m chimera explain owned-argv-linux
    CHIMERA_MICROVM=libkrun python -m chimera explain owned-argv-linux
    python -m chimera explain owned-argv-macos

Observed exits 1, 1, 1. The first two had command=null / admitted=false,
reason KVM unavailable: [Errno 13] Permission denied: '/dev/kvm'.
The third: command=null / admitted=false, Darling not installed/detected;
provision a rootless local build manually. No guest execution or false
success. Ten earlier focused Mach-O policy tests plus five microVM admission
tests passed; simulated admission branches are not a VM or Darling proof.

## Once-provisioned routes (no backend flags in normal use)

### Darwin native

Matching generic 64-bit MH_EXECUTE macOS slice and host minimum version
must be established; foreign slices, iOS/Catalyst, ambiguous or absent
platform, incompatible subtypes, and insufficient OS version are rejected.
On an already Rosetta-translated calling process, matching x86-64 is
labeled accordingly; the adapter does not install Rosetta, invoke a
foreign slice, or prompt the OS to install it. Local trusted native run:

    python -m chimera run /absolute/path/to/macos-executable --trust-input -- arg

No proprietary image, remote Mac, iOS runtime, or claim of arbitrary
macOS compatibility on Linux/Windows.

### Rootless Darling on Linux

The official launcher documentation describes the rootless installation
and the documented read-only status JSON. Use a vetted pre-installed
non-set-ID launcher; a user-owned executable must be explicitly provisioned
with its verified digest (system root-owned protected executable allowed).
A dedicated idle prefix must already be initialized and owned by the user;
CHIMERA never creates, updates, deletes, maps or shuts down a prefix.

One-time manual provisioning example for an operator's already verified
rootless local installation:

    DARLING_ROOTLESS=1 DPREFIX="$HOME/.chimera/darling-prefix" /path/to/darling prefix create

Then set the dedicated session config (use the actual verified file digest):

    export CHIMERA_DARLING_EXECUTABLE=/absolute/path/to/darling
    export CHIMERA_DARLING_SHA256=<verified-64-hex-sha256>
    export CHIMERA_DARLING_PREFIX="$HOME/.chimera/darling-prefix"
    python -m chimera explain /absolute/path/to/owned-macos-executable
    python -m chimera run /absolute/path/to/owned-macos-executable --trust-input -- arg

Explain verifies rootless/non-set-ID/unprivileged mode, matching initialized
user-owned prefix, image matching host ISA, allowed user namespaces and no
running container using status --json; run repeats status before exec.
Darling's guest can see the host filesystem, so this is NOT a sandbox.
Timeout returns 124 and warns that container state may remain; no retry or
automatic shutdown of user tasks.

### Linux microVM profiles

First check actual device access:

    python -m chimera.microvm_backend capabilities

If the owner chooses to grant KVM access, an administrator can add the
current account to the existing kvm group (a new Linux login is needed):

    sudo usermod -aG kvm "$USER"

This is guidance only, not executed by CHIMERA. Then rerun capability
check: mere group membership does not prove WSL supports actual VM boot.

muvm requires installed trusted system program, guest helper, libkrun and
libkrunfw artifacts, successful KVM API 12 query and no existing same-user
muvm process. Only matching static ELF ET_EXEC (no interpreter or direct
dependency imports). It normally shares the host filesystem, so explicit
scope is required and no network isolation promise is made. The adapter
requests 512 MiB RAM/128 MiB VRAM, interactive stdio; no privileged guest
option, extra mount, or published port. In a dedicated session:

    export CHIMERA_MICROVM=muvm CHIMERA_MUVM_SHARED_ROOT=1
    python -m chimera explain /absolute/path/to/owned-static-elf
    python -m chimera run /absolute/path/to/owned-static-elf --trust-input

libkrun profile uses a separate worker and the documented stable-v1.19 C
ABI, explicitly provisioned library/firmware absolute paths and hashes
verified before loading. It requests one vCPU/512 MiB, a single read-only
virtiofs guest root from a bounded user-owned directory (no mounts/binds,
symlinks, hardlinks, special files or set-ID), no extra disks, GPU, network
devices, implicit vsock/TSI or ambient guest environment. It requires the
static matching ELF already inside that directory and empty dev/proc/sys/
run/tmp dirs. This is a conservative initial worker, not a sandbox or
validated VM boot; even a successful KVM readiness probe is not VM proof.
No generic OCI image, kernel, or OS image provisioning.

Example for already provisioned matching libraries and a dedicated rootfs:

    export CHIMERA_MICROVM=libkrun
    export CHIMERA_LIBKRUN_LIBRARY=/absolute/path/to/libkrun.so.1.19.0
    export CHIMERA_LIBKRUN_SHA256=<verified-library-sha256>
    export CHIMERA_LIBKRUN_FIRMWARE=/absolute/path/to/libkrunfw.so.6
    export CHIMERA_LIBKRUN_FW_SHA256=<verified-firmware-sha256>
    export CHIMERA_LIBKRUN_ROOTFS="$HOME/.chimera/microvm-root"
    python -m chimera explain "$CHIMERA_LIBKRUN_ROOTFS/bin/owned-static"
    python -m chimera run "$CHIMERA_LIBKRUN_ROOTFS/bin/owned-static" --trust-input

Without the profile, ordinary native/Wine/QEMU/WSL/Vulkan routes are
unchanged. No automatic switch away from a blocked configured microVM.

## Official interfaces consulted

- Darling rootless configuration, status, direct exec and prefix:
  https://docs.darlinghq.org/launchers-and-scripts.html
- muvm command syntax and host-root VM model:
  https://github.com/AsahiLinux/muvm
- libkrun supported architecture / security model:
  https://github.com/libkrun/libkrun
- libkrun stable v1.19 ABI, including read-only virtiofs and disabled
  implicit vsock: https://github.com/libkrun/libkrun/blob/stable-1.19.x/include/libkrun.h
