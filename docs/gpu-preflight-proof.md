# Native Vulkan preflight / Track D proof (2026-12-25)

The new GPU capability report distinguishes ICD/bridge files from an actually
enumerated physical Vulkan device. It does not implement D3D/OpenGL translation,
claim hardware from an ICD filename, launch a guest while explaining, install
drivers, modify global settings, or retry a failed guest. Explicit GPU mode is
currently native Linux only, and normal native/DBT/AOT/QEMU behavior remains
unchanged. `run` still requires `--trust-input`; this is not a sandbox.

## Host evidence on the owner's PC

- Windows x86-64: Intel and NVIDIA enabled device-class Vulkan manifest files
  and libraries present. The Microsoft Hardware Compatibility Publisher
  Authenticode-valid system32 vulkaninfo.exe enumerated only Intel UHD Graphics
  630, integrated GPU, Vulkan 1.2.194, Intel proprietary Windows driver.
- WSL Ubuntu x86-64: /dev/dxg present; eight Mesa ICD files and zink_dri.so
  present, but real enumeration yielded only llvmpipe CPU, LLVM 20.1.2, Mesa
  25.2.8 and Vulkan 1.4.318. No WSL hardware or virtual device observed. No
  installed vulkaninfo/vkcube or development headers initially.
- DXVK, vkd3d-proton, ANGLE not discovered in default inspected locations.
  Providing explicit package directories can reveal filename groups, not
  establish package identity, binary compatibility, or actual API translation.

## Trusted diagnostic and graphics program

No system package installation took place. Ubuntu's existing APT authenticated
metadata identified vulkan-tools 1.3.275.0+dfsg1-1 (amd64). The archive was
downloaded and extracted only into /tmp/chimera-dot-gpu-tools. Its SHA256 matched
the APT metadata:

- DEB: 994e429b5a4550b46c5bd9a938af1f60c4aa4890e08f661603b9518a8df824d1
- vulkaninfo: f850851cd176c646851f42287902d5ee737849f275c1a64cb319b4985bdfbb4c
- vkcube: 14785e71ea04584c4ef4b29b8ea17e7d8f988755d144feefa86e711f201a2b1d

Default probe discovery only uses installed system vulkaninfo. The optional
extracted-probe flag admits the exact pinned executable digest above on Linux
x86-64 (no arbitrary executable path, PATH substitution, or downloads in
CHIMERA). Explicit opt-in to the probe is required; the probe trusts installed
system GPU drivers. Fallback requires successful software-only device
enumeration showing llvmpipe and a unique system-owned Lavapipe manifest and
library. The runtime override is supplied only to an explicitly trusted child.

## Reproduction and observed results (WSL)

From this checkout (dependencies already installed in Python venv):

    tool=/tmp/chimera-dot-gpu-tools/extract/usr/bin/vulkaninfo
    cube=/tmp/chimera-dot-gpu-tools/extract/usr/bin/vkcube
    python -m chimera explain "$tool" --backend native --gpu-vulkan \
      --allow-lavapipe --verified-extracted-vulkaninfo "$tool" -- --summary
    python -m chimera run "$tool" --backend native --gpu-vulkan \
      --allow-lavapipe --verified-extracted-vulkaninfo "$tool" \
      --trust-input --timeout 15 -- --summary
    python -m chimera run "$cube" --backend native --gpu-vulkan \
      --allow-lavapipe --verified-extracted-vulkaninfo "$tool" \
      --trust-input --timeout 15 -- --c 1 --width 128 --height 128 --suppress_popups

Explain: exit 0, admitted true, native x86-64 ET_DYN; executes_guest=false;
selection lavapipe-software-preflight and child_env_overrides:

    {"VK_DRIVER_FILES": "/usr/share/vulkan/icd.d/lvp_icd.json"}

Run Vulkan info: exit 0, Vulkan Instance 1.3.275, one CPU device
llvmpipe (LLVM 20.1.2, 256 bits), device API 1.4.318; Mesa driver 25.2.8.
Loader logged implicit Mesa device-selection layer disabled; no other errors.

Real graphics run: vkcube bounded to one 128x128 frame, exit 0. Exact output:

    Selected GPU 0: llvmpipe (LLVM 20.1.2, 256 bits), type: Cpu

This is verified software rendering on an actual graphics process through
CHIMERA's native launcher, not custom GPU translation or GPU hardware
acceleration on WSL. No retry, no persistent environment edits. Windows hardware
enumeration is independent evidence, not a Windows executable launch proof.

Tests: 9 GPU tests passed; existing runner suite passed 4 tests, skipped 2
QEMU-user foreign-ISA cases because binaries not installed in PATH.

## Automatic router integration (zero backend/GPU flags)

The separate High-router snapshot uses the existing ELF DT_NEEDED
Vulkan graphics fingerprint for direct library use. The extracted Noble
vulkaninfo and vkcube binaries both use dynamic loading, so neither has
libvulkan as a direct dependency. An exact size and SHA256 match of those
two vetted executables provides a narrow secondary fingerprint. No
arbitrary strings or dynamic/transitive-use inference.

On matching native Linux Vulkan candidates, the automatic router tries
the trusted installed system vulkaninfo; if absent, an environment can
provision the exact pinned extracted binary once:

    export CHIMERA_VERIFIED_VULKANINFO=/tmp/chimera-dot-gpu-tools/extract/usr/bin/vulkaninfo

The proof provisioned that variable only for its own process environment;
no persistent config, system install or global driver/environment change.
The application is still unsandboxed and requires --trust-input.

    tool=/tmp/chimera-dot-gpu-tools/extract/usr/bin/vulkaninfo
    cube=/tmp/chimera-dot-gpu-tools/extract/usr/bin/vkcube
    python -m chimera explain "$tool" -- --summary
    python -m chimera run "$tool" --trust-input --timeout 15 -- --summary
    python -m chimera run "$cube" --trust-input --timeout 15 -- --c 1 --width 128 --height 128 --suppress_popups

Actual automatic proof (isolated High router snapshot, zero backend,
sysroot, or GPU flags):

- explain exit 0: native, executes_guest false, exact vetted Ubuntu
  artifact fingerprint, automatic policy selected software-only Lavapipe,
  child override VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json.
- Vulkan summary run exit 0, instance 1.3.275, llvmpipe (LLVM 20.1.2, 256
  bits), CPU device type, Vulkan API 1.4.318, Mesa 25.2.8.
- Real cube run exit 0, one bounded frame:

      Selected GPU 0: llvmpipe (LLVM 20.1.2, 256 bits), type: Cpu

The selection is automatic before launch, not a crash-retry or synthetic
success. If the trusted diagnostic is unavailable or inconclusive, the
Vulkan plan fails closed. If integrated/discrete hardware is enumerated,
the hardware preflight takes precedence; a virtual GPU is labeled
separately, not claimed to be physical hardware. No API bridge is
implemented by this route; bridge artifact evidence is unverified.
