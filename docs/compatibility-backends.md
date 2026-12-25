# Compatibility backends and research direction

Goal: take an existing binary, not source, and execute/package it on a different CPU and OS where semantics and APIs are supported. CHIMERA's in-house native AOT path must remain distinct from external user-mode compatibility, VM/container approaches and host-native execution.

## Staged execution matrix

| Artifact | Current | Next verified demo |
|---|---|---|
| Linux ELF x86-64 | Native, limited AOT; QEMU-user if installed | Self-authored C, dynamic guest sysroot, cross-host validation |
| Linux AArch64 or RV64 | Native if matching, external QEMU-user | Real ARM64 and RV64 hosts; x86 input on ARM |
| Windows PE | x86-64 console EXE via Wine on Linux x86-64, verified with 7-Zip 25.00 | Additional dependencies and cross-ISA routing |
| Mach-O | Metadata only | Same-OS/ISA demo on a real Apple host; Rosetta is proprietary and not redistributable |
| Android APK | Metadata only | Owned DEX-only app, then x86 JNI, then arm64 JNI on a compatible Android runtime |

## Reuse rather than reinvent

- [QEMU linux-user](https://www.qemu.org/docs/master/user/main.html), [license](https://www.qemu.org/docs/master/about/license.html): GPLv2 and separately licensed components. Existing external backend; not vendored.
- [Box64](https://github.com/ptitSeb/box64/blob/main/LICENSE) and [FEX](https://github.com/FEX-Emu/FEX/blob/main/LICENSE): MIT project licenses. Candidate for external x86 Linux-on-ARM execution; inspect platform constraints before integrating.
- [Wine](https://gitlab.winehq.org/wine/wine) ([license](https://github.com/wine-mirror/wine/blob/master/LICENSE)): LGPL-2.1-or-later Windows API compatibility. Use as external backend; CPU translation distinct.
- [AOSP ART](https://android.googlesource.com/platform/art/), [NativeBridge](https://android.googlesource.com/platform/art/+/main/libnativebridge/README.md): ART is DEX runtime, not itself a foreign-ISA native library translator. Mixed per-component licensing.
- [Android Translation Layer](https://gitlab.com/android_translation_layer/android_translation_layer) (GPLv3) and [Android Compatibility Layer](https://github.com/reveny/Android-Compatibility-Layer) (MIT project license): possible Linux desktop app frameworks. Verify build and exact dependency licenses before reuse; neither is implemented in CHIMERA.
- [Waydroid](https://github.com/waydroid/waydroid) uses Android userspace in a container; not a native Android framework reimplementation.
- [AOSP Berberis](https://android.googlesource.com/platform/frameworks/libs/binary_translation) is relevant native-bridge prior art; current guest ISA support is not generic ARM-to-x86.

Do not bundle proprietary Android translation libraries or system images. Every distribution must check exact release licenses, third-party components and attribution obligations.

## Core research: native cross-ISA translation

Progressively replace the narrow generated-C prototype with an explicit typed IR for registers, flags, effects and memory; build x86-64 and ARM64 lifters/lowerers, runtime translation cache, JIT entry and safe guest state transitions. Establish ISA memory-ordering correctness and SIMD semantics before eliminating synchronization or remapping vector ops. Guide superoptimization with learned candidate ranking, but accept only independently verified semantic equivalents under the defined inputs/flags/memory/effects contract, with reproducible execution-cost evidence. AOT and JIT need a shared state model; never restart a side-effecting guest to switch backends. This remains a research roadmap, not claimed implementation.

The user-facing success gates are real existing applications running, a reproducible test corpus, and actual cross-device execution with a documented backend, not synthetic output or a generic emulator wrapper.
