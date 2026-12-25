# Chimera Phase 2 — Runtime Compatibility Matrix

Generated: `2026-12-25T13:28:31Z` · Chimera v1.5.0 · evaluated host: `Windows/x86_64`

| Status | Routes |
|---|---|
| Verified | 1 |
| Implemented but unverified | 4 |
| Experimental | 0 |
| Runtime unavailable | 1 |
| Unsupported | 56 |
| **Total** | **62** |

Routes with historical verification records (separate from current-host status): 4

| Host OS | Host ISA | Guest OS | Guest ISA | Formats | Backend | Runtime | Status | Historical | Sandbox | Reason |
|---|---|---|---|---|---|---|---|---|---|---|
| Linux | x86_64/aarch64/riscv64 | linux | x86_64 | ELF | qemu | qemu-x86_64 | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | x86/i386 | ELF | qemu | qemu-i386 | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | aarch64 | ELF | qemu | qemu-aarch64 | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | arm | ELF | qemu | qemu-arm | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | riscv64 | ELF | qemu | qemu-riscv64 | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | ppc64 | ELF | qemu | qemu-ppc64 | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | ppc64le | ELF | qemu | qemu-ppc64el | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | ppc | ELF | qemu | qemu-ppc | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | mips64 | ELF | qemu | qemu-mips64 | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | mips64el | ELF | qemu | qemu-mips64el | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | mips | ELF | qemu | qemu-mips | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | mipsel | ELF | qemu | qemu-mipsel | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | s390x | ELF | qemu | qemu-s390x | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64/riscv64 | linux | loongarch64 | ELF | qemu | qemu-loongarch64 | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Windows | x86_64 | linux | aarch64 | ELF | qemu | qemu-aarch64 | Unsupported | None recorded | none | Native Windows cannot run Linux ELF via QEMU linux-user; use the WSL2 route or a Linux VM. |
| Darwin | x86_64/aarch64 | linux | ppc64le/s390x/loongarch64 | ELF | qemu | qemu-user | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Linux | x86_64/aarch64 | linux | armeb | ELF | qemu | qemu-armeb | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64 | linux | mips | ELF | qemu | qemu-mips | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Windows | x86_64 | linux | ppc64le | ELF | wsl2+qemu | wsl2 qemu-ppc64 | Unsupported | None recorded | none | Baseline wsl_chain.py maps only runner.QEMU (x86_64/aarch64/riscv64) and runner.elf_metadata (ELF64 LE subset); cross-arch WSL chain adapter is not admitted here. |
| Windows | x86_64 | linux | s390x | ELF | wsl2+qemu | wsl2 qemu-s390x | Unsupported | None recorded | none | Baseline wsl_chain.py maps only runner.QEMU (x86_64/aarch64/riscv64); big-endian s390x via WSL2 UNC shares is not admitted in Track 1. |
| Windows | x86_64/aarch64 | android | x86_64/x86/aarch64/arm | APK | android-emulator | adb+emulator | Runtime unavailable | None recorded | none | runtime unavailable on this host: emulator |
| Linux | x86_64/aarch64 | android | x86_64/x86/aarch64/arm | APK | android-emulator | adb+emulator | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Darwin | aarch64/x86_64 | android | aarch64/x86_64/x86 | APK | android-emulator | adb+emulator | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| * | x86_64/aarch64 | android | aarch64/x86_64/arm | APK | android-adb | adb | Implemented but unverified | None recorded | none | adapter implemented and local runtime detected; no live-execution receipt for this host |
| * | * | android | x86_64/x86 | APK | android-emulator | adb+emulator | Unsupported | None recorded | none | APK containing only ARM native .so libraries (e.g. arm64-v8a) is explicitly refused on an x86_64-only emulator/device unless a matching ABI is advertised; Chimera does not assume an unverified native translation bridge |
| * | * | android | aarch64/x86_64 | APK | adb-remote-tcp | adb | Unsupported | None recorded | none | remote network ADB endpoints not admitted: host:port TCP serials are refused and remote ADB server socket env overrides are stripped |
| Linux | x86_64/aarch64 | android | x86_64/aarch64/arm | APK | waydroid | waydroid | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64/aarch64 | android | x86_64/aarch64/arm | APK | atl | android-translation-layer | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| * | * | android | arm | APK | waydroid | waydroid | Unsupported | None recorded | none | Waydroid requires the Linux kernel Binder driver and a Linux container; not supported on native Windows or macOS (use Android Emulator + ADB there) |
| * | * | android | arm/x86_64 | APK | ai-studio-hosted | google-ai-studio-build-mode | Unsupported | None recorded | none | Google AI Studio Build mode is an interactive browser IDE, not a documented programmatic APK build or remote Android execution API; its ADB capability is in-browser (WebADB) to a user's locally attached physical device, not a remote ADB endpoint Chimera could attach to; see docs/phase2-integration/w2-ai-studio.md for cited findings |
| Darwin | aarch64 | macos | aarch64 | Mach-O | mac-native | macos-native | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Darwin | x86_64 | macos | x86_64 | Mach-O | mac-native | macos-native | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Darwin | aarch64 | macos | x86_64 | Mach-O | rosetta-macos | rosetta2 | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Linux | x86_64 | macos | x86_64 | Mach-O | darling | darling-rootless | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | aarch64 | macos | aarch64 | Mach-O | darling | darling-rootless | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Darwin | aarch64 | linux | aarch64 | ELF | macos-lima | limactl | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Darwin | x86_64 | linux | x86_64 | ELF | macos-lima | limactl | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Darwin | aarch64 | linux | aarch64 | ELF | macos-orbstack | orbstack | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Darwin | x86_64 | linux | x86_64 | ELF | macos-orbstack | orbstack | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Darwin | aarch64/x86_64 | ios | aarch64 | Mach-O/IPA | unsupported-ios-device | none | Unsupported | None recorded | none | route requires host OS Darwin; evaluated host is Windows |
| Linux | x86_64/aarch64 | macos | x86_64/aarch64 | Mach-O/APP | unsupported-darling-gui-sandbox | none | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64 | windows | x86_64 | PE | wine | wine | Unsupported | Release-documented (no receipt file) | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64 | windows | x86 | PE | wine | wine | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64 | windows | x86_64 | PE | wine | wine+dxvk | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64 | windows | x86 | PE | wine | wine+dxvk | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64 | windows | x86_64 | PE | wine | wine+vkd3d-proton | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | x86_64 | windows | x86 | PE | wine | wine+vkd3d-proton | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | aarch64 | windows | x86_64 | PE | wine | box64+wine | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Windows | x86_64 | linux | x86_64 | ELF | wsl2 | wsl.exe | Implemented but unverified | Release-documented (no receipt file) | none | adapter implemented and local runtime detected; no live-execution receipt for this host |
| Windows | x86_64 | linux | aarch64 | ELF | wsl2+qemu | wsl.exe+qemu-aarch64 | Implemented but unverified | Release-documented (no receipt file) | none | adapter implemented and local runtime detected; no live-execution receipt for this host |
| Windows | x86_64 | linux | riscv64 | ELF | wsl2+qemu | wsl.exe+qemu-riscv64 | Implemented but unverified | None recorded | none | adapter implemented and local runtime detected; no live-execution receipt for this host |
| Windows | aarch64 | linux | x86_64 | ELF | wsl2+box64 | wsl.exe+box64 | Unsupported | None recorded | none | route requires host ISA aarch64; evaluated host is x86_64 |
| Windows | aarch64 | windows | aarch64 | PE | native | windows-kernel | Unsupported | None recorded | none | route requires host ISA aarch64; evaluated host is x86_64 |
| Windows | aarch64 | windows | x86_64 | PE | native | windows-os-emulation | Unsupported | None recorded | none | route requires host ISA aarch64; evaluated host is x86_64 |
| Windows | aarch64 | windows | x86 | PE | native | windows-os-emulation | Unsupported | None recorded | none | route requires host ISA aarch64; evaluated host is x86_64 |
| Windows | x86_64 | windows | aarch64 | PE | native | none | Unsupported | None recorded | none | x86_64 Windows does not provide built-in ARM64 PE user-mode emulation; plan_windows_pe refuses this pair pre-launch; use a cross-compiler/x64 build or separate ARM64 host |
| Linux | aarch64 | windows | x86_64 | PE | wine | wine | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Linux | aarch64 | windows | aarch64 | PE | wine | wine | Unsupported | None recorded | none | route requires host OS Linux; evaluated host is Windows |
| Windows | aarch64 | windows | x86_64 | PE | wine | wine | Unsupported | None recorded | none | route requires host ISA aarch64; evaluated host is x86_64 |
| Windows | x86_64 | windows | x86_64 | PE | native | windows-native | Verified | Verified on recorded hosts | none | 1 live-execution receipt(s) for Windows/x86_64 |
| Linux | x86_64 | linux | x86_64 | ELF | native | linux-native | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |
| Linux | aarch64 | linux | aarch64 | ELF | native | linux-native | Unsupported | None recorded | bwrap | route requires host OS Linux; evaluated host is Windows |

## Unsupported or runtime-unavailable routes

| Route | Status | Reason |
|---|---|---|
| linux-to-linux-x86_64-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-i386-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-aarch64-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-arm-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-riscv64-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-ppc64-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-ppc64le-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-ppc-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-mips64-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-mips64el-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-mips-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-mipsel-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-s390x-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-loongarch64-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| windows-native-to-linux-aarch64-qemu | Unsupported | Native Windows cannot run Linux ELF via QEMU linux-user; use the WSL2 route or a Linux VM. |
| darwin-to-linux-multiarch-qemu | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| linux-to-linux-armeb-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-linux-mips-n32-abi-qemu | Unsupported | route requires host OS Linux; evaluated host is Windows |
| windows-wsl-to-linux-ppc64le-qemu | Unsupported | Baseline wsl_chain.py maps only runner.QEMU (x86_64/aarch64/riscv64) and runner.elf_metadata (ELF64 LE subset); cross-arch WSL chain adapter is not admitted here. |
| windows-wsl-to-linux-s390x-qemu | Unsupported | Baseline wsl_chain.py maps only runner.QEMU (x86_64/aarch64/riscv64); big-endian s390x via WSL2 UNC shares is not admitted in Track 1. |
| windows-to-android-emulator-adb | Runtime unavailable | runtime unavailable on this host: emulator |
| linux-to-android-emulator-adb | Unsupported | route requires host OS Linux; evaluated host is Windows |
| darwin-to-android-emulator-adb | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| unsupported-arm-only-native-apk-on-x86-emulator | Unsupported | APK containing only ARM native .so libraries (e.g. arm64-v8a) is explicitly refused on an x86_64-only emulator/device unless a matching ABI is advertised; Chimera does not assume an unverified native translation bridge |
| unsupported-remote-network-adb-endpoint | Unsupported | remote network ADB endpoints not admitted: host:port TCP serials are refused and remote ADB server socket env overrides are stripped |
| linux-to-android-waydroid | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-to-android-atl | Unsupported | route requires host OS Linux; evaluated host is Windows |
| unsupported-waydroid-on-non-linux-host | Unsupported | Waydroid requires the Linux kernel Binder driver and a Linux container; not supported on native Windows or macOS (use Android Emulator + ADB there) |
| unsupported-ai-studio-hosted-android-runtime | Unsupported | Google AI Studio Build mode is an interactive browser IDE, not a documented programmatic APK build or remote Android execution API; its ADB capability is in-browser (WebADB) to a user's locally attached physical device, not a remote ADB endpoint Chimera could attach to; see docs/phase2-integration/w2-ai-studio.md for cited findings |
| darwin-aarch64-to-macos-aarch64-mac-native | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| darwin-x86_64-to-macos-x86_64-mac-native | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| darwin-aarch64-to-macos-x86_64-rosetta-macos | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| linux-x86_64-to-macos-x86_64-darling | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-aarch64-to-macos-aarch64-darling | Unsupported | route requires host OS Linux; evaluated host is Windows |
| darwin-aarch64-to-linux-aarch64-macos-lima | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| darwin-x86_64-to-linux-x86_64-macos-lima | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| darwin-aarch64-to-linux-aarch64-orbstack | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| darwin-x86_64-to-linux-x86_64-orbstack | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| darwin-to-macos-ios-device-unsupported | Unsupported | route requires host OS Darwin; evaluated host is Windows |
| linux-to-macos-darling-sandboxed-gui-unsupported | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-x86_64-to-windows-x86_64-wine | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-x86_64-to-windows-i386-wine | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-x86_64-to-windows-x86_64-wine-dxvk | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-x86_64-to-windows-x86-wine-dxvk | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-x86_64-to-windows-x86_64-wine-vkd3d | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-x86_64-to-windows-x86-wine-vkd3d | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-aarch64-to-windows-x86_64-wine-box64 | Unsupported | route requires host OS Linux; evaluated host is Windows |
| windows-aarch64-to-linux-x86_64-wsl2-box64 | Unsupported | route requires host ISA aarch64; evaluated host is x86_64 |
| windows-aarch64-to-windows-aarch64-native | Unsupported | route requires host ISA aarch64; evaluated host is x86_64 |
| windows-aarch64-to-windows-x86_64-os-emulated | Unsupported | route requires host ISA aarch64; evaluated host is x86_64 |
| windows-aarch64-to-windows-x86-os-emulated | Unsupported | route requires host ISA aarch64; evaluated host is x86_64 |
| windows-x86_64-to-windows-aarch64-native | Unsupported | x86_64 Windows does not provide built-in ARM64 PE user-mode emulation; plan_windows_pe refuses this pair pre-launch; use a cross-compiler/x64 build or separate ARM64 host |
| linux-aarch64-to-windows-x86_64-wine-untranslated | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-aarch64-to-windows-aarch64-wine | Unsupported | route requires host OS Linux; evaluated host is Windows |
| windows-aarch64-to-windows-x86_64-wine | Unsupported | route requires host ISA aarch64; evaluated host is x86_64 |
| linux-x86_64-to-linux-x86_64-native | Unsupported | route requires host OS Linux; evaluated host is Windows |
| linux-aarch64-to-linux-aarch64-native | Unsupported | route requires host OS Linux; evaluated host is Windows |
