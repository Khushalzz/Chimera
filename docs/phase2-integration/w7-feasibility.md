# W7 Feasibility — Why research iOS runtimes are not integrated

Verified 2026-12-25 from primary sources. No fabrication; no untrusted runtime downloads.

## touchHLE

- Upstream: https://github.com/touchHLE/touchHLE (MPL-2.0 source; GPLv3 binary releases).
- Scope: a high-level emulator for early **iPhone OS 2.x–4.0.x** (32-bit ARM) apps using
  bundled/stock dylibs; its own project documentation states 64-bit iOS is "Never".
- Requires **decrypted** app binaries (FairPlay-encrypted App Store IPAs are unsupported).
- Conclusion: not a general iOS runtime for modern arm64 apps, cannot satisfy the Phase 2
  Universal External Runtime Mesh requirement, and would require redistributing Apple
  frameworks. Encoded as `Unsupported` / not integrated.

## QEMU full-system iOS

- QEMU documents no iOS/iPhone system target. Its only Apple-related machine (`vmapple`)
  emulates the Apple Virtualization.framework device model for **macOS** guests and needs
  an existing macOS 12 VM.
- Booting iOS would require proprietary Apple IPSW/kernelcache, SEP and Apple-specific
  hardware emulation; Chimera must never bundle or redistribute proprietary firmware.
- Encoded as `Unsupported` (`any-host-to-ios-qemu-full-system-ipsw`).

## Supported Apple mechanisms only

Chimera integrates only Apple's own supported execution environments:
`xcrun simctl` (iOS Simulator, platform 7) on macOS with Xcode and `xcrun devicectl`
(Experimental) against an already paired and connected physical iOS device with a valid
provisioning profile. Chimera never bypasses code signing, provisioning, FairPlay DRM,
device activation or Apple licensing.
