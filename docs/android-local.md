# Local Android readiness and experimental ATL launch

This is a local-only compatibility route, not a general Android emulator and
not an APK-to-native translator. No remote device, ADB, Android OS download,
proprietary native bridge, automatic package installation, container/session
startup, kernel changes or elevated command is used.

Optional manifest decoder: install requirements-android.txt in an existing
project virtual environment. pyaxmlparser 0.3.31 is Apache-2.0; it decodes the
bounded binary manifest only, after Chimera validates the APK ZIP layout. The
existing inspection path reports the package, min/target/max SDK, split
requirements, declared features/libraries, enabled exported main launcher,
DEX filenames and conventional native ABI entries. It does not verify APK
signatures, nested native dependencies, dynamically loaded code, proprietary
services, or all Android API semantics. If decoder missing/invalid, manifest
is unknown and execution fails closed. AAPT2 remains an existing explicit
metadata option, but local execution needs complete decoded manifest.

## Explain

    python -m chimera explain /absolute/to/app.apk

On Windows choose a specific registered local WSL2 distro with a WSL UNC
target (its own Linux filesystem, not a Windows-mounted path):

    python -m chimera explain "\\wsl.localhost\Ubuntu\tmp\example.apk"

The explain path reads existing metadata and probes the named distro using
only fixed commands (which/test). For Linux it inspects character devices
and installed tool locations. It does not start a runtime or launch an APK.
A working WSL shell or WSLg does not establish Binder capability.
An explicit Linux-local APK launch must currently invoke Chimera from inside
the provisioned Linux environment, not through Windows CLI. The Windows
UNC explain result shows whether the chosen local WSL environment has
candidate engines, never another device or implicit distro.

## Waydroid

Install/initialize the upstream component separately on a compatible Linux
kernel and local Wayland desktop, with a trusted AOSP-compatible vanilla
system/vendor image; no Google Play or proprietary ARM library is supplied.
See the official documentation below. The adapter observes Binder nodes,
already-running session/container, actual Android ABI and SDK via the
documented user-level status/prop interfaces. It checks manifest minimum
and maximum SDK, standalone APK and exact host-matching native ABI. ARM-only
APK on x86 does not qualify even if a native bridge advertises ARM.

It deliberately does NOT call waydroid app install or launch existing
packages. Upstream app list omits non-launchable installed packages;
upstream install does not expose an atomic no-replacement guarantee and
returns before installation completion. Thus a precheck of launcher apps
cannot exclude an existing package or races. A safe future install adapter
needs a supported local no-replace interface; do not bypass this with a
privileged shell or remote ADB. Use a separately authorized dedicated
Waydroid environment and upstream UI/manual workflow until such interface
exists. Plan reports the specific blocker rather than assuming a launch.

## ATL (Android Translation Layer)

Upstream ATL is an experimental framework reimplementation for Linux and
works for only some apps. It can directly launch an APK with

    android-translation-layer /absolute/app.apk -l com/example/MainActivity

without --install or Android container Binder. Ordinary host desktop
application security applies; this is not a sandbox.

ATL does not provide a stable Android SDK/feature discovery protocol. For
a separately built/installed runtime, responsibly validate its actual
framework/SDK/native ABI/required features/libraries and record in user-owned
~/.chimera/runtimes/atl.json (no automatic download or generated assertion).
Example schema; placeholder values are not a usable validation:

    {
      "path": "/absolute/path/to/android-translation-layer",
      "sha256": "<64-hex SHA256 of exact executable>",
      "sdk": 21,
      "abi": "x86_64",
      "required_features": [],
      "required_libraries": [],
      "validation": "<exact upstream revision, dependencies, independently tested capability record>"
    }

The planner requires matching executable hash and architecture, profile
minimum/maximum SDK coverage, exact matching native ABI, validated
declared required features/libraries (feature version values are encoded
as name@version, libraries as uses-library:name etc.), single launcher,
non-test-only/non-split APK and an actual local display socket. This is
operator-recorded validation, not independently discovered full framework
coverage, and app behavior still must be checked separately.
For actual launch:

    python -m chimera run /absolute/to/app.apk --trust-input --allow-install

The flag consents to fresh local app/cache data, not an Android system-wide
install. ATL receives a newly created private data/cache directory for
each run, never --install and never an existing app directory, so it
cannot intentionally overwrite an installation. Exact app and tool
hashes are rechecked; no guest argument arbitrary flags or Linux sysroot.
No elevated caller/set-ID binary, no foreign native bridge, no remote
display, no fallback. The wrapper preserves external process status, not
Android app-level semantic success. If a timeout occurs a guest process
may remain; local state is retained for inspection.

## Real inspection evidence (not execution)

Pinned unchanged GPLv3 OpenCalc v3.2.1:
https://github.com/clementwzk/OpenCalc/releases/tag/v3.2.1
Publisher APK SHA-256:
43b6befd1fecc686ba1611bbda18896cc26d966047e788be995def569a4510f3
Actual metadata: com.darkempire78.opencalculator, minSdk 21, targetSdk 35,
one exported launcher com.darkempire78.opencalculator.activities.MainActivity,
classes.dex, no conventional native ABI directories, no required split
declarations. The owner's Windows→Ubuntu WSL2 read-only explain on this
exact APK returned both runtime candidates missing and Binder nodes none.
No APK was installed/launched and no Android runtime or system change was
performed. Real app UI behavior validation remains blocked by unavailable
engine. Once separately provisioned and validated, verify on the same APK
hash with actual scientific computation and history persistence.

Upstream references:
- https://github.com/appknox/pyaxmlparser
- https://github.com/waydroid/waydroid
- https://docs.waydro.id/usage/install-and-run-android-applications
- https://github.com/waydroid/android_frameworks_waydroid/blob/lineage-20/services/java/id/waydro/server/WayDroidService.java
- https://github.com/waydroid/waydroid/blob/main/tools/actions/app_manager.py
- https://gitlab.com/android_translation_layer/android_translation_layer
