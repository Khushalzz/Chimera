# Google AI Studio — Phase 2 feasibility note (Track 2)

Status: research note, 2026-12-25. Conclusion encoded as route descriptor `unsupported-ai-studio-hosted-android-runtime` in `chimera/android_adb.py:get_mesh_routes()`.

## Conclusion (short)
Google AI Studio is **not** an externally accessible Android application execution/testing environment. It cannot serve as an automated verification runtime for Chimera Phase 2. At most it is a manual, browser-based source/prototype generator that a human could use to obtain an APK **source project** (or web app) to build locally; it provides no documented public API for:
- uploading/installing an APK to a hosted Android device,
- ADB access or remote logcat/screenshot access,
- headless/CI execution of Android binaries.

## What was verifiable in this session
- Web search on 2026-12-25 returned only general Google developer pages (Android Studio + Gemini assistant, Firebase, Android Studio "create a new project with AI") and third-party reports that Google is working on connecting AI Studio to Android app distribution (a Play Store section for "vibe-coded" apps) — **a work-in-progress consumer feature, not a documented programmatic execution/CI API**.
- No official Google documentation was found offering free unlimited compute, ADB bridges, remote Android emulators, or an "execute APK in AI Studio" endpoint.

## Honest limitations of this note
- Live product surfaces behind a Google account were not inspected (no login/signup performed, no API keys used).
- This note should be revisited if Google publishes official API/CI docs for AI Studio or Firebase Studio Android emulators.

## Practical guidance for Chimera
- Automated Android execution verification should use: local/CI **Android Emulator + ADB** (`ubuntu-24.04` GitHub-hosted runners with KVM acceleration, or Windows/macOS hosts with Android SDK), or Linux **Waydroid** on a real Linux desktop.
- If a user generates an app via AI Studio and exports a project, Chimera's role starts at the built `.apk` (inspect → explain → run via ADB/emulator or Waydroid).
