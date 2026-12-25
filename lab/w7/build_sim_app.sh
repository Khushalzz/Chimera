#!/usr/bin/env bash
# Build a self-authored flat iOS Simulator .app bundle with Xcode command line tools.
# No Xcode project / xcodegen required; only this self-authored fixture bundle is ad-hoc
# signed before planning (Chimera's adapter never re-signs artifacts); nothing downloaded.
set -euo pipefail
OUT="${1:?usage: build_sim_app.sh <output-dir>}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
APP="$OUT/ChimeraLab.app"
mkdir -p "$APP"

xcrun -sdk iphonesimulator swiftc \
  -target arm64-apple-ios16.0-simulator \
  -sdk "$SDK" -O "$REPO_ROOT/lab/w7/main.swift" \
  -o "$APP/ChimeraLab"

cat > "$APP/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>ChimeraLab</string>
    <key>CFBundleIdentifier</key><string>org.chimera.lab.ios</string>
    <key>CFBundleName</key><string>ChimeraLab</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleVersion</key><string>1.0</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
    <key>MinimumOSVersion</key><string>16.0</string>
</dict>
</plist>
PLIST
codesign --force --sign - "$APP"
echo "built $APP"
