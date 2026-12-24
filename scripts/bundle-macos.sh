#!/usr/bin/env bash
set -euo pipefail

# Packages Jam Kyber into a double-clickable macOS `.app` bundle (with Microphone & Camera
# usage descriptions in Info.plist) and a distributable `.dmg` disk image.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${PROJECT_DIR}/dist"
APP_NAME="Jam Kyber"
APP_BUNDLE="${DIST_DIR}/${APP_NAME}.app"
DMG_PATH="${DIST_DIR}/Jam-Kyber-macOS.dmg"

cd "${PROJECT_DIR}"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "==> Building optimized release binary..."
    cargo build --release --bin jam-kyber
fi

echo "==> Creating ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}" "${DMG_PATH}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

cp "${PROJECT_DIR}/target/release/jam-kyber" "${APP_BUNDLE}/Contents/MacOS/jam-kyber"
chmod +x "${APP_BUNDLE}/Contents/MacOS/jam-kyber"

cat > "${APP_BUNDLE}/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>Jam Kyber</string>
    <key>CFBundleDisplayName</key>
    <string>Jam Kyber</string>
    <key>CFBundleIdentifier</key>
    <string>com.jamkyber.desktop</string>
    <key>CFBundleVersion</key>
    <string>0.1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleExecutable</key>
    <string>jam-kyber</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSMicrophoneUsageDescription</key>
    <string>Jam Kyber needs access to your microphone or audio interface to stream ultra-low-latency audio to your bandmates.</string>
    <key>NSCameraUsageDescription</key>
    <string>Jam Kyber uses your camera to share live 640x360 video cues with your bandmates.</string>
</dict>
</plist>
EOF

# Ad-hoc sign locally so macOS permits Microphone & Camera TCC permissions cleanly.
if command -v codesign >/dev/null 2>&1; then
    echo "==> Applying ad-hoc codesign..."
    codesign --force --deep --sign - "${APP_BUNDLE}"
fi

# Package into a clean drag-to-Applications .dmg if hdiutil is available.
if command -v hdiutil >/dev/null 2>&1; then
    echo "==> Creating ${DMG_PATH}..."
    STAGING="$(mktemp -d)"
    cp -R "${APP_BUNDLE}" "${STAGING}/"
    ln -s /Applications "${STAGING}/Applications"
    for attempt in 1 2 3; do
        if hdiutil create -volname "${APP_NAME}" -srcfolder "${STAGING}" -ov -format UDZO "${DMG_PATH}"; then
            break
        fi
        if [ "${attempt}" -eq 3 ]; then
            rm -rf "${STAGING}"
            exit 1
        fi
        echo "    hdiutil busy, retrying (${attempt}/3)..."
        sleep 2
    done
    rm -rf "${STAGING}"
fi

echo "==> Done!"
echo "    App bundle: ${APP_BUNDLE}"
if [ -f "${DMG_PATH}" ]; then
    echo "    Disk image: ${DMG_PATH}"
fi
