#!/bin/bash
# Build build/LockTight.app: the SwiftUI menu bar app with the locktight CLI inside.
#
#   scripts/build-app.sh            release build
#   scripts/build-app.sh --debug    faster debug build
#
# The app is signed ad hoc (no Apple developer certificate needed). macOS ties Keychain
# access to the signature, so after each rebuild the first Google Drive access asks you to
# allow "locktight" again: click Always Allow.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

CONFIG=release
CARGO_FLAGS=(--release)
if [ "${1:-}" = "--debug" ]; then
    CONFIG=debug
    CARGO_FLAGS=()
fi

echo "== Building the locktight CLI ($CONFIG)"
cargo build "${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}" -p locktight-cli

echo "== Building the app ($CONFIG)"
(cd app && swift build -c "$CONFIG" --product LockTight)
BIN_DIR=$(cd app && swift build -c "$CONFIG" --show-bin-path)

APP="$ROOT/build/LockTight.app"
echo "== Assembling $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources"
cp "$BIN_DIR/LockTight" "$APP/Contents/MacOS/LockTight"
cp "$ROOT/target/$CONFIG/locktight" "$APP/Contents/Helpers/locktight"
cp "$ROOT/app/Resources/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
cp "$ROOT/LICENSE" "$APP/Contents/Resources/LICENSE"

VERSION=$("$ROOT/target/$CONFIG/locktight" --version | awk '{print $2}')
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>app.locktight.LockTight</string>
    <key>CFBundleName</key><string>LockTight</string>
    <key>CFBundleDisplayName</key><string>LockTight</string>
    <key>CFBundleExecutable</key><string>LockTight</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundleShortVersionString</key><string>${VERSION}</string>
    <key>CFBundleVersion</key><string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>LSUIElement</key><true/>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSHumanReadableCopyright</key><string>LockTight: post-quantum encrypted storage on Google Drive.</string>
</dict>
</plist>
PLIST

echo "== Signing (ad hoc)"
codesign --force --sign - --timestamp=none "$APP/Contents/Helpers/locktight"
codesign --force --sign - --timestamp=none "$APP"
codesign --verify --deep --strict "$APP"

echo
echo "Built $APP"
echo "Run it:  open \"$APP\""
