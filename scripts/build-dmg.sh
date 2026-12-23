#!/bin/bash
# Build the installer build/LockTight-VERSION.dmg: the app, a link to Applications and a short
# read-me. People open it and drag LockTight onto Applications.
#
#   scripts/build-dmg.sh              build the app first, then the installer
#   scripts/build-dmg.sh --no-build   use build/LockTight.app as it is
#
# Afterwards it opens the installer (hidden from Finder), checks the app inside, and writes its
# SHA-256 next to it, so that people can check their download. The app is signed ad hoc, so macOS
# asks people to confirm the first start (Read Me First.txt says how).
set -euo pipefail
cd "$(dirname "$0")/.."
APP=build/LockTight.app
[ "${1:-}" = "--no-build" ] || scripts/build-app.sh

VERSION=$(plutil -extract CFBundleShortVersionString raw "$APP/Contents/Info.plist")
DMG="build/LockTight-$VERSION.dmg"
T="$(mktemp -d -t locktight-dmg)"
MNT="$T/mnt"
cleanup() {
    if mount | grep -qF " $MNT ("; then hdiutil detach -quiet -force "$MNT" || true; fi
    rm -rf "$T"
}
trap cleanup EXIT

echo "== Building $DMG"
mkdir -p "$T/disk" "$MNT"
ditto "$APP" "$T/disk/LockTight.app"
ln -s /Applications "$T/disk/Applications"
cp "app/Resources/Read Me First.txt" "$T/disk/"
rm -f "$DMG" "$DMG.sha256"
hdiutil create -quiet -volname LockTight -srcfolder "$T/disk" -fs HFS+ -format UDZO "$DMG"

echo "== Checking it"
hdiutil verify -quiet "$DMG"
MNT="$(cd "$MNT" && pwd -P)"
hdiutil attach -quiet -readonly -nobrowse -noautoopen -mountpoint "$MNT" "$DMG"
codesign --verify --deep --strict "$MNT/LockTight.app"
diff -r "$APP" "$MNT/LockTight.app"
[ "$(readlink "$MNT/Applications")" = /Applications ]
[ -s "$MNT/Read Me First.txt" ]
[ "$("$MNT/LockTight.app/Contents/Helpers/locktight" --version)" = "locktight $VERSION" ]
hdiutil detach -quiet "$MNT"
(cd build && shasum -a 256 "$(basename "$DMG")" >"$(basename "$DMG").sha256")

echo
echo "Built $DMG ($(du -h "$DMG" | awk '{print $1}'))"
echo "Source: $(plutil -extract LTSourceCommit raw "$APP/Contents/Info.plist")"
echo "SHA-256: $(awk '{print $1}' "$DMG.sha256")"
