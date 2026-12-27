#!/bin/bash
# Build the installer build/LockTight-VERSION-build-NUMBER.dmg: the app, a link to Applications and a
# short read-me. People open it and drag LockTight onto Applications. Both numbers are in Cargo.toml.
#
#   scripts/build-dmg.sh              build the app first, then the installer
#   scripts/build-dmg.sh --no-build   use build/LockTight.app as it is
#
# It never replaces an installer that is already there: a new one needs a new build number.
#
# Afterwards it opens the installer (hidden from Finder), checks the app inside, and writes its
# SHA-256 next to it, so that people can check their download. The app is signed ad hoc, so macOS
# asks people to confirm the first start (Read Me First.txt says how).
set -euo pipefail
cd "$(dirname "$0")/.."
APP=build/LockTight.app
read -r VERSION BUILD < <(cargo metadata --locked --no-deps --format-version 1 | python3 -I -c '
import json, sys
m = json.load(sys.stdin)
print(m["packages"][0]["version"], int(m["metadata"]["locktight"]["build"]))')
DMG="build/LockTight-$VERSION-build-$BUILD.dmg"
if [ -e "$DMG" ]; then
    echo "$DMG is there already, and it is not replaced." >&2
    echo "Raise the build number in Cargo.toml for a new installer, or delete that file first." >&2
    exit 1
fi
[ "${1:-}" = "--no-build" ] || scripts/build-app.sh
# With --no-build the app can be an older one.
IN_APP="$(plutil -extract CFBundleShortVersionString raw "$APP/Contents/Info.plist") $(plutil -extract CFBundleVersion raw "$APP/Contents/Info.plist")"
if [ "$IN_APP" != "$VERSION $BUILD" ]; then
    echo "$APP is version ${IN_APP% *}, build ${IN_APP#* }, and Cargo.toml says $VERSION, build $BUILD. Build it again." >&2
    exit 1
fi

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
rm -f "$DMG.sha256"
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
