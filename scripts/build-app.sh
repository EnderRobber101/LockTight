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
# Without the remapping, error messages inside the program would carry this Mac's folder names, and
# with them the user name.
CARGO_ENCODED_RUSTFLAGS="$(printf '%s\x1f%s' \
    "--remap-path-prefix=$HOME=/home" "--remap-path-prefix=$ROOT=/locktight")" \
    cargo build --locked "${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}" -p locktight-cli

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
python3 -I "$ROOT/scripts/make-notices.py" "$APP/Contents/Resources/THIRD_PARTY_NOTICES.txt"

# The commands and settings for tests must not be in the app (crates/locktight-cli/src/test_tools.rs).
HELPER="$APP/Contents/Helpers/locktight"
# Nor a way to put files into a vault without its recovery words. The option has to be refused as
# an unknown one (exit code 2), before a vault or an account is touched. The control says that the
# same command is fine without it: it then stops at the backend's name.
T=$(mktemp -d)
init() { LOCKTIGHT_HOME="$T/home" "$HELPER" init --backend "none:" "$@" </dev/null >"$T/out" 2>&1; }
RC=0; init --no-kit-check || RC=$?
if [ "$RC" != 2 ] || ! grep -q "unexpected argument '--no-kit-check'" "$T/out" || [ -e "$T/home" ]; then
    echo "$HELPER takes --no-kit-check:" >&2
    cat "$T/out" >&2
    exit 1
fi
RC=0; init || RC=$?
if [ "$RC" = 2 ] || grep -q "unexpected argument" "$T/out"; then
    echo "the check of --no-kit-check proves nothing: init is refused without it as well" >&2
    exit 1
fi
rm -rf "$T"
for c in test-damage test-stage; do
    if "$HELPER" "$c" --help >/dev/null 2>&1; then
        echo "the test command $c is inside $HELPER" >&2
        exit 1
    fi
done
if LC_ALL=C grep -aqE 'LOCKTIGHT_(TOKEN_FILE|DRIVE_API_BASE|DRIVE_TOKEN_URL|DRIVE_FOLDER|TEST_[A-Z]+)' "$HELPER"; then
    echo "settings for tests are inside $HELPER" >&2
    exit 1
fi

VERSION=$("$ROOT/target/$CONFIG/locktight" --version | awk '{print $2}')
# The number of the build, from Cargo.toml.
BUILD=$(cargo metadata --locked --no-deps --format-version 1 |
    python3 -I -c 'import json, sys; print(int(json.load(sys.stdin)["metadata"]["locktight"]["build"]))')
# Which source this app was built from, so that a reviewer can match the two.
COMMIT=$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
[ -z "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ] || COMMIT="$COMMIT with changes"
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
    <key>CFBundleVersion</key><string>${BUILD}</string>
    <key>LTSourceCommit</key><string>${COMMIT}</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>LSUIElement</key><true/>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSLocalNetworkUsageDescription</key><string>LockTight announces that it shares folders, so that your other devices in this network find your Mac. It does that only if you switched it on under Local Sharing.</string>
    <key>NSBonjourServices</key><array><string>_webdavs._tcp</string></array>
    <key>NSHumanReadableCopyright</key><string>LockTight: post-quantum encrypted storage on Google Drive.</string>
</dict>
</plist>
PLIST

# Debug symbols name this Mac's folders too, and the released app does not need them.
if [ "$CONFIG" = release ]; then
    strip -S "$APP/Contents/MacOS/LockTight" "$APP/Contents/Helpers/locktight"
fi

echo "== Signing (ad hoc, hardened runtime)"
# The hardened runtime keeps other programs from loading code into LockTight, and from attaching a
# debugger to it while the vault's keys are in memory.
codesign --force --sign - --timestamp=none --options runtime "$APP/Contents/Helpers/locktight"
codesign --force --sign - --timestamp=none --options runtime "$APP"
codesign --verify --deep --strict "$APP"
for f in "$APP/Contents/Helpers/locktight" "$APP"; do
  case "$(codesign -dv "$f" 2>&1)" in
    *flags=*runtime*) ;;
    *) echo "not hardened: $f" >&2; exit 1 ;;
  esac
done
for f in "$APP/Contents/Helpers/locktight" "$APP/Contents/MacOS/LockTight"; do
  if [ "$CONFIG" = release ] && [ "$(LC_ALL=C grep -acF "$HOME/" "$f" || true)" != 0 ]; then
    echo "folder names of this Mac are inside $f" >&2
    exit 1
  fi
done

echo
echo "Built $APP"
echo "Run it:  open \"$APP\""
