#!/bin/bash
# Use the app as a person would: the real windows (nobody can see them), with every button, field and
# dialog pressed or filled in by what it says. Throwaway vaults and backups in a temporary folder.
# Needs no permission, touches no Google account, and shows nothing on the screen.
#
#   cargo build --release -p locktight-cli --features test-tools && scripts/gui-test.sh [STORY…]
#
# Stories: vault (from the first start to deleting the vault), macs (a second Mac: recovery,
# taking over, a lost file list), unsent (Finder changes that were not uploaded), backup, cut (an
# upload that is paused, stopped, or cut off because the vault's process dies), care (key files with
# a passphrase, a new key, ending a backup), upkeep (checks and Clean Up with their options, parity,
# settings), words (a setup that was cut off, new recovery words, a second vault), places (a backup
# whose folder moved or is empty, the backup of an earlier key), held (Finder edits that wait for a
# decision, an unfinished upload), gone (a vault whose disk is lost, that another Mac deleted, or
# without its file list, and how it leaves this Mac), timer (the automatic lock: the notice before it,
# putting it off, and copies that it waits for), sharing (a folder for
# another device, who may connect, and everything that ends a connection), changes (uploads that
# begin some time after the last change), damage (a repair that finds more than was known).
# The story update is for scripts/upgrade-test.py.
set -uo pipefail
exec </dev/null
cd "$(dirname "$0")/.."
LT="${LT:-$PWD/target/release/locktight}"
"$LT" test-stage --help >/dev/null 2>&1 || {
    echo "build the test tools first: cargo build --release -p locktight-cli --features test-tools"
    exit 2
}
[ $# -gt 0 ] || set -- vault macs unsent backup cut care upkeep words places held gone timer sharing changes damage

T=$(mktemp -d "${TMPDIR%/}/lt-gui.XXXXXX")
cleanup() {
    mount | sed -n "s|.* on \($T/.*\) (.*|\1|p" | while read -r m; do diskutil unmount force "$m" >/dev/null 2>&1; done
    rm -rf "$T"
}
trap cleanup EXIT

(cd app && swift build --product LockTight) >"$T/build.log" 2>&1 || { grep "error:" "$T/build.log" | sed "s/^.*Sources//" | sort -u; exit 1; }
APP="$T/Test.app/Contents"
mkdir -p "$APP/MacOS" "$APP/Helpers"
cp "$(cd app && swift build --show-bin-path)/LockTight" "$APP/MacOS/"
cp "$LT" "$APP/Helpers/locktight"

for s in "$@"; do
    mkdir "$T/$s"
    echo 'Selftest-Passphrase!' >"$T/$s.pass"
    LOCKTIGHT_HOME="$T/$s/home" LOCKTIGHT_MOUNTPOINT="$T/$s/mnt" LOCKTIGHT_NOBROWSE=1 LOCKTIGHT_NO_NOTIFICATIONS=1 \
        LOCKTIGHT_TOKEN_FILE="$T/no sign-in" \
        LOCKTIGHT_SELFTEST=gui LOCKTIGHT_GUITEST="$T/$s" LOCKTIGHT_GUITEST_STORY="$s" \
        perl -e 'alarm 240; exec @ARGV' "$APP/MacOS/LockTight" --selftest <"$T/$s.pass" >"$T/$s.log" 2>&1 &
    pids+=($!)
done
status=0
i=0
for s in "$@"; do
    wait "${pids[$i]}" || status=1
    i=$((i + 1))
    echo "━━ $s"
    if [ -n "${VERBOSE:-}" ]; then cat "$T/$s.log"; else grep -v "^ok: \(typed\|pressed\|opened\)" "$T/$s.log"; fi
done
if mount | grep -q " on $T/"; then echo "FAIL: a test mount was left behind"; status=1; fi
[ $status = 0 ] && echo "PASS: $# stories, $(cat "$T"/*.log | grep -c '^ok:') steps" || echo "FAIL: see above"
exit $status
