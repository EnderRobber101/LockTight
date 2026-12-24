#!/bin/bash
# Run the built app's self-test: the app's own unlock / status / lock logic against a
# throwaway vault on a local stand-in for Google Drive, mounted hidden in a temp folder.
# Touches nothing outside that folder, and always unmounts.
#
#   scripts/build-app.sh && scripts/app-selftest.sh
set -uo pipefail
exec </dev/null
cd "$(dirname "$0")/.."
APP="${APP:-build/LockTight.app}"
LT="$APP/Contents/Helpers/locktight"
[ -x "$LT" ] || { echo "build the app first: scripts/build-app.sh"; exit 2; }

T=$(mktemp -d "${TMPDIR%/}/lt-selftest.XXXXXX")
cleanup() {
    if mount | grep -q " on $T/mnt "; then diskutil unmount force "$T/mnt" >/dev/null 2>&1; fi
    rm -rf "$T"
}
trap cleanup EXIT
mkdir -p "$T/drive"
export LOCKTIGHT_HOME="$T/home" LOCKTIGHT_MOUNTPOINT="$T/mnt" LOCKTIGHT_NOBROWSE=1

echo "== Throwaway vault"
printf 'NEW_PASSPHRASE=Selftest-Passphrase!\n\n' | "$LT" --stdin-secrets --json init \
    --backend "local:$T/drive" --blob-size 4MiB --kdf-memory-mib 8 --parity 4+1 --save-kit "$T/kit.txt" >/dev/null 2>"$T/init.log" \
    || { cat "$T/init.log"; exit 1; }

# A second vault, made on "another Mac": the app recovers it next to the first one.
mkdir -p "$T/drive2"
( umask 077; printf 'NEW_PASSPHRASE=Other-Mac-Passphrase!\n\n' | LOCKTIGHT_HOME="$T/home2" "$LT" --stdin-secrets --json init \
    --backend "local:$T/drive2" --blob-size 4MiB --kdf-memory-mib 8 --parity 4+1 2>"$T/init.log" \
    | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["words"])' >"$T/words2" ) || { cat "$T/init.log"; exit 1; }
# The app makes a third vault itself and "quits" before its recovery kit is confirmed.
mkdir -p "$T/drive3"
export LOCKTIGHT_SELFTEST_KIT1="$T/kit.txt"
export LOCKTIGHT_SELFTEST_BACKEND3="local:$T/drive3"
export LOCKTIGHT_SELFTEST_BACKEND2="local:$T/drive2" LOCKTIGHT_SELFTEST_WORDS2="$T/words2"

echo "== App self-test"
echo "Selftest-Passphrase!" > "$T/pass"
"$APP/Contents/MacOS/LockTight" --selftest < "$T/pass" &
pid=$!
# A watchdog, so an old build without --selftest (which would open the normal app) or a hang
# can't keep this running.
( sleep 200 >/dev/null 2>&1; kill "$pid" 2>/dev/null && echo "FAIL: the self-test did not finish in 200 s" ) &
dog=$!
wait "$pid"
status=$?
{ kill "$dog" && wait "$dog"; } 2>/dev/null
if mount | grep -q " on $T/mnt "; then echo "FAIL: the test mount was left behind"; status=1; fi
exit $status
