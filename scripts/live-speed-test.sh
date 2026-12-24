#!/bin/bash
# Live speed test on the real Google Drive: how much faster several uploads and downloads at
# once are on this Mac's connection, with the same numbers the app's speed modes use.
#
#   scripts/live-speed-test.sh [SIZE_MIB]      (default 192)
#   UPLOADS="1 2 4 8" DOWNLOADS="2 4 16" scripts/live-speed-test.sh 128
#
# Makes a throwaway vault with 16 MiB test blobs in the LockTight folder of the signed-in
# Google account, then:
#   * uploads a fresh random file of SIZE_MIB once for each number in UPLOADS (default 1, 2 and
#     8 at once: Slow Internet, Normal and Fast);
#   * downloads the last one once for each number in DOWNLOADS (default 2, 4 and 16 at once).
# The retries column counts requests that had to be tried again (rate limits, timeouts,
# dropped connections). Run it with nothing else busy on the Mac or the network.
# At the end the vault is deleted: its files go to the Drive trash (they count toward your
# storage until the trash is emptied). Nothing else in the folder is touched. The passphrase is
# random and stays in a mode-600 file in a scratch folder; the recovery words are not kept.
# Uploads about SIZE_MIB plus parity per upload run; downloads SIZE_MIB per download run.
set -uo pipefail
exec </dev/null

R=$(cd "$(dirname "$0")/.." && pwd)
SIZE=${1:-192}
LT=${LT:-$R/build/LockTight.app/Contents/Helpers/locktight}
[ -x "$LT" ] || LT=$R/target/release/locktight
if [ ! -x "$LT" ]; then
    echo "Build LockTight first (scripts/build-app.sh or cargo build --release -p locktight-cli)." >&2
    exit 2
fi
W=$(mktemp -d -t locktight-speed)
OUT=$W/out.txt
export LOCKTIGHT_HOME=$W/home
mkdir -p "$W/home/drive"
CLIENT="$HOME/Library/Application Support/LockTight/drive/oauth_client.json"
if [ ! -s "$CLIENT" ]; then
    echo "Sign in to Google Drive in LockTight first." >&2
    exit 2
fi
cp "$CLIENT" "$W/home/drive/" && chmod 600 "$W/home/drive/oauth_client.json"
unset LOCKTIGHT_PASSPHRASE LOCKTIGHT_NEW_PASSPHRASE LOCKTIGHT_RECOVERY_WORDS LOCKTIGHT_QUICK_KEY

now() { python3 -I -c 'import time; print(f"{time.time():.3f}")'; }
UPLOADS=${UPLOADS:-1 2 8}
DOWNLOADS=${DOWNLOADS:-2 4 16}
lt() { "$LT" "$@" >"$OUT" 2>&1; }
# A run with the retry log on, so the retries can be counted.
timed() { LOCKTIGHT_LOG=locktight_core::backend=debug "$LT" "$@" >"$OUT" 2>&1; }
mode_of() { case "$1:$2" in up:1|down:2) echo "Slow Internet" ;; up:2|down:4) echo "Normal" ;; up:8|down:16) echo "Fast" ;; *) echo "custom" ;; esac; }
row() { # row N MODE SIZE T0 T1 RETRIES
    python3 -I -c "import sys; n,m,s,a,b,r=sys.argv[1:]; d=float(b)-float(a); print(f'  {n} at once ({m}):'.ljust(36) + f'{d:8.1f} {int(s)/d:10.1f} {r:>8}')" "$@"
}
fail() { echo "FAILED: $1" >&2; sed 's/^/    | /' "$OUT" | tail -8 >&2; exit 1; }
CREATED=0
cleanup() {
    if [ "$CREATED" = 1 ]; then
        echo
        echo "Deleting the test vault (its files go to the Drive trash)..."
        if lt destroy -y --discard-unsent; then echo "Deleted."; else echo "Could not delete it:"; tail -5 "$OUT"; fi
    fi
    rm -rf "$W"
}
trap cleanup EXIT

echo "Checking the Google sign-in (macOS may ask about the Keychain: choose Always Allow)..."
lt drive status || fail "Google Drive sign-in"
grep -i -E "signed in|account|connected" "$OUT" | grep -v -i "@" | head -2 | sed 's/^/  /'

( umask 077; printf 'Speed-Test-%s!' "$(openssl rand -hex 8)" >"$W/pw" )
export LOCKTIGHT_PASSPHRASE
LOCKTIGHT_PASSPHRASE=$(cat "$W/pw")
echo "Creating a throwaway vault with 16 MiB test blobs..."
LOCKTIGHT_NEW_PASSPHRASE=$LOCKTIGHT_PASSPHRASE "$LT" init --backend drive --blob-size 16MiB --kdf-memory-mib 64 --save-kit "$W/kit.txt" >/dev/null 2>"$OUT" \
    || fail "creating the vault"
CREATED=1

printf '\n%-34s %10s %10s %8s\n' "Upload of ${SIZE} MiB" "seconds" "MiB/s" "retries"
last=
for n in $UPLOADS; do
    mkdir -p "$W/src/up$n"
    head -c $((SIZE * 1024 * 1024)) /dev/urandom >"$W/src/up$n/data.bin"
    t0=$(now)
    timed put "$W/src/up$n" -y --upload-concurrency "$n" || fail "upload with $n at once"
    t1=$(now)
    row "$n" "$(mode_of up "$n")" "$SIZE" "$t0" "$t1" "$(grep -c -E 'will retry|transient error' "$OUT")"
    rm -f "$W/src/up$n/data.bin"
    last=$n
done

printf '\n%-34s %10s %10s %8s\n' "Download of ${SIZE} MiB" "seconds" "MiB/s" "retries"
for n in $DOWNLOADS; do
    mkdir -p "$W/down$n"
    t0=$(now)
    timed get "/up$last/data.bin" "$W/down$n" --download-concurrency "$n" || fail "download with $n at once"
    t1=$(now)
    row "$n" "$(mode_of down "$n")" "$SIZE" "$t0" "$t1" "$(grep -c -E 'will retry|transient error' "$OUT")"
    rm -rf "$W/down$n"
done
echo
echo "Each download is checked by SHA-512 as it is written."
