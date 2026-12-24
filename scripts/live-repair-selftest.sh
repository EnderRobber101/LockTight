#!/bin/bash
# Tests that scripts/live-repair-test.sh, which damages files on Google Drive on purpose, can only
# touch files of its own run. Google is a stand-in on this Mac (the fake Drive of the Rust tests);
# nothing is sent anywhere, and the Keychain is not used.
#
#   cargo build --release -p locktight-cli --features test-tools && scripts/live-repair-selftest.sh
set -uo pipefail
exec </dev/null
cd "$(dirname "$0")/.." || exit 2
LT=$PWD/target/release/locktight
"$LT" test-damage --help >/dev/null 2>&1 || {
    echo "build the test tools first: cargo build --release -p locktight-cli --features test-tools"
    exit 2
}
T=$(cd "$(mktemp -d -t locktight-liveself)" && pwd -P)
PASS=0 FAIL=0
cleanup() { touch "$T"/*/stop 2>/dev/null; wait; rm -rf "$T"; }
trap cleanup EXIT
expect() { local what="$1"; shift; if "$@"; then PASS=$((PASS + 1)); echo "  ✓ $what"; else FAIL=$((FAIL + 1)); echo "  ✗ $what"; fi; }

cargo test -q --locked -p locktight-core --test fake_drive --no-run 2>/dev/null || { echo "the fake Drive does not build"; exit 2; }
start() { # start DIR ACCOUNT: a fake Drive of its own
    mkdir -p "$T/$1"
    echo "$2" >"$T/$1/account"
    FAKE_DRIVE_DIR="$T/$1" cargo test -q --locked -p locktight-core --test fake_drive -- --ignored --exact serve_for_scripts >"$T/$1/log" 2>&1 &
    for _ in $(seq 200); do [ -s "$T/$1/port" ] && return; sleep 0.1; done
    echo "the fake Drive did not start"; tail -5 "$T/$1/log"; exit 2
}
stop() { touch "$T/$1/stop"; for _ in $(seq 100); do [ -s "$T/$1/files.json" ] && return; sleep 0.1; done; }
mkdir -p "$T/main-home/drive"
echo '{"client_id": "test.apps.googleusercontent.com", "client_secret": "test"}' >"$T/main-home/drive/oauth_client.json"
echo -n "test-refresh-token" >"$T/token"
# live DRIVE MAIN_DRIVE ARGS...: the live test on one fake account, with this Mac's on another
live() {
    local d="$T/$1" m="$T/$2" base
    shift 2
    base="http://127.0.0.1:$(cat "$d/port")"
    LIVE_DIR="$d/run" LIVE_TOKEN_FILE="$T/token" LIVE_OAUTH_CLIENT="$T/main-home/drive/oauth_client.json" \
        LIVE_MAIN_ENV="LOCKTIGHT_HOME=$T/main-home LOCKTIGHT_TOKEN_FILE=$T/token LOCKTIGHT_DRIVE_API_BASE=http://127.0.0.1:$(cat "$m/port") LOCKTIGHT_DRIVE_TOKEN_URL=http://127.0.0.1:$(cat "$m/port")/token" \
        LOCKTIGHT_DRIVE_API_BASE="$base" LOCKTIGHT_DRIVE_TOKEN_URL="$base/token" \
        scripts/live-repair-test.sh "$@"
}
# held DRIVE EXPR: a question about what that Drive held at the end (f: its files)
held() { python3 -I -c 'import json, sys
f = json.load(open(sys.argv[1]))
strangers = [x for x in f if x["stranger"]]
sys.exit(0 if eval(sys.argv[2]) else 1)' "$T/$1/files.json" "$2"; }

start main mac
start unnamed ""
start good tester &
start backup tester2 &
start broken tester3 &
wait %3 %4 %5 2>/dev/null
for d in good backup broken; do for _ in $(seq 200); do [ -s "$T/$d/port" ] && break; sleep 0.1; done; done

echo "== The accounts"
live main main vault >"$T/same.log" 2>&1
expect "this Mac's own account is refused" grep -q "main Google account" "$T/same.log"
live good unnamed vault >"$T/unnamed.log" 2>&1
expect "no answer about this Mac's account: refused" grep -q "did not say which account this Mac uses" "$T/unnamed.log"
live unnamed main vault >"$T/unnamed2.log" 2>&1
expect "no answer about the test account: refused" grep -q "did not say which account" "$T/unnamed2.log"

echo "== Whole runs, next to files of the same sizes that are not theirs"
live good main vault >"$T/good.log" 2>&1 &
A=$!
live backup main backup >"$T/backup.log" 2>&1 &
B=$!
( # the listings start to fail once this run damages things
    for _ in $(seq 600); do grep -q "Scenario: a data blob removed" "$T/broken.log" 2>/dev/null && break; sleep 0.1; done
    touch "$T/broken/fail-lists"
) &
live broken main vault >"$T/broken.log" 2>&1
C=$?
wait "$A"; A=$?
wait "$B"; B=$?
expect "the vault test passes: $(grep Result "$T/good.log" | tr -d '\033' | sed 's/\[[0-9]*m//g')" [ "$A" = 0 ]
expect "the backup test passes: $(grep Result "$T/backup.log" | tr -d '\033' | sed 's/\[[0-9]*m//g')" [ "$B" = 0 ]
expect "a run whose listings fail does not pass" [ "$C" != 0 ]

echo "== The damage tool by itself"
tool() { # tool ARGS...: with the environment of the good run, unless overridden
    local base="http://127.0.0.1:$(cat "$T/good/port")"
    env LOCKTIGHT_HOME="$T/good/run/account" LOCKTIGHT_TOKEN_FILE="$T/token" LOCKTIGHT_DRIVE_API_BASE="$base" \
        LOCKTIGHT_DRIVE_TOKEN_URL="$base/token" LOCKTIGHT_TEST_MANIFEST="$T/good/run/created-ids" \
        LOCKTIGHT_TEST_ACCOUNT=tester LOCKTIGHT_DRIVE_FOLDER="$FOLDER" "${EXTRA[@]}" \
        "$LT" test-damage "$@" >"$T/tool.log" 2>&1
}
FOLDER=$(sed -n 's/.*in its folder "\(.*\)"\.$/\1/p' "$T/good.log")
STRANGER=00000000-1111-2222-3333-444444444444
EXTRA=(LT=1)
tool list
expect "it can see a file that is not the run's" grep -q "^$STRANGER 1048576 " "$T/tool.log"
tool flip "$STRANGER" --offset 5
expect "and refuses to touch it" grep -q "was not created by this test run" "$T/tool.log"
tool remove "$STRANGER"
expect "or to remove it" grep -q "was not created by this test run" "$T/tool.log"
EXTRA=(LOCKTIGHT_TEST_ACCOUNT=somebody); tool flip "$STRANGER"
expect "another account is refused" grep -q "not the test account" "$T/tool.log"
for v in LOCKTIGHT_TEST_ACCOUNT LOCKTIGHT_TEST_MANIFEST LOCKTIGHT_DRIVE_FOLDER; do
    EXTRA=("$v="); tool flip "$STRANGER"
    expect "it refuses without $v" grep -q "refusing: .*$v is not set" "$T/tool.log"
done
EXTRA=(LOCKTIGHT_DRIVE_FOLDER=LockTight); tool list
expect "it refuses the ordinary LockTight folder" grep -q "a test folder's name starts with" "$T/tool.log"
EXTRA=(LOCKTIGHT_TOKEN_FILE=); tool flip "$STRANGER"
expect "this Mac's own sign-in never goes to a stand-in for Google" grep -q "set LOCKTIGHT_TOKEN_FILE too" "$T/tool.log"

echo "== What the accounts held at the end"
for d in good backup broken main unnamed; do stop "$d"; done
for d in good backup broken; do
    expect "$d: the files that are not the run's are all there, unchanged" held "$d" \
        'len(strangers) == 2 and all(x["unchanged"] and not x["trashed"] for x in strangers)'
done
expect "good: all of the run's files are in the trash" held good 'len(f) > 20 and all(x["trashed"] or x["folder"] for x in f if not x["stranger"])'
expect "good: the folder stays, because something else is in it" held good 'any(x["folder"] and not x["trashed"] for x in f)'
expect "this Mac's own account holds nothing new" held main 'not f'
expect "nor does the account Google did not name" held unnamed 'not f'

echo "== Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || for d in good backup broken; do
    printf '\n-- %s run: what failed, and how it ended\n' "$d"
    grep -A8 '✗' "$T/$d.log" | head -40
    tail -6 "$T/$d.log"
done
[ "$FAIL" -eq 0 ]
