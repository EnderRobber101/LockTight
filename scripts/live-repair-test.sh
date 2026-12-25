#!/bin/bash
# Live tests on the real Google Drive, with throwaway data in scratch data folders:
#   live-repair-test.sh vault    a vault with 1 MiB blobs and parity 4+2: damage blobs and parity
#                                on Drive (bit flip, removed, truncated, swapped, copied over,
#                                random bytes), check finds it, repair rebuilds it, files come back
#                                bit-exact; then damage beyond what parity covers; then Delete Vault.
#   live-repair-test.sh backup   a backup with 2 MiB blobs: two versions, restore both, restore on
#                                a "new Mac" with only the key file, a blob removed on Drive and
#                                healed by the next run, a flipped byte refused by restore, then
#                                Delete Backup.
# Runs against a SEPARATE Google test account, never this Mac's main sign-in:
#   1. Add the test account as a test user of your Google Cloud app.
#   2. Sign it in to a token file (test builds keep the token there, not in the Keychain):
#        LOCKTIGHT_TOKEN_FILE=~/locktight-test-account.token target/release/locktight drive login
#   3. LIVE_TOKEN_FILE=~/locktight-test-account.token scripts/live-repair-test.sh vault
#
# What keeps your own files safe:
#   - Google must name both accounts, this Mac's and the test account, and they must differ. If
#     either answer is missing, the script stops. The damage tool asks again before every damage.
#   - Each run makes a folder of its own, "LockTight Test ...", and never opens "LockTight".
#   - The id of every file the run creates is noted when Google returns it. The damage tool
#     refuses every other file, whatever a folder listing says.
#   - If a listing fails, the script stops at once.
#
# Needs the CLI built with `cargo build --release -p locktight-cli --features test-tools`.
# Removed files go to the Drive trash. Passphrases are random and stay in mode-600 files here;
# recovery words are never printed or kept. scripts/live-repair-selftest.sh tests this script
# against a stand-in for Google.
set -uo pipefail
exec </dev/null

R=$(cd "$(dirname "$0")/.." && pwd)
LT=$R/target/release/locktight
W=${LIVE_DIR:-$(mktemp -d -t locktight-live)}
if ! "$LT" test-damage --help >/dev/null 2>&1; then
    echo "Build the CLI with the test tool first:" >&2
    echo "  cargo build --release -p locktight-cli --features test-tools" >&2
    exit 2
fi
TARGET=${LIVE_TARGET:-drive} # LIVE_TARGET=local:/path for a dry run
OAUTH_CLIENT=${LIVE_OAUTH_CLIENT:-$HOME/Library/Application Support/LockTight/drive/oauth_client.json}
OUT=$W/out.txt
stop_now() { echo "Stopped: $1" >&2; exit 2; }
# This Mac's own account. LIVE_MAIN_ENV ("NAME=value ...") replaces it when this script is tested.
main_account() {
    # shellcheck disable=SC2086 # a list of assignments
    env -u LOCKTIGHT_TOKEN_FILE -u LOCKTIGHT_HOME -u LOCKTIGHT_DRIVE_FOLDER ${LIVE_MAIN_ENV:-} \
        "$LT" test-damage account 2>/dev/null
}
mkdir -p "$W"
export LOCKTIGHT_TEST_MANIFEST=$W/created-ids
: >"$LOCKTIGHT_TEST_MANIFEST"
if [ "$TARGET" = drive ]; then
    [ -n "${LIVE_TOKEN_FILE:-}" ] && [ -s "$LIVE_TOKEN_FILE" ] ||
        stop_now "set LIVE_TOKEN_FILE to the token file of a separate Google test account (see the top of this script)."
    MAIN_ACCOUNT=$(main_account) && [ -n "$MAIN_ACCOUNT" ] ||
        stop_now "Google did not say which account this Mac uses, so the test account cannot be told apart from it. Open LockTight, check the Google sign-in, and try again."
    export LOCKTIGHT_TOKEN_FILE=$LIVE_TOKEN_FILE
    mkdir -p "$W/account/drive"
    ( umask 077; cp "$OAUTH_CLIENT" "$W/account/drive/oauth_client.json" ) || stop_now "no Google sign-in client on this Mac."
    TEST_ACCOUNT=$(LOCKTIGHT_HOME=$W/account "$LT" test-damage account 2>/dev/null) && [ -n "$TEST_ACCOUNT" ] ||
        stop_now "Google did not say which account $LIVE_TOKEN_FILE is signed in to."
    [ "$TEST_ACCOUNT" != "$MAIN_ACCOUNT" ] ||
        stop_now "LIVE_TOKEN_FILE is signed in to this Mac's main Google account. Use a separate test account."
    export LOCKTIGHT_TEST_ACCOUNT=$TEST_ACCOUNT
    LOCKTIGHT_DRIVE_FOLDER="LockTight Test $(date +%Y-%m-%d) $(openssl rand -hex 4)"
    export LOCKTIGHT_DRIVE_FOLDER
    echo "Using a separate Google test account (not this Mac's main sign-in), in its folder \"$LOCKTIGHT_DRIVE_FOLDER\"."
else
    export LOCKTIGHT_TOKEN_FILE=$W/no-sign-in # a dry run never asks for this Mac's Google sign-in
    mkdir -p "${TARGET#local:}/LockTight"     # LockTight refuses to list a folder that is not there
fi
RC=0
PASS=0
FAIL=0
unset LOCKTIGHT_PASSPHRASE LOCKTIGHT_NEW_PASSPHRASE LOCKTIGHT_RECOVERY_WORDS LOCKTIGHT_QUICK_KEY

ok() { PASS=$((PASS + 1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  \033[31m✗\033[0m %s\n' "$1"; sed 's/^/      | /' "$OUT" | tail -8; }
expect() { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
section() { printf '\n\033[1m━━ %s\033[0m  (%s)\n' "$1" "$(date +%H:%M:%S)"; }
info() { printf '    %s\n' "$1"; }
lt() { "$LT" "$@" >"$OUT" 2>&1; RC=$?; }
has() { grep -q -- "$1" "$OUT"; }
rc_ok() { [ "$RC" -eq 0 ]; }
rc_fail() { [ "$RC" -ne 0 ]; }
dmg() { "$LT" test-damage --backend "$TARGET" "$@" >"$OUT" 2>&1; }
# The run's own files in the folder, into LISTED (name size id). A listing that fails ends the run:
# nothing after it could be trusted.
LISTED=""
listing() {
    LISTED=$("$LT" test-damage --backend "$TARGET" mine 2>"$W/list.err" | sort) || {
        sed 's/^/      | /' "$W/list.err" | tail -3 >&2
        echo "The run's files are still in \"${LOCKTIGHT_DRIVE_FOLDER:-$TARGET}\"." >&2
        stop_now "the folder could not be listed."
    }
}
jget() { python3 -I -c 'import json,sys
try:
    t=[l for l in sys.stdin.read().splitlines() if l.startswith("{")][-1]
    d=json.loads(t)
    for k in sys.argv[1].split("."):
        d = len(d) if k=="#" else (d[int(k)] if isinstance(d, list) else d.get(k))
    print(json.dumps(d) if isinstance(d,(dict,list)) else d)
except Exception as e:
    print("ERR")' "$1" <"$OUT"; }
home_for() { # home_for DIR: a scratch LockTight data folder with the same OAuth client (the account comes from LIVE_TOKEN_FILE)
    mkdir -p "$1/drive"
    cp "$OAUTH_CLIENT" "$1/drive/"
    chmod 600 "$1/drive/oauth_client.json"
}
newpw() { ( umask 077; printf 'Live-Test-%s!' "$(openssl rand -hex 8)" >"$1" ); cat "$1"; }
summary() { printf '\n\033[1m━━ Result: %d passed, %d failed\033[0m\n' "$PASS" "$FAIL"; }

# ------------------------------------------------------------------------------------- vault
vault_test() {
    rm -rf "$W/v"
    mkdir -p "$W/v"
    home_for "$W/v/home"
    export LOCKTIGHT_HOME=$W/v/home
    listing

    section "Vault on Google Drive: 1 MiB test blobs, parity 4+2"
    LOCKTIGHT_NEW_PASSPHRASE=$(newpw "$W/v/pw") lt --json init --backend "$TARGET" --blob-size 1MiB --kdf-memory-mib 16 --parity 4+2 --save-kit "$W/v/kit.txt"
    expect "init on Google Drive" rc_ok
    rc_ok || return
    : >"$OUT" # the init reply holds the recovery words: not kept
    export LOCKTIGHT_PASSPHRASE
    LOCKTIGHT_PASSPHRASE=$(cat "$W/v/pw")
    SRC=$W/v/src
    mkdir -p "$SRC/data" "$SRC/notes/deep"
    for i in 1 2 3 4 5 6 7; do head -c 1400000 /dev/urandom >"$SRC/data/r$i.bin"; done
    for i in $(seq 1 25); do printf 'note %s\n%s\n' "$i" "$(openssl rand -hex $((40 * i)))" >"$SRC/notes/n$i.txt"; done
    printf 'unicode name\n' >"$SRC/notes/deep/café ✓.txt"
    : >"$SRC/notes/empty.txt"
    lt put "$SRC" -y
    expect "upload about 10 MiB" rc_ok
    lt inspect
    cp "$OUT" "$W/v/inspect.txt"
    NBLOBS=$(grep -c ' blob (group ' "$W/v/inspect.txt")
    NPAR=$(grep -c 'parity [PQ] of group ' "$W/v/inspect.txt")
    info "$NBLOBS data blobs, $NPAR parity objects on Drive"
    G=$(grep -o 'blob (group [0-9]*' "$W/v/inspect.txt" | sort | uniq -c | sort -rn | awk 'NR == 1 { print $NF }')
    OG=$(grep -o 'blob (group [0-9]*' "$W/v/inspect.txt" | awk -v g="$G" '$NF != g { print $NF; exit }')
    M=()
    while read -r b; do M+=("$b"); done < <(awk -v g="(group $G," '/ blob \(group / && index($0, g) { print $1 }' "$W/v/inspect.txt")
    OTHER=$(awk -v g="(group $OG," '/ blob \(group / && index($0, g) { print $1; exit }' "$W/v/inspect.txt")
    PARG=$(awk -v g="parity P of group $G" 'index($0, g) { print $1; exit }' "$W/v/inspect.txt")
    PAROG=$(awk -v g="parity Q of group $OG" 'index($0, g) { print $1; exit }' "$W/v/inspect.txt")
    expect "a full group of 4 data blobs and a second group to damage" [ "${#M[@]}" -ge 4 ] && [ -n "$OTHER" ] && [ -n "$PARG" ] && [ -n "$PAROG" ]
    [ "${#M[@]}" -ge 4 ] || return
    info "group $G: ${M[*]}"
    lt check -y --restart
    expect "full check of the new vault is clean" has "^OK"

    all_match() {
        rm -rf "$W/v/got"
        "$LT" get /src "$W/v/got" >"$OUT" 2>&1 && diff -r "$SRC" "$W/v/got" >>"$OUT" 2>&1
    }
    # Every file one by one: the damaged ones must be refused, never returned wrong or partial.
    readable_report() {
        GOOD=0 REFUSED=0 WRONG=0 LEFTOVER=0
        local f rel
        while IFS= read -r f; do
            rel=${f#"$SRC"}
            rm -rf "$W/v/one"
            mkdir -p "$W/v/one"
            if "$LT" get "/src$rel" "$W/v/one/x" >/dev/null 2>&1; then
                if cmp -s "$W/v/one/x" "$f"; then GOOD=$((GOOD + 1)); else WRONG=$((WRONG + 1)); fi
            else
                REFUSED=$((REFUSED + 1))
                [ -e "$W/v/one/x" ] && LEFTOVER=$((LEFTOVER + 1))
            fi
        done < <(find "$SRC" -type f)
    }
    clean_again() {
        lt check -y --restart
        expect "check is clean again" has "^OK"
        expect "every file bit-exact again" all_match
    }

    section "Scenario: one bit flipped inside a data blob"
    dmg flip "${M[1]}" --offset 300000
    expect "flip a bit on Drive" [ $? -eq 0 ]
    lt verify --full
    expect "full verify fails and names unreadable files" bash -c "grep -q unreadable '$OUT'"
    N_VERIFY=$(grep -c "(unreadable" "$OUT")
    lt check -y --restart
    expect "check fails" rc_fail
    expect "check names the damaged 64 KiB frame" has "damaged 64 KiB frame"
    readable_report
    expect "get refuses only the damaged file(s): $REFUSED refused, $GOOD fine" [ "$REFUSED" = "$N_VERIFY" ] && [ "$REFUSED" -ge 1 ]
    expect "get never returns wrong bytes and leaves no partial file" [ "$WRONG" = 0 ] && [ "$LEFTOVER" = 0 ]
    lt repair -y
    expect "repair rebuilds it from parity" has "1 blob(s)"
    clean_again

    section "Scenario: one bit flipped in a blob's header"
    dmg flip "${M[0]}" --offset 20
    lt check -y --restart
    expect "check notices the damaged header" rc_fail
    lt repair -y
    expect "repair rebuilds it" has "1 blob(s)"
    clean_again

    section "Scenario: a data blob removed from Drive (to the trash)"
    dmg remove "${M[2]}"
    lt verify
    expect "quick verify reports it missing" has "Missing blobs:      1"
    lt repair -y
    expect "repair rebuilds it" has "1 blob(s)"
    clean_again

    section "Scenario: a data blob truncated to half its size"
    dmg truncate "$OTHER"
    lt verify
    expect "quick verify reports the wrong size" has "Wrong-size blobs:   1"
    lt repair -y
    expect "repair rebuilds it" has "1 blob(s)"
    clean_again

    section "Scenario: two data blobs of one group swapped"
    dmg swap "${M[0]}" "${M[1]}"
    lt check -y --restart
    expect "check finds both" has "Damaged blobs:      2"
    lt repair -y
    expect "repair rebuilds both (4+2 covers two per group)" has "2 blob(s)"
    clean_again

    section "Scenario: two data blobs in different groups swapped"
    dmg swap "${M[2]}" "$OTHER"
    lt check -y --restart
    expect "check finds both" has "Damaged blobs:      2"
    lt repair -y
    expect "repair rebuilds both" has "2 blob(s)"
    clean_again

    section "Scenario: a blob overwritten with a copy of another real blob"
    dmg copy "${M[2]}" "${M[0]}"
    lt verify --full
    expect "full verify notices (each blob is bound to its own id)" rc_fail
    lt check -y --restart
    expect "check locates it" has "Damaged blobs:      1"
    lt repair -y
    expect "repair rebuilds it" has "1 blob(s)"
    clean_again

    section "Scenario: a blob replaced with random bytes"
    dmg randfill "${M[3]}"
    lt check -y --restart
    expect "check notices" rc_fail
    lt repair -y
    expect "repair rebuilds it" has "1 blob(s)"
    clean_again

    section "Scenario: parity damaged"
    dmg flip "$PARG" --offset 4000
    lt verify --full
    expect "files are unaffected" has "^OK"
    lt check -y --restart
    expect "check finds the damaged parity" has "Damaged parity:     1"
    lt repair -y
    expect "repair recomputes it" has "1 parity object(s)"
    clean_again

    section "Scenario: parity removed from Drive"
    dmg remove "$PAROG"
    lt verify
    expect "quick verify reports it" has "Missing parity:     1"
    lt repair -y
    expect "repair recomputes it" has "1 parity object(s)"
    clean_again

    section "Scenario: three blobs of one group damaged (more than 4+2 parity covers)"
    dmg flip "${M[0]}" --offset 200000
    dmg flip "${M[1]}" --offset 400000
    dmg flip "${M[2]}" --offset 600000
    lt check -y --restart
    expect "check finds all three" has "Damaged blobs:      3"
    lt repair -y
    expect "repair says it cannot rebuild them" has "Cannot repair"
    expect "and fails instead of guessing" rc_fail
    readable_report
    expect "damaged files refused ($REFUSED), others fine ($GOOD)" [ "$REFUSED" -ge 1 ] && [ "$GOOD" -ge 1 ]
    expect "never wrong bytes or partial files" [ "$WRONG" = 0 ] && [ "$LEFTOVER" = 0 ]

    section "Delete Vault"
    lt destroy -y
    expect "destroy moves the vault's files to the trash" rc_ok
    listing
    expect "none of this run's files are left in the folder" [ -z "$LISTED" ]
    unset LOCKTIGHT_PASSPHRASE
}

# ------------------------------------------------------------------------------------ backup
backup_test() {
    rm -rf "$W/b"
    mkdir -p "$W/b/usb"
    home_for "$W/b/home"
    export LOCKTIGHT_HOME=$W/b/home
    listing
    SRC=$W/b/Documents
    mkdir -p "$SRC/notes" "$SRC/photos" "$SRC/projects/app/node_modules" "$SRC/small" "$SRC/empty-folder"
    printf 'buy milk\n' >"$SRC/notes/todo.txt"
    openssl rand -hex 400000 >"$SRC/notes/big.log"
    head -c 900000 /dev/urandom >"$SRC/photos/cat.jpg"
    head -c 3100000 /dev/urandom >"$SRC/projects/clip.mov"
    for i in $(seq 1 30); do openssl rand -hex $((100 + i * 20)) >"$SRC/small/s$i.txt"; done
    printf 'résumé\n' >"$SRC/notes/Résumé ✓.txt"
    : >"$SRC/empty.txt"
    printf 'excluded' >"$SRC/projects/app/node_modules/lib.js"
    printf 'clutter' >"$SRC/.DS_Store"
    ln -s notes/todo.txt "$SRC/link-to-todo"
    same() { diff -r -x node_modules -x .DS_Store "$1" "$2" >"$OUT" 2>&1; }

    section "Backup to Google Drive: init, key check, first run"
    lt --json backup init --folder "$SRC" --target "$TARGET" --key-folder "$W/b/usb" --blob-size 2MiB
    expect "backup init" rc_ok
    KEY=$(jget key_file)
    expect "key file saved in the chosen folder" [ -f "$KEY" ]
    lt backup verify-key "$KEY"
    expect "verify-key accepts it" rc_ok
    lt --json backup run
    expect "first backup run" rc_ok
    expect "uploaded files ($(jget files_uploaded))" [ "$(jget files_uploaded)" -ge 30 ]
    listing
    NEW=$LISTED
    info "$(echo "$NEW" | grep -c .) new file(s) in the LockTight folder"
    expect "Google sees only UUID-like names" bash -c "echo '$NEW' | awk '{print \$1}' | grep -vqE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\$' && exit 1 || exit 0"
    expect "and only 2 MiB blobs or power-of-two sizes of at least 1 MiB" bash -c "echo '$NEW' | awk '{s=\$2; if (s != 2097152) { while (s > 1 && s % 2 == 0) s /= 2; if (s != 1 || \$2 < 1048576) bad=1 } } END { exit bad }'"
    cp -Rp "$SRC" "$W/b/v1copy"

    section "Second version"
    printf 'buy milk and eggs\n' >"$SRC/notes/todo.txt"
    head -c 1000000 /dev/urandom >"$SRC/photos/dog.jpg"
    rm "$SRC/small/s3.txt"
    mv "$SRC/small/s4.txt" "$SRC/notes/s4-moved.txt"
    lt --json backup run
    expect "second run" rc_ok
    expect "only changed files uploaded ($(jget files_uploaded))" [ "$(jget files_uploaded)" -le 3 ]
    lt --json backup versions --key-file "$KEY" --target "$TARGET"
    expect "versions lists two" [ "$(jget versions.#)" = 2 ]

    section "Restore"
    lt --json backup restore --key-file "$KEY" --version latest --to "$W/b/r2"
    expect "restore latest" rc_ok
    expect "latest matches the folder now" same "$SRC" "$W/b/r2/Documents"
    lt --json backup restore --key-file "$KEY" --version previous --to "$W/b/r1"
    expect "restore previous" rc_ok
    expect "previous matches the first version" same "$W/b/v1copy" "$W/b/r1/Documents"
    home_for "$W/b/home2"
    LOCKTIGHT_HOME=$W/b/home2 lt --json backup restore --key-file "$KEY" --target "$TARGET" --version latest --to "$W/b/r3"
    expect "restore on a new Mac with only the key file" rc_ok
    expect "matches too" same "$SRC" "$W/b/r3/Documents"

    listing
    BLOBS=()
    while read -r n s _; do [ "$s" = 2097152 ] && BLOBS+=("$n"); done <<<"$LISTED"
    info "${#BLOBS[@]} backup blobs on Drive"

    section "Damage: a backup blob removed from Drive (to the trash)"
    dmg remove "${BLOBS[0]}"
    lt --json backup run
    expect "the next run notices it" [ "$(jget damaged_blobs.#)" -ge 1 ]
    # Which versions used the blob is chance: this one, only the one before, or only one that this
    # run retired. Nothing of a kept version may be lost without a word.
    AGAIN=$(( $(jget files_uploaded) + $(jget files_rewritten_after_damage) ))
    if [ "$AGAIN" -ge 1 ]; then
        expect "and uploads the affected files again ($AGAIN)" true
    elif has "damaged on the backup and no longer on this Mac"; then
        expect "and names the files that only the version before had" true
    else
        lt --json backup restore --key-file "$KEY" --version previous --to "$W/b/r4p"
        expect "no kept version used it: the one before is whole" [ "$RC $(jget problems.#)" = "0 0" ]
    fi
    rm -rf "$W/b/r4"
    lt --json backup restore --key-file "$KEY" --version latest --to "$W/b/r4"
    expect "latest restores exactly" same "$SRC" "$W/b/r4/Documents"

    section "Damage: a byte flipped in a backup blob"
    FOUND=""
    listing
    for b in $(echo "$LISTED" | awk '$2 == 2097152 { print $1 }'); do
        dmg flip "$b" --offset 700000 || continue
        rm -rf "$W/b/r5"
        lt --json backup restore --key-file "$KEY" --version latest --to "$W/b/r5"
        if [ "$(jget problems.#)" != 0 ] && [ "$(jget problems.#)" != ERR ]; then FOUND=$b; break; fi
        dmg flip "$b" --offset 700000 # not used by the latest version: undo, try the next
    done
    expect "restore reports the damaged file(s)" [ -n "$FOUND" ]
    WRONGB=0
    while IFS= read -r f; do
        rel=${f#"$W/b/r5/Documents/"}
        cmp -s "$f" "$SRC/$rel" || WRONGB=$((WRONGB + 1))
    done < <(find "$W/b/r5/Documents" -type f)
    expect "every file it did restore is correct (no wrong bytes)" [ "$WRONGB" = 0 ]

    section "Delete Backup"
    listing
    NOW=$(echo "$LISTED" | grep -c .)
    lt --json backup delete -y
    expect "delete moves the backup's files to the trash" rc_ok
    expect "all $NOW of them" [ "$(jget files)" = "$NOW" ]
    listing
    expect "none of this run's files are left in the folder" [ -z "$LISTED" ]
    lt backup list
    expect "this Mac no longer lists the backup" bash -c "! grep -q Documents '$OUT'"
    lt backup versions --key-file "$KEY" --target "$TARGET"
    expect "the key file finds no backup any more" has "no backup made with this key"
}

case "${1:-}" in
    vault) vault_test ;;
    backup) backup_test ;;
    *) echo "usage: $0 vault|backup" >&2; exit 2 ;;
esac
if [ "$TARGET" = drive ]; then
    if dmg drop-folder; then
        info "the test folder is in the Drive trash"
    else
        info "the test folder \"$LOCKTIGHT_DRIVE_FOLDER\" stays: $(tail -1 "$OUT")"
    fi
fi
summary
[ "$FAIL" -eq 0 ]
