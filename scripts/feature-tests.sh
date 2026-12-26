#!/bin/bash
# Feature and tamper tests for LockTight, run with the real `locktight` command against a
# throwaway vault on a local stand-in for Google Drive (a folder in a temporary directory).
#
#   scripts/feature-tests.sh            # run everything (about a minute)
#   KEEP=1 scripts/feature-tests.sh     # keep the temporary folder for inspection
#
# 1. Everyday commands: put, get, ls, overwrite, mkdir, mv, rm, undelete, gc, defrag, status,
#    parity, check (full, sample, pause and continue), passwd, recovery on a second Mac.
# 2. Encryption: what the Drive folder reveals (names, sizes, plaintext, randomness), and what
#    is kept on the Mac.
# 3. Damage on Drive: bytes changed, blobs deleted, truncated, swapped, duplicated or replaced,
#    parity damaged, more damage than parity covers, catalog rolled back or tampered with,
#    vault config and lease damaged, stray files, the whole folder emptied.
# 4. Damage on the Mac: the Active Tail copy, the catalog, the key file.
#
# Each damage scenario starts from a fresh copy of the same clean vault. Touches nothing
# outside the temporary folder: no Google Drive, no ~/LockTight, no existing vault.
set -uo pipefail
# Nothing below may wait for the keyboard: a prompt hidden in a redirected log looks like a hang.
exec </dev/null

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LT="${LT:-$ROOT/target/release/locktight}"
if [ ! -x "$LT" ]; then
    (cd "$ROOT" && cargo build --release -p locktight-cli) || exit 1
fi

W="$(mktemp -d -t locktight-features)"
W="$(cd "$W" && pwd -P)"
if [ "${KEEP:-0}" = 1 ]; then
    trap 'echo; echo "Kept: $W"' EXIT
else
    trap 'rm -rf "$W"' EXIT
fi
PW="Feature-Test-Passphrase!"
export LOCKTIGHT_HOME="$W/home" LOCKTIGHT_PASSPHRASE="$PW" LOCKTIGHT_NEW_PASSPHRASE="$PW"
unset LOCKTIGHT_RECOVERY_WORDS
D="$W/drive/LockTight"
SRC="$W/src"
OUT="$W/out.txt"
PASS=0
FAIL=0
FAILED=""
SCEN=""

section() { printf '\n\033[1m━━ %s\033[0m\n' "$*"; }
scenario() {
    SCEN="$*"
    printf '\n\033[1m▸ %s\033[0m\n' "$*"
}
info() { printf '    · %s\n' "$*"; }
ok() {
    PASS=$((PASS + 1))
    printf '  \033[32m✓\033[0m %s\n' "$*"
}
bad() {
    FAIL=$((FAIL + 1))
    FAILED="$FAILED\n  - [$SCEN] $*"
    printf '  \033[31m✗ %s\033[0m\n' "$*"
    sed 's/^/      | /' "$OUT" | tail -8
}
# expect DESCRIPTION COMMAND...: pass if the command succeeds
expect() {
    local d=$1
    shift
    if "$@"; then ok "$d"; else bad "$d"; fi
}
# lt ARGS...: run locktight, output to $OUT, exit code to $RC
lt() {
    "$LT" "$@" >"$OUT" 2>&1
    RC=$?
}
has() { grep -q -- "$1" "$OUT"; }
lacks() { ! grep -q -- "$1" "$OUT"; }
rc_ok() { [ "$RC" -eq 0 ]; }
rc_fail() { [ "$RC" -ne 0 ]; }
# Name on Drive of the object `inspect` describes with this text (stops the run if missing,
# so a scenario can never "pass" without damaging anything).
obj() {
    local n
    n=$("$LT" inspect 2>/dev/null | awk -v k="$1" 'index($0, k) { print $1; exit }')
    if [ -z "$n" ] || [ ! -f "$D/$n" ]; then
        echo "test setup error: no object matching '$1'" >&2
        kill -TERM $$ # called inside $(...): stop the whole run, not just the subshell
        exit 3
    fi
    echo "$n"
}
# Every copy of the file $1. The second one on a disk is called NAME~2.
copies() { find "$D" -maxdepth 1 \( -name "$1" -o -name "$1~*" \); }
both() { [ "$(copies "$1" | wc -l | tr -d ' ')" = 2 ]; }
remove_all() { copies "$1" | while IFS= read -r f; do rm "$f"; done; }
# The name of the newest file list.
newest_list() { "$LT" inspect | awk '/catalog snapshot v/ { v = $NF; sub("v", "", v); if (v + 0 > max) { max = v + 0; n = $1 } } END { print n }'; }
# Data blobs of parity group $1, in slot order.
members() { "$LT" inspect 2>/dev/null | awk -v g="(group $1," '/ blob \(group / && index($0, g) { print $1 }'; }
flip() { # flip FILE OFFSET: invert one bit at OFFSET
    python3 -I -c 'import sys
p, o = sys.argv[1], int(sys.argv[2])
with open(p, "r+b") as f:
    f.seek(o); b = f.read(1); f.seek(o); f.write(bytes([b[0] ^ 1]))' "$1" "$2"
}
randfill() { # randfill FILE: same size, random contents
    local n
    n=$(stat -f %z "$1")
    head -c "$n" /dev/urandom >"$1.new" && mv "$1.new" "$1"
}
count_drive() { find "$D" -maxdepth 1 -type f | wc -l | tr -d ' '; }
trash_count() { find "$D/Trash" -type f 2>/dev/null | wc -l | tr -d ' '; }
save_clean() {
    rm -rf "$W/clean"
    mkdir "$W/clean"
    cp -Rp "$W/drive" "$W/home" "$W/clean/"
}
restore_clean() {
    rm -rf "$W/drive" "$W/home" "$W/home2" "$W/got"
    cp -Rp "$W/clean/drive" "$W/clean/home" "$W/"
}
# Every file in the manifest reads back bit-exact (prints the ones that don't).
all_match() {
    local bad=0 vp lp
    rm -rf "$W/got"
    mkdir -p "$W/got"
    while IFS='|' read -r vp lp; do
        if ! "$LT" get "$vp" "$W/got/x" >/dev/null 2>&1 || ! cmp -s "$W/got/x" "$lp"; then
            echo "      | differs or unreadable: $vp"
            bad=1
        fi
        rm -f "$W/got/x"
    done <"$W/manifest"
    return $bad
}
# Files that `get` can read correctly right now, and the ones it refuses (no partial output).
readable_report() {
    GOOD=0
    REFUSED=0
    LEFTOVER=0
    local vp lp
    while IFS='|' read -r vp lp; do
        rm -rf "$W/got"
        mkdir -p "$W/got"
        if "$LT" get "$vp" "$W/got/x" >/dev/null 2>&1; then
            if cmp -s "$W/got/x" "$lp"; then GOOD=$((GOOD + 1)); else WRONG=1; fi
        else
            REFUSED=$((REFUSED + 1))
            [ -e "$W/got/x" ] && LEFTOVER=$((LEFTOVER + 1))
        fi
    done <"$W/manifest"
}
NFILES=0
manifest_add() {
    echo "$1|$2" >>"$W/manifest"
    NFILES=$((NFILES + 1))
}

# ---------------------------------------------------------------------------------------------
section "Setup: a throwaway vault (1 MiB test blobs, parity 4+2) on a local stand-in for Drive"
mkdir -p "$SRC/docs/sub" "$SRC/photos"
echo "LTMARKER-7f3a secret plans for the garden" >"$SRC/docs/readme.txt"
printf '# Notes\n\nLTMARKER-91c2 the combination is in the blue folder.\n' >"$SRC/docs/notes.md"
seq 1 300000 >"$SRC/docs/sub/numbers.txt"
: >"$SRC/docs/empty.txt"
echo "a file with an accented name" >"$SRC/docs/Résumé 2026.txt"
head -c 3000000 /dev/urandom >"$SRC/photos/pic.raw"
head -c 2500000 /dev/urandom >"$SRC/photos/pic2.raw"
(cd "$SRC" && zip -q -r bundle.zip docs)
: >"$W/manifest"
manifest_add /docs/readme.txt "$SRC/docs/readme.txt"
manifest_add /docs/notes.md "$SRC/docs/notes.md"
manifest_add /docs/sub/numbers.txt "$SRC/docs/sub/numbers.txt"
manifest_add /docs/empty.txt "$SRC/docs/empty.txt"
manifest_add "/docs/Résumé 2026.txt" "$SRC/docs/Résumé 2026.txt"
manifest_add /photos/pic.raw "$SRC/photos/pic.raw"
manifest_add /photos/pic2.raw "$SRC/photos/pic2.raw"
manifest_add /bundle.zip "$SRC/bundle.zip"

lt init --backend "local:$W/drive" --blob-size 1MiB --kdf-memory-mib 8 --parity 4+2
cp "$OUT" "$W/init.out"
expect "vault created" rc_ok
WORDS=$(python3 -I -c 'import re, sys
pairs = re.findall(r"\b(\d{1,2})\. ([a-z]+)", open(sys.argv[1]).read())
print(" ".join(w for _, w in sorted(pairs, key=lambda p: int(p[0]))))' "$W/init.out")
VID=$(awk '/^Vault id:/ { print $3 }' "$W/init.out")
[ "$(echo "$WORDS" | wc -w | tr -d ' ')" = 24 ] && ok "recovery kit has 24 words (kept only in the temp folder)" || bad "could not read the recovery kit"

scenario "no files before the recovery kit is confirmed"
lt put "$SRC/docs" -y
expect "an upload is refused, with status 5" [ "$RC" = 5 ]
expect "and says what to do" has "nobody has shown on this Mac"
LOCKTIGHT_RECOVERY_WORDS="${WORDS% *} zebra" lt kit confirm
expect "words that are not all right confirm nothing" rc_fail
LOCKTIGHT_RECOVERY_WORDS="$WORDS" lt kit confirm
expect "the 24 words do" rc_ok
expect "a first kit has no earlier words to speak of" lacks "arlier recovery words"
LOCKTIGHT_HOME="$W/kit" lt init --backend "local:$W/kit-drive" --blob-size 1MiB --kdf-memory-mib 8 \
    --save-kit "$W/no such folder/kit.txt"
expect "a kit file that cannot be saved stops the setup before anything is made" rc_fail
expect "no vault, here or on storage" [ ! -e "$W/kit/config.json" -a ! -e "$W/kit-drive" ]
LOCKTIGHT_HOME="$W/kit" lt init --backend "local:$W/kit-drive" --blob-size 1MiB --kdf-memory-mib 8 \
    --save-kit "$W/kit.txt"
expect "one that is saved and reads back confirms the kit" rc_ok
LOCKTIGHT_HOME="$W/kit" lt put "$SRC/docs/readme.txt" -y
expect "and that vault takes files at once" rc_ok
LOCKTIGHT_HOME="$W/kit2" lt recover --backend "local:$W/kit-drive" --kdf-memory-mib 8 --kit-file "$W/kit.txt"
expect "the file opens the vault on another Mac" rc_ok
rm -rf "$W/kit" "$W/kit2" "$W/kit-drive" "$W/kit.txt"

scenario "the recovery kit was lost, and then the record of that as well"
export LOCKTIGHT_HOME="$W/kit"
LONG="$W/$(printf 'k%.0s' $(seq 1 300)).txt"
lt init --backend "local:$W/kit-drive" --blob-size 1MiB --kdf-memory-mib 8 --save-kit "$LONG"
expect "the setup fails when the kit cannot be written" [ "$RC" = 1 ]
expect "it says that the vault takes no files" has "takes no files"
expect "and shows no words" lacks "RECOVERY KIT"
lt put "$SRC/docs/readme.txt" -y
expect "an upload is refused, with status 5" [ "$RC" = 5 ]
rm "$W"/kit/vaults/*/state.json
KITN0=$(find "$W/kit-drive" -type f | wc -l)
lt put "$SRC/docs/readme.txt" -y
expect "it still is after the vault's record on this Mac is gone" [ "$RC" = 5 ]
expect "nothing was uploaded" [ "$(find "$W/kit-drive" -type f | wc -l)" = "$KITN0" ]
lt ls /
expect "the vault can be read meanwhile" rc_ok
lt kit new --save-kit "$W/kit.txt"
expect "words that may exist are not replaced unasked" rc_fail
lt kit new --replace --save-kit "$W/kit.txt"
expect "they are when someone asks for it" rc_ok
expect "and the earlier words no longer open the vault" has "Earlier recovery words no longer open this vault"
lt put "$SRC/docs/readme.txt" -y
expect "then the vault takes files" rc_ok
LOCKTIGHT_HOME="$W/kit2" lt recover --backend "local:$W/kit-drive" --kdf-memory-mib 8 --kit-file "$W/kit.txt"
expect "the new kit opens the vault on another Mac" rc_ok
LOCKTIGHT_HOME="$W/kit2" lt get /readme.txt "$W/kit-readme.txt"
expect "and the file is there, bit-exact" cmp -s "$W/kit-readme.txt" "$SRC/docs/readme.txt"
export LOCKTIGHT_HOME="$W/home"
rm -rf "$W/kit" "$W/kit2" "$W/kit-drive" "$W/kit.txt" "$W/kit-readme.txt"

# ---------------------------------------------------------------------------------------------
section "1. Everyday commands"

scenario "put and get"
lt put "$SRC/docs" "$SRC/photos" "$SRC/bundle.zip" -y
expect "put uploads 8 files" has "Uploaded 8 files"
expect "every file reads back bit-exact (SHA-512 checked by get)" all_match
lt ls /
expect "ls shows the top level" has "photos/"
lt ls -l /docs
expect "ls -l shows names with accents" has "Résumé 2026.txt"

scenario "unchanged files are skipped, changed ones overwritten"
lt put "$SRC/docs" -y
expect "a second put of unchanged files uploads nothing" lacks "Uploaded [1-9]"
echo "LTMARKER-7f3a revised plans" >"$SRC/docs/readme.txt"
lt put "$SRC/docs" -y
expect "a changed file is uploaded again" has "Uploaded 1 file"
expect "the new version reads back" all_match

scenario "mkdir, mv, rm, undelete"
lt mkdir /archive
expect "mkdir changes nothing without an answer" rc_fail
lt ls /
expect "the folder is not there" lacks "archive"
lt mkdir /archive --dry-run
expect "mkdir --dry-run shows the folder" has "/archive/"
lt mkdir /archive -y
expect "mkdir" rc_ok
lt mv /docs/notes.md /archive/notes.md -y
expect "mv" rc_ok
sed -i '' 's#^/docs/notes.md|#/archive/notes.md|#' "$W/manifest"
expect "moved file reads back at its new path" all_match
lt rm /photos/pic2.raw -y
lt ls /photos
expect "rm hides the file" lacks "pic2.raw"
lt ls /photos --deleted
expect "ls --deleted still lists it" has "pic2.raw"
lt undelete /photos/pic2.raw -y
expect "undelete brings it back bit-exact" all_match
lt mkdir /empty/inner -y
lt rm -r /empty -y
expect "rm lists empty folders" has "2 folders deleted"
lt ls /
expect "and deletes them" lacks "empty"

scenario "vault name"
lt name
expect "a vault starts without a name" has "no name"
lt name "LTMARKER-7f3a holiday vault"
expect "it can be named" has "LTMARKER-7f3a holiday vault"
env -u LOCKTIGHT_PASSPHRASE "$LT" vaults >"$OUT" 2>&1
expect "the vault list shows the name without unlocking" has "LTMARKER-7f3a holiday vault"
lt name "$(printf 'two\nlines')"
expect "a name of two lines is refused" rc_fail

scenario "gc and defrag"
cp "$SRC/photos/pic.raw" "$W/pic-copy.raw"
lt put "$W/pic-copy.raw" --to /photos -y
lt rm /photos/pic-copy.raw -y
lt gc --older-than 0s -y
expect "gc purges a deleted file" rc_ok
lt ls /photos --deleted
expect "nothing left in the deleted list" lacks "pic-copy.raw"
lt defrag --threshold 0 -y
expect "defrag repacks without errors" rc_ok
lt verify --full
expect "full verify after gc and defrag" has "^OK"
expect "all files still bit-exact" all_match

scenario "status, parity, check"
lt status
expect "status" rc_ok
lt parity
expect "parity shows 4+2" has "4+2"
lt check -y --restart
expect "full check of a healthy vault is clean" has "^OK"
lt check -y --restart --sample 50%
expect "a 50% sample check is clean" has "^OK"

scenario "check pauses and continues without starting over"
"$LT" check -y --restart --max-rate 1MiB >"$W/check1.txt" 2>&1 &
CPID=$!
sleep 3
kill -INT "$CPID" 2>/dev/null
wait "$CPID"
cp "$W/check1.txt" "$OUT"
expect "Ctrl-C pauses the check" grep -qi "paus" "$W/check1.txt"
lt check -y
expect "running it again finishes it" has "^OK"
D1=$(awk '/^Downloaded:/ { print $2, $3; exit }' "$W/check1.txt")
D2=$(awk '/^Downloaded:/ { print $2, $3; exit }' "$OUT")
info "downloaded before the pause: ${D1:-?}; after continuing: ${D2:-?}"
expect "the second run reports continuing from where it stopped" grep -qiE "resum|continu" "$OUT"

scenario "passphrase change"
LOCKTIGHT_NEW_PASSPHRASE="A-Different-Passphrase!" lt passwd --kdf-memory-mib 8
expect "passwd" rc_ok
lt ls /
expect "the old passphrase is refused" has "wrong passphrase"
LOCKTIGHT_PASSPHRASE="A-Different-Passphrase!" lt ls /
expect "the new passphrase works" has "docs/"
LOCKTIGHT_PASSPHRASE="A-Different-Passphrase!" lt passwd --kdf-memory-mib 8
expect "changed back" rc_ok

scenario "a second Mac recovers from the 24 words alone"
LOCKTIGHT_HOME="$W/home2" LOCKTIGHT_RECOVERY_WORDS="$WORDS" lt recover --backend "local:$W/drive" --kdf-memory-mib 8
expect "recover" rc_ok
LOCKTIGHT_HOME="$W/home2" lt vaults
expect "the vault's name came with it" has "LTMARKER-7f3a holiday vault"
expect "the second Mac reads every file bit-exact" env LOCKTIGHT_HOME="$W/home2" bash -c "$(declare -f all_match); LT='$LT' W='$W' all_match"
WRONG_WORDS=$(echo "$WORDS" | awk '{ $5 = ($5 == "abandon" ? "ability" : "abandon"); print }')
LOCKTIGHT_HOME="$W/home3" LOCKTIGHT_RECOVERY_WORDS="$WRONG_WORDS" lt recover --backend "local:$W/drive" --kdf-memory-mib 8
expect "one wrong word is refused" rc_fail
rm -rf "$W/home2" "$W/home3"

save_clean

# ---------------------------------------------------------------------------------------------
section "2. Encryption: what Google could see"

scenario "the Drive folder"
# On Google Drive a second copy has the same name. A disk needs another one.
NON_UUID=$(find "$D" -maxdepth 1 -type f ! -name '.*' | xargs -n1 basename |
    grep -cvE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(~2)?$')
expect "every name is random (UUID-shaped): $(count_drive) files" [ "$NON_UUID" = 0 ]
SUBDIRS=$(find "$D" -mindepth 1 -type d ! -name Trash | wc -l | tr -d ' ')
expect "no subfolders" [ "$SUBDIRS" = 0 ]
ODD=$(python3 -I -c 'import os, sys
d = sys.argv[1]
bad = [n for n in os.listdir(d) if os.path.isfile(os.path.join(d, n))
       and not (lambda s: s >= 1 << 20 and s & (s - 1) == 0)(os.path.getsize(os.path.join(d, n)))]
print(len(bad))' "$D")
expect "every size is 1 MiB or a larger power of two" [ "$ODD" = 0 ]
: >"$OUT"
for needle in LTMARKER garden "blue folder" readme numbers.txt photos pic.raw "Résumé" "$VID" \
    LockTight "SQLite format" '"version"' "$(printf '100000\n100001')" "$(printf 'PK\003\004')"; do
    if grep -rlaF -- "$needle" "$D" >>"$OUT" 2>/dev/null; then echo "found: $needle" >>"$OUT"; fi
done
expect "no file names, contents, vault id, JSON, zip or SQLite markers in any Drive file" [ ! -s "$OUT" ]
python3 -I -c 'import math, os, sys
d = sys.argv[1]; worst = 8.0
for n in os.listdir(d):
    p = os.path.join(d, n)
    if not os.path.isfile(p): continue
    b = open(p, "rb").read(); c = [0] * 256
    for x in b: c[x] += 1
    e = -sum(k / len(b) * math.log2(k / len(b)) for k in c if k)
    worst = min(worst, e)
print(f"{worst:.4f}")' "$D" >"$OUT"
WORST=$(cat "$OUT")
expect "every file is indistinguishable from random (lowest entropy $WORST of 8 bits/byte)" \
    python3 -I -c "import sys; sys.exit(0 if $WORST > 7.99 else 1)"
lt inspect
expect "only this Mac can tell what each file is (inspect decodes all of them)" lacks "unknown"

scenario "on this Mac"
VD=$(find "$W/home/vaults" -mindepth 1 -maxdepth 1 -type d | head -1)
expect "LockTight's folder on this Mac is private (mode 700)" [ "$(stat -f %Lp "$W/home")" = 700 ]
FIRST3=$(echo "$WORDS" | awk '{ print $1 " " $2 " " $3 }')
expect "the key file does not contain the recovery words" bash -c "! grep -qF '$FIRST3' '$VD/keyfile.json'"
expect "no LockTight file on this Mac contains the passphrase" bash -c "! grep -rqF '$PW' '$VD'"
expect "the local copy of the Active Tail is encrypted (no file contents in it)" \
    bash -c "! grep -qaF LTMARKER '$VD/tail.bin'"
if grep -qaF "readme.txt" "$VD/catalog.db"; then
    info "the catalog on this Mac (file names, sizes, folders) is NOT encrypted: it is protected"
    info "by the private folder and FileVault, like the rest of your Mac. On Drive it is encrypted."
fi

# ---------------------------------------------------------------------------------------------
section "3. Damage on Drive (each scenario starts from the same clean vault)"
restore_clean
# The parity group with the most data blobs (gc and defrag above leave gaps in slot numbers),
# and a data blob from another group.
G=$("$LT" inspect | grep -o 'blob (group [0-9]*' | sort | uniq -c | sort -rn | awk 'NR == 1 { print $NF }')
M=()
while read -r b; do M+=("$b"); done < <(members "$G")
OG=$("$LT" inspect | grep -o 'blob (group [0-9]*' | awk -v g="$G" '$NF != g { print $NF; exit }')
OTHER=$(members "$OG" | head -1)
if [ "${#M[@]}" -lt 3 ] || [ -z "$OTHER" ]; then
    echo "test setup error: need a group with 3 data blobs and a second group" >&2
    exit 3
fi
info "group $G has ${#M[@]} data blobs; a second group ($OG) is used for cross-group damage"

scenario "one bit flipped inside a data blob"
restore_clean
flip "$D/${M[1]}" 300000
lt verify
expect "quick verify only checks that blobs exist (by design): OK" has "^OK"
lt verify --full
expect "full verify fails" rc_fail
expect "and names the damaged file as unreadable" has "unreadable"
N_VERIFY=$(grep -c "(unreadable" "$OUT")
lt check -y --restart
expect "check fails" rc_fail
expect "check names the damaged blob and frame" has "damaged 64 KiB frame"
N_CHECK=$(awk '/^Files with damaged bytes:/ { print $5 }' "$OUT")
expect "check and verify agree on how many files are affected ($N_VERIFY)" [ "$N_VERIFY" = "${N_CHECK:-x}" ]
WRONG=0
readable_report
expect "get refuses only the damaged file(s) ($REFUSED refused, $GOOD fine)" [ "$REFUSED" = "$N_VERIFY" ]
expect "get never returns wrong bytes and leaves no partial file" [ "$WRONG" = 0 ] && [ "$LEFTOVER" = 0 ]
T0=$(trash_count)
lt repair -y
expect "repair rebuilds it from parity" has "rebuilt"
expect "the damaged copy goes to the trash, not deleted" [ "$(trash_count)" -gt "$T0" ]
lt verify --full
expect "full verify is clean after repair" has "^OK"
expect "every file bit-exact again" all_match

scenario "one bit flipped in a blob's header"
restore_clean
flip "$D/${M[0]}" 20
lt check -y --restart
expect "check notices the damaged header" rc_fail
lt verify --full
expect "no file is affected (file data is in the frames)" has "^OK"
lt repair -y
lt check -y --restart
expect "repair fixes it; check clean" has "^OK"

scenario "a data blob deleted"
restore_clean
rm "$D/${M[2]}"
lt verify
expect "quick verify reports it missing" has "Missing blobs:      1"
readable_report
expect "get refuses the affected files and returns no wrong bytes ($REFUSED refused)" [ "$REFUSED" -ge 1 ] && [ "$LEFTOVER" = 0 ]
lt repair -y
expect "repair rebuilds it" has "rebuilt"
expect "every file bit-exact again" all_match

scenario "a data blob truncated to half its size"
restore_clean
truncate -s 524288 "$D/$OTHER"
lt verify
expect "quick verify reports the wrong size" has "Wrong-size blobs:   1"
lt repair -y
expect "repair rebuilds it" has "rebuilt"
expect "every file bit-exact again" all_match

scenario "two data blobs swapped (same group)"
restore_clean
B1=${M[0]}
B2=${M[1]}
mv "$D/$B1" "$W/tmp.blob" && mv "$D/$B2" "$D/$B1" && mv "$W/tmp.blob" "$D/$B2"
lt verify --full
expect "full verify notices" rc_fail
lt check -y --restart
expect "check finds both blobs damaged" has "Damaged blobs:      2"
lt repair -y
expect "repair rebuilds both (4+2 parity covers 2 per group)" has "rebuilt"
expect "every file bit-exact again" all_match

scenario "two data blobs swapped (different groups)"
restore_clean
B1=${M[2]}
B2=$OTHER
mv "$D/$B1" "$W/tmp.blob" && mv "$D/$B2" "$D/$B1" && mv "$W/tmp.blob" "$D/$B2"
lt check -y --restart
expect "check finds both" has "Damaged blobs:      2"
lt repair -y
expect "every file bit-exact after repair" all_match

scenario "a blob overwritten with a copy of another real blob"
restore_clean
cp "$D/${M[0]}" "$D/${M[2]}"
lt verify --full
expect "full verify notices (each blob is bound to its own id)" rc_fail
expect "and says to run check, then repair" has "Run \`locktight check\`"
lt repair -y
expect "repair before a check explains that check comes first" has "run \`locktight check\`"
lt check -y --restart
expect "check locates the damaged blob" has "Damaged blobs:      1"
lt repair -y
expect "every file bit-exact after repair" all_match

scenario "a blob replaced with random bytes"
restore_clean
randfill "$D/${M[1]}"
lt check -y --restart
expect "check notices" rc_fail
lt repair -y
expect "every file bit-exact after repair" all_match

scenario "parity damaged"
restore_clean
flip "$D/$(obj "parity P of group $G")" 4000
lt verify --full
expect "files are unaffected" has "^OK"
lt check -y --restart
expect "check finds the damaged parity" has "Damaged parity:     1"
lt repair -y
lt check -y --restart
expect "repair recomputes it; check clean" has "^OK"

scenario "parity deleted"
restore_clean
rm "$D/$(obj "parity Q of group $OG")"
lt verify
expect "quick verify reports it" has "Missing parity:     1"
lt repair -y
lt verify
expect "repair rebuilds it" has "^OK"

scenario "more damage than parity covers: 3 blobs of one group deleted"
restore_clean
rm "$D/${M[0]}" "$D/${M[1]}" "$D/${M[2]}"
N0=$(count_drive)
lt repair -y
expect "repair refuses" rc_fail
expect "and says which files are lost" grep -qiE "lost|cannot|can't|not enough" "$OUT"
expect "nothing is deleted from Drive" [ "$(count_drive)" = "$N0" ]
WRONG=0
readable_report
expect "files outside the lost blobs still read bit-exact ($GOOD of $NFILES)" [ "$GOOD" -ge 1 ] && [ "$WRONG" = 0 ]
expect "lost files are refused, never returned wrong" [ "$LEFTOVER" = 0 ]

scenario "the Active Tail damaged on Drive"
restore_clean
flip "$D/$(obj "active tail")" 1000
lt check -y --restart
expect "check notices" rc_fail
lt verify --full
expect "verify --full notices too: it reads Google Drive, not the good copy on this Mac" rc_fail
lt repair -y
expect "repair restores it from this Mac's copy" rc_ok
LOCKTIGHT_HOME="$W/home2" LOCKTIGHT_RECOVERY_WORDS="$WORDS" lt recover --backend "local:$W/drive" --kdf-memory-mib 8
expect "a second Mac can then read every file" env LOCKTIGHT_HOME="$W/home2" bash -c "$(declare -f all_match); LT='$LT' W='$W' all_match"

recover2() {
    rm -rf "$W/home2"
    LOCKTIGHT_HOME="$W/home2" LOCKTIGHT_RECOVERY_WORDS="$WORDS" lt recover --backend "local:$W/drive" --kdf-memory-mib 8
}
second_mac_reads_all() { env LOCKTIGHT_HOME="$W/home2" bash -c "$(declare -f all_match); LT='$LT' W='$W' all_match"; }

scenario "catalog rolled back (newest catalog snapshot deleted from Drive)"
restore_clean
NEWEST=$(newest_list)
expect "there are two copies of the newest file list" both "$NEWEST"
rm "$D/$NEWEST"
recover2
expect "one of them is enough for a new Mac" second_mac_reads_all
remove_all "$NEWEST"
N0=$(count_drive)
lt ls /
expect "this Mac refuses to use the older catalog" has "rollback detected"
expect "and changes nothing on Drive" [ "$(count_drive)" = "$N0" ]
expect "it ends with status 4, which the app looks for" [ "$RC" = 4 ]
lt repair --catalog-from-mac --dry-run
expect "a new process can still show what this Mac would put back" has "dry run: nothing changed"
expect "without changing anything" [ "$(count_drive)" = "$N0" ]
"$LT" --json repair --catalog-from-mac >"$W/plan.json" 2>/dev/null
TOKEN=$(python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["token"] if d["allowed"] and d["published"] is None else "")' "$W/plan.json")
expect "the app gets the plan and its token" [ -n "$TOKEN" ]
lt --json repair --catalog-from-mac -y --token 1
expect "a token of another plan publishes nothing" rc_fail
expect "really nothing" [ "$(count_drive)" = "$N0" ]
lt --json repair --catalog-from-mac -y --token "$TOKEN"
expect "the right token puts the file list back" rc_ok
lt ls /
expect "the vault opens again" rc_ok
lt verify --full
expect "and a full verify is clean" has "^OK"
expect "there are two copies again" both "$NEWEST"
recover2
expect "a new Mac recovers from it" rc_ok

scenario "newest catalog snapshot tampered with"
restore_clean
NEWEST=$(newest_list)
flip "$D/$NEWEST" 5000
lt verify
expect "this Mac notices that one of the two copies is damaged" has "is fine, but 1 damaged copy"
recover2
expect "a new Mac uses the other one" second_mac_reads_all
flip "$D/$NEWEST~2" 6000
lt verify
expect "this Mac notices, although it works from its own copy" has "catalog snapshot v.* is damaged"
recover2
expect "a new Mac refuses the damaged catalog" rc_fail
expect "and says how to fix it" has "locktight repair"
expect "a failed recovery leaves nothing half set up" bash -c "! find '$W/home2' -name keyfile.json | grep -q ."
lt repair -y
expect "repair re-uploads it from this Mac" has "re-uploaded"
recover2
expect "then a new Mac recovers" rc_ok
expect "and reads every file bit-exact" second_mac_reads_all

scenario "two catalog snapshots swapped"
restore_clean
read -r S1 S2 < <("$LT" inspect | awk '/catalog snapshot v/ && !seen[$1]++ { printf "%s ", $1 }')
for n in "" "~2"; do
    mv "$D/$S1$n" "$W/tmp.snap" && mv "$D/$S2$n" "$D/$S1$n" && mv "$W/tmp.snap" "$D/$S2$n"
done
lt verify
expect "this Mac notices (the newest name holds the older version)" has "contains version"
recover2
expect "a new Mac refuses it" rc_fail
lt repair -y
expect "repair re-uploads the newest" has "re-uploaded"
recover2
expect "then a new Mac recovers and reads every file" second_mac_reads_all

scenario "vault settings file (sealed to the recovery kit) damaged"
restore_clean
CONFIG=$(obj "vault config")
expect "there are two copies" both "$CONFIG"
flip "$D/$CONFIG" 3000
recover2
expect "one good copy is enough for a new Mac" second_mac_reads_all
flip "$D/$CONFIG~2" 4000
lt verify
expect "this Mac notices" has "settings file .* is damaged"
recover2
expect "a new Mac's recovery fails" rc_fail
expect "and says the file is damaged, not that the words are wrong" has "words themselves are right"
lt repair -y
expect "repair seals a fresh copy from this Mac" has "re-uploaded"
recover2
expect "then a new Mac recovers and reads every file" second_mac_reads_all

scenario "vault settings file deleted"
restore_clean
remove_all "$CONFIG"
lt verify
expect "this Mac notices" has "settings file .* is missing"
lt repair -y
expect "repair uploads a fresh copy" has "re-uploaded"
recover2
expect "then a new Mac recovers and reads every file" second_mac_reads_all
remove_all "$CONFIG"
lt mkdir /after-the-loss -y
expect "without a repair the next change writes it again, and says so" has "LockTight wrote it again"
expect "twice" both "$CONFIG"
recover2
expect "and a new Mac recovers and reads every file" second_mac_reads_all

scenario "lease (lock file) damaged"
restore_clean
flip "$D/$(obj "lease")" 3000
lt mkdir /after-lease-damage -y
info "a write after the damage: $(tail -1 "$OUT")"
expect "a write either works or fails cleanly (no crash)" bash -c "[ $RC -eq 0 ] || grep -qi 'error' '$OUT'"
lt verify --full
expect "vault still verifies" has "^OK"

scenario "your own files dropped into the LockTight folder"
restore_clean
echo "milk, eggs" >"$D/Shopping list.txt"
head -c 1048576 /dev/urandom >"$D/0123abcd-0000-4000-8000-0123456789ab"
lt verify
expect "verify ignores files that are not this vault's" has "^OK"
lt gc --older-than 0s -y
expect "gc leaves them alone" [ -f "$D/Shopping list.txt" ] && [ -f "$D/0123abcd-0000-4000-8000-0123456789ab" ]

scenario "the whole LockTight folder emptied"
restore_clean
mkdir "$W/emptied" && mv "$D"/* "$W/emptied/"
lt verify
expect "verify fails and says the folder may have been emptied or moved" has "emptied, moved or deleted"
lt get /docs/readme.txt "$W/got-readme.txt"
expect "get fails and writes nothing" rc_fail
expect "nothing written" [ ! -e "$W/got-readme.txt" ]

# ---------------------------------------------------------------------------------------------
section "4. Damage on this Mac"

scenario "this Mac's copy of the Active Tail damaged"
restore_clean
VD=$(find "$W/home/vaults" -mindepth 1 -maxdepth 1 -type d | head -1)
flip "$VD/tail.bin" 100
WRONG=0
readable_report
expect "get never returns wrong bytes ($GOOD fine, $REFUSED refused)" [ "$WRONG" = 0 ] && [ "$LEFTOVER" = 0 ]
echo "added after the damage" >"$W/after.txt"
lt put "$W/after.txt" --to /docs -y
expect "a put after the damage works" rc_ok
manifest_add /docs/after.txt "$W/after.txt"
lt verify --full
expect "full verify is clean (the damaged copy was not used)" has "^OK"
recover2
expect "a new Mac reads every file, including the new one" second_mac_reads_all
grep -v "^/docs/after.txt|" "$W/manifest" >"$W/manifest.tmp" && mv "$W/manifest.tmp" "$W/manifest"
NFILES=$((NFILES - 1))

scenario "this Mac's catalog damaged"
restore_clean
VD=$(find "$W/home/vaults" -mindepth 1 -maxdepth 1 -type d | head -1)
head -c 4096 /dev/urandom | dd of="$VD/catalog.db" bs=4096 seek=2 conv=notrunc 2>/dev/null
lt ls /
expect "it is noticed, and the vault opens with the last signed copy" has "copy of the file list was damaged"
expect "every file is right" all_match
lt ls /
expect "and there is nothing to notice after that" lacks "damaged"
echo "added after the damage" >"$W/after.txt"
lt put "$W/after.txt" --to /docs -y
expect "a put after the damage works" rc_ok
lt rm /docs/after.txt -y
recover2
expect "a new Mac reads every file" second_mac_reads_all

scenario "this Mac's key file damaged"
restore_clean
VD=$(find "$W/home/vaults" -mindepth 1 -maxdepth 1 -type d | head -1)
python3 -I -c 'import json, sys
p = sys.argv[1]; k = json.load(open(p))
for key, v in k.items():
    if isinstance(v, str) and len(v) > 40:
        k[key] = ("A" if v[0] != "A" else "B") + v[1:]; break
json.dump(k, open(p, "w"))' "$VD/keyfile.json"
lt ls /
expect "unlock fails with a clear message" has "wrong passphrase, or the key file is corrupted"
echo "waits for its upload" >"$VD/waits.txt"
LOCKTIGHT_RECOVERY_WORDS="$WORDS" lt recover --backend "local:$W/drive" --kdf-memory-mib 8
expect "the 24 words make a new one" has "was on this Mac already"
expect "every file is right" all_match
expect "and everything else on this Mac stayed" [ -f "$VD/waits.txt" ]
rm "$VD/waits.txt"

scenario "the passphrase was forgotten"
restore_clean
LOCKTIGHT_NEW_PASSPHRASE="Another-Passphrase-2" LOCKTIGHT_RECOVERY_WORDS="$WORDS" lt recover --backend "local:$W/drive" --kdf-memory-mib 8
expect "the 24 words set a new one" has "It has the new passphrase now"
lt ls /
expect "the old one no longer works" has "wrong passphrase"
LOCKTIGHT_PASSPHRASE="Another-Passphrase-2" lt ls /docs
expect "the new one does" has "readme.txt"
rm "$VD/keyfile.json"
lt ls /
expect "without its key file, the vault says what to do" has "set a new passphrase with your recovery kit"

# ---------------------------------------------------------------------------------------------
printf '\n\033[1m━━ Result: %d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
if [ "$FAIL" -gt 0 ]; then
    printf "Failed:$FAILED\n"
    exit 1
fi
