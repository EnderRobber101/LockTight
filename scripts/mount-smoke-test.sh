#!/bin/bash
# End-to-end test of `locktight mount` through macOS's own NFS client: a throwaway vault on a
# local mock Drive in a temporary folder, mounted (hidden from Finder's sidebar), edited with
# ordinary shell commands, committed, then read back and verified. Touches nothing else: no
# Google Drive, no ~/LockTight, no existing vault. Everything is removed at the end.
#
#   scripts/mount-smoke-test.sh
#
# The first run from a terminal app may make macOS ask whether that app may access files on a
# network volume; allow it (System Settings → Privacy & Security → Files & Folders).
set -euo pipefail
# Nothing below may wait for the keyboard: a prompt hidden in a redirected log looks like a hang.
exec </dev/null

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LT="${LT:-$ROOT/target/release/locktight}"
if [ ! -x "$LT" ]; then
    (cd "$ROOT" && cargo build --release -p locktight-cli)
fi

W="$(mktemp -d -t locktight-smoke)"
W="$(cd "$W" && pwd -P)"
MNT="$W/mnt"
SRC="$W/src"
export LOCKTIGHT_HOME="$W/home"
export LOCKTIGHT_PASSPHRASE="Smoke-Test-Passphrase!"
export LOCKTIGHT_NEW_PASSPHRASE="Smoke-Test-Passphrase!"
MOUNT_PID=""
WRITER=""

listed() { /sbin/mount | grep -q " on $MNT "; }

# Whatever waits for the volume (the command that runs now) must not wait forever: after this many
# seconds the vault's process is ended, macOS reports an error to the command, and the test fails.
LIMIT=300
WATCH=""
watch_mount() {
    (
        trap 'exit 0' TERM
        for _ in $(seq 1 "$LIMIT"); do sleep 1; done
        echo "FAIL: no result after $LIMIT seconds. If this was the first listing, macOS may be keeping" >&2
        echo "this terminal app from the volume: System Settings → Privacy & Security → Files & Folders." >&2
        kill -9 "$MOUNT_PID" 2>/dev/null
    ) &
    WATCH=$!
}

cleanup() {
    [ -n "$WATCH" ] && kill "$WATCH" 2>/dev/null
    [ -n "$WRITER" ] && kill "$WRITER" 2>/dev/null
    if [ -n "$MOUNT_PID" ] && kill -0 "$MOUNT_PID" 2>/dev/null; then
        "$LT" unmount --now >/dev/null 2>&1 || true
        for _ in $(seq 1 60); do kill -0 "$MOUNT_PID" 2>/dev/null || break; sleep 0.25; done
        kill -9 "$MOUNT_PID" 2>/dev/null || true
        wait "$MOUNT_PID" 2>/dev/null || true
    fi
    if listed; then diskutil unmount force "$MNT" >/dev/null 2>&1 || true; fi
    if listed; then
        echo "macOS still lists the empty test volume at $MNT. Remove it with: diskutil unmount force \"$MNT\"" >&2
        return
    fi
    rm -rf "$W"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() {
    echo "FAIL: $*" >&2
    [ -f "$W/mount.log" ] && { echo "--- mount log (last 20 lines)" >&2; tail -20 "$W/mount.log" >&2; }
    exit 1
}
same() { cmp -s "$1" "$2" || fail "$1 differs from $2"; }

step "Throwaway vault on a local mock Drive"
mkdir -p "$SRC/docs/sub" "$SRC/photos"
echo "hello from the vault" >"$SRC/docs/readme.txt"
seq 1 200000 >"$SRC/docs/sub/numbers.txt"
head -c 3000000 /dev/urandom >"$SRC/photos/pic.raw"
(cd "$SRC" && zip -q -r bundle.zip docs)
"$LT" init --backend "local:$W/drive" --blob-size 1MiB --kdf-memory-mib 8 --parity 4+2 --save-kit "$W/kit.txt" \
    >"$W/init.out" 2>&1 || fail "init: $(tail -3 "$W/init.out")"
"$LT" put "$SRC/docs" "$SRC/photos" "$SRC/bundle.zip" -y | tail -1

mount_it() {
    "$LT" mount --at "$MNT" --nobrowse >"$W/mount.log" 2>&1 &
    MOUNT_PID=$!
    watch_mount
    for _ in $(seq 1 60); do
        "$LT" status 2>/dev/null | grep -q "^Mounted at" && break
        kill -0 "$MOUNT_PID" 2>/dev/null || fail "mount exited"
        sleep 0.5
    done
    "$LT" status | head -2
}

unmount_it() {
    "$LT" unmount
    wait "$MOUNT_PID" || true
    MOUNT_PID=""
    kill "$WATCH" 2>/dev/null || true
    WATCH=""
    if listed; then fail "still mounted"; fi
}

# What the app's automatic upload does: nobody looks at the changes first.
upload_automatically() {
    python3 -I - "$LOCKTIGHT_HOME" <<'PY' || fail "the automatic upload failed"
import glob, json, socket, sys
info = json.load(open(glob.glob(sys.argv[1] + "/vaults/*/mount.json")[0]))
s = socket.socket(socket.AF_UNIX)
s.connect(info["socket"])
s.sendall(json.dumps({"cmd": "commit", "scheduled": True, "max_replaced_or_deleted": 50}).encode() + b"\n")
r = json.loads(s.makefile().readline())
sys.exit(0 if r.get("ok") else r.get("error") or str(r))
PY
}

step "Mount (nobrowse) at $MNT"
mount_it

step "Free space, as Finder sees it"
# LockTight offers the Mac's own free space minus the 5 GiB it always leaves.
avail() { df -k "$1" | awk 'NR == 2 { print int($4 / 1024) }'; }
WANT=$(($(avail "$W") - 5120))
GOT=$(avail "$MNT")
if [ "$WANT" -gt 1024 ]; then
    [ "$GOT" -gt $((WANT - 512)) ] && [ "$GOT" -lt $((WANT + 512)) ] ||
        fail "the mount says $GOT MiB are free, expected about $WANT MiB"
    echo "ok: $GOT MiB, the Mac's free space minus 5 GiB"
else
    echo "skipped: this Mac has less than 6 GiB free"
fi

step "Read through the kernel"
if ! ls "$MNT" >"$W/ls.out" 2>"$W/ls.err"; then
    if grep -qi "not permitted" "$W/ls.err"; then
        echo "macOS blocked this terminal app from reading network volumes." >&2
        echo "Allow it in System Settings → Privacy & Security → Files & Folders → Network Volumes, then run this again." >&2
        exit 2
    fi
    fail "ls: $(cat "$W/ls.err")"
fi
[ "$(tr '\n' ' ' <"$W/ls.out")" = "bundle.zip bundle.zip.contents docs photos " ] ||
    fail "unexpected listing: $(tr '\n' ' ' <"$W/ls.out")"
same "$MNT/docs/readme.txt" "$SRC/docs/readme.txt"
same "$MNT/docs/sub/numbers.txt" "$SRC/docs/sub/numbers.txt"
same "$MNT/photos/pic.raw" "$SRC/photos/pic.raw"
same "$MNT/bundle.zip" "$SRC/bundle.zip"
same "$MNT/bundle.zip.contents/docs/sub/numbers.txt" "$SRC/docs/sub/numbers.txt"
echo "ok: files and zip contents match"

step "Edit with ordinary commands (staged on this Mac)"
head -c 5000000 /dev/urandom >"$W/new.bin"
mkdir "$MNT/new"
cp "$W/new.bin" "$MNT/new/new.bin"
mv "$MNT/photos/pic.raw" "$MNT/new/pic-moved.raw"
rmdir "$MNT/photos"
rm "$MNT/docs/sub/numbers.txt"
echo "more" >>"$MNT/docs/readme.txt"
ln -s ../docs/readme.txt "$MNT/new/link"
touch "$MNT/.DS_Store"
# The shell reports a failed redirection itself, so silence the whole subshell.
if (echo x >"$MNT/bundle.zip.contents/docs/readme.txt") 2>/dev/null; then
    fail "zip contents should be read-only"
fi
echo "ok: writing inside a zip's contents folder is refused (read-only, as intended)"
same "$MNT/new/new.bin" "$W/new.bin"
cp "$SRC/docs/readme.txt" "$W/readme.expected"
echo "more" >>"$W/readme.expected"
same "$MNT/docs/readme.txt" "$W/readme.expected"
echo "ok: edits visible before commit"

# A red Finder tag, as macOS stores it, set through the mount.
TAG="com.apple.metadata:_kMDItemUserTags"
TAGHEX=$(python3 -I -c 'import plistlib;print(plistlib.dumps(["Red\n6"],fmt=plistlib.FMT_BINARY).hex())')
xattr -wx "$TAG" "$TAGHEX" "$MNT/new/new.bin" || fail "could not set a Finder tag"
echo "ok: a Finder tag can be set"

step "What an automatic upload would take"
# These files are complete and closed, so once nothing is written for a while none is left out.
for _ in $(seq 1 45); do
    "$LT" changes --automatic >"$W/auto.out"
    grep -q "leaves these out" "$W/auto.out" || break
    sleep 1
done
grep -q "leaves these out" "$W/auto.out" && fail "a saved file is left out: $(tail -5 "$W/auto.out")"
grep -q "new.bin" "$W/auto.out" || fail "the new file is not in the automatic upload"
echo "ok: files that were saved and closed are uploaded automatically"

step "Pre-Flight Diff and commit"
"$LT" changes
"$LT" commit -y | tail -1
same "$MNT/new/new.bin" "$W/new.bin"
same "$MNT/new/pic-moved.raw" "$SRC/photos/pic.raw"
[ -e "$MNT/.DS_Store" ] || fail ".DS_Store should stay on this Mac"
echo "ok: files still readable at the same paths after commit"

step "An app that pauses in the middle of a save (takes about a minute)"
# It empties the file, writes half of it, makes that durable, and keeps the file open.
mkfifo "$W/go"
python3 -I -c '
import os, sys
f = open(sys.argv[1], "r+b"); f.truncate(0); f.write(b"part one"); f.flush(); os.fsync(f.fileno())
print("ready", flush=True)
open(sys.argv[2]).read()
f.write(b" and two"); f.close()' "$MNT/docs/readme.txt" "$W/go" >"$W/writer.out" &
WRITER=$!
for _ in $(seq 1 50); do grep -q ready "$W/writer.out" && break; sleep 0.2; done
sleep 33
"$LT" changes --automatic >"$W/auto.out"
grep -q "readme.txt.*still has it open" "$W/auto.out" || fail "half a file is not left out: $(tail -5 "$W/auto.out")"
upload_automatically
"$LT" changes --automatic >"$W/auto.out"
grep -q "readme.txt" "$W/auto.out" || fail "half a file was uploaded"
echo go >"$W/go"
wait "$WRITER"
WRITER=""
printf 'part one and two' >"$W/readme.expected"
for _ in $(seq 1 45); do
    "$LT" changes --automatic >"$W/auto.out"
    grep -q "leaves these out" "$W/auto.out" || break
    sleep 1
done
upload_automatically
"$LT" changes --automatic >"$W/auto.out"
if grep -q "readme.txt" "$W/auto.out"; then fail "the finished file was not uploaded"; fi
echo "ok: half a file is not uploaded, and the finished one is"

step "A folder that was deleted here and got a new file in the vault"
# macOS removes its hidden `._` helper files together with their file. A plain `rm -r` then says that
# they are not there and fails, as on every disk that has them.
delete_folder() {
    rm -rf "$1"
    [ ! -e "$1" ] || fail "$1 is still there after it was deleted"
}
mkdir -p "$MNT/inbox/sub"
echo "old" >"$MNT/inbox/a.txt"
echo "old" >"$MNT/inbox/sub/b.txt"
"$LT" commit -y | tail -1
delete_folder "$MNT/inbox"
unmount_it
echo "completely new" >"$W/later.txt"
"$LT" put "$W/later.txt" --to /inbox/sub -y >/dev/null
mount_it
same "$MNT/inbox/sub/later.txt" "$W/later.txt"
upload_automatically
same "$MNT/inbox/sub/later.txt" "$W/later.txt"
[ ! -e "$MNT/inbox/a.txt" ] && [ ! -e "$MNT/inbox/sub/b.txt" ] || fail "a deleted file came back"
delete_folder "$MNT/inbox"
upload_automatically
echo "ok: only what was deleted here is deleted"

step "Unmount"
unmount_it

step "Read back from the vault and verify"
[ "$("$LT" ls / | tr '\n' ' ')" = "bundle.zip docs/ new/ " ] || fail "vault root: $("$LT" ls / | tr '\n' ' ')"
"$LT" get /new "$W/out/new" >/dev/null
"$LT" get /docs "$W/out/docs" >/dev/null
same "$W/out/new/new.bin" "$W/new.bin"
same "$W/out/new/pic-moved.raw" "$SRC/photos/pic.raw"
[ "$(xattr -px "$TAG" "$W/out/new/new.bin" 2>/dev/null | tr -d ' \n' | tr A-F a-f)" = "$TAGHEX" ] ||
    fail "the Finder tag did not come back"
echo "ok: the Finder tag was saved in the vault and came back"
same "$W/out/docs/readme.txt" "$W/readme.expected"
[ ! -e "$W/out/docs/sub/numbers.txt" ] || fail "deleted file came back"
"$LT" verify --full | tail -1

printf '\nPASS: mount, read, edit, commit, unmount and verify all worked.\n'
