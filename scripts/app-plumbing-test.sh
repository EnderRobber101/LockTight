#!/bin/bash
# Tests the plumbing the Mac app uses, with the real `locktight` binary and a real (hidden)
# mount of a throwaway vault: secrets over stdin, JSON output, the quick-unlock (Touch ID) key,
# the app-mode mount that locks when its stdin closes, and the control-socket jobs (upload,
# check with pause and continue, repair preview, commit). Never reads through the mount, so it
# needs no Network Volumes permission. Touches nothing outside a temporary folder.
#
#   scripts/app-plumbing-test.sh
set -uo pipefail
exec </dev/null

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LT="${LT:-$ROOT/target/release/locktight}"
[ -x "$LT" ] || (cd "$ROOT" && cargo build --release -p locktight-cli)
W="$(mktemp -d -t locktight-app)"
W="$(cd "$W" && pwd -P)"
export LOCKTIGHT_HOME="$W/home"
unset LOCKTIGHT_PASSPHRASE LOCKTIGHT_NEW_PASSPHRASE LOCKTIGHT_RECOVERY_WORDS LOCKTIGHT_QUICK_KEY
PW="App-Plumbing-Passphrase!"
MNT="$W/mnt"
MPID=""
PASS=0
FAIL=0

cleanup() {
    exec 3>&- 2>/dev/null
    if [ -n "$MPID" ] && kill -0 "$MPID" 2>/dev/null; then
        kill "$MPID" 2>/dev/null
        sleep 2
    fi
    # Whatever a failed check left mounted in this test's own folder, and nothing else.
    local real m
    real=$(cd "$W" 2>/dev/null && pwd -P) || return 0
    mount | sed -n 's/^.* on \(.*\) (.*$/\1/p' | while IFS= read -r m; do
        case "$m" in "$W"/* | "$real"/*) diskutil unmount force "$m" >/dev/null 2>&1 ;; esac
    done
    rm -rf "$W"
}
trap cleanup EXIT

ok() { PASS=$((PASS + 1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  \033[31m✗\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '      %s\n' "$2"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
section() { printf '\n\033[1m━━ %s\033[0m\n' "$*"; }
# Run the CLI with secrets on stdin: lt_s "NAME=value…" args…
lt_s() { local sec="$1"; shift; printf '%b\n\n' "$sec" | "$LT" --stdin-secrets "$@"; }
# One control-socket request (JSON in, JSON out).
ctl() {
    python3 -I - "$SOCK" "$1" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
buf = b""
while not buf.endswith(b"\n"):
    c = s.recv(65536)
    if not c: break
    buf += c
print(buf.decode().strip())
EOF
}
jget() { python3 -I -c 'import json,sys
try:
    d=json.load(sys.stdin)
    for k in sys.argv[1].split("."):
        d = d[int(k)] if isinstance(d, list) else (d.get(k) if d is not None else None)
    print(json.dumps(d) if isinstance(d,(dict,list)) else d)
except Exception as e:
    print("ERR")' "$1"; }
# Wait until the vault's process has ended, for the next one that uses its folder. That can take long while
# another suite has a dead network volume and this shell may not use `umount`: macOS's disk service hangs then.
ended() { for _ in $(seq 1 240); do kill -0 "$MPID" 2>/dev/null || break; sleep 0.25; done; MPID=""; }
# opened EVENTS ERRORS: wait until the vault is open. If it does not open, say why.
opened() {
    for _ in $(seq 1 240); do
        grep -q '"mounted"' "$1" 2>/dev/null && return
        kill -0 "$MPID" 2>/dev/null || break
        sleep 0.25
    done
    printf '      the vault did not open: %s\n' "$(cat "$1" "$2" 2>/dev/null | tr '\n' ' ' | cut -c1-400)" >&2
}
# gone SECONDS WHAT: the volume is gone, after a lock that took this long. LockTight waits at most 12 s for macOS, then its
# process ends all the same, and the next unlock removes the volume. That is checked if it comes to that (see `ended`).
gone() {
    if [ "$1" -ge 12 ] && mount | grep -q " on $MNT "; then
        second "$MNT"
        check "$2 (macOS did not let go of it, and the next unlock removed it)" bash -c "! mount | grep -q ' on $MNT '"
    else
        check "$2" bash -c "! mount | grep -q ' on $MNT '"
    fi
}
# Wait until the running job (if any) is done; prints the final status.
wait_job() {
    local st
    for _ in $(seq 1 120); do
        st=$(ctl '{"cmd":"status"}')
        case "$(echo "$st" | jget data.job)" in
            None) echo "$st"; return 0 ;;
            ERR) echo "$st"; return 1 ;;
        esac
        sleep 0.5
    done
    echo "$st"
    return 1
}

section "Secrets over stdin and JSON output"
mkdir -p "$W/src/docs" "$W/src/more"
echo "hello" >"$W/src/docs/a.txt"
head -c 2500000 /dev/urandom >"$W/src/docs/b.bin"
seq 1 50000 >"$W/src/more/c.txt"
INIT=$(lt_s "PASSPHRASE=$PW" --json init --backend "local:$W/drive" --blob-size 1MiB --kdf-memory-mib 8 --parity 4+2 2>"$W/init.err")
check "init --json works with the passphrase on stdin" [ -n "$(echo "$INIT" | jget vault_id)" ]
WORDS=$(echo "$INIT" | jget words)
check "it returns the 24 recovery words to the caller" [ "$(echo "$WORDS" | wc -w | tr -d ' ')" = 24 ]
check "no recovery word is written to any file on this Mac" bash -c "! grep -rqF '$WORDS' '$W/home'"
check "the passphrase is not in any file either" bash -c "! grep -rqF '$PW' '$W/home'"
VJ=$("$LT" --json vaults)
check "vaults --json lists the vault, not mounted, no quick unlock" \
    [ "$(echo "$VJ" | jget vaults.0.quick_unlock)" = False ] && [ "$(echo "$VJ" | jget vaults.0.mounted)" = None ]
check "drive status --json answers without Drive set up" [ "$(LOCKTIGHT_HOME="$W/home" "$LT" --json drive status | jget configured)" != "" ]
check "vaults --json says that the vault's setup is not finished" [ "$(echo "$VJ" | jget vaults.0.kit)" = unfinished ]
lt_s "PASSPHRASE=$PW" put "$W/src/docs" -y >/dev/null 2>"$W/err"
check "before that, files are refused with exit code 5" [ $? -eq 5 ]
check "and Finder does not get a folder either" bash -c "printf 'PASSPHRASE=%s\n\n' '$PW' | '$LT' --stdin-secrets mount --app --at '$W/none' --nobrowse >/dev/null 2>&1; [ \$? -eq 5 ]"
NEW=$(lt_s "PASSPHRASE=$PW" --json kit new 2>/dev/null | jget words)
check "after a restart there are new words" [ -n "$NEW" -a "$NEW" != "$WORDS" ]
LOST=$WORDS WORDS=$NEW
check "the new words are not written to any file either" bash -c "! grep -rqF '$WORDS' '$W/home'"
K=$(lt_s "PASSPHRASE=$PW\nRECOVERY_WORDS=$WORDS" --json kit confirm 2>/dev/null)
check "kit confirm takes the 24 words" [ "$(echo "$K" | jget confirmed)" = True ]
check "and says that the lost ones stopped working" [ "$(echo "$K" | jget earlier_words)" = stopped ]
check "and the vault is marked as ready" [ "$("$LT" --json vaults | jget vaults.0.kit)" = confirmed ]
LOCKTIGHT_HOME="$W/home-lost" lt_s "NEW_PASSPHRASE=$PW\nRECOVERY_WORDS=$LOST" recover --backend "local:$W/drive" >/dev/null 2>&1
check "the lost words open nothing any more" [ $? -ne 0 ]
lt_s "PASSPHRASE=$PW" put "$W/src/docs" -y >/dev/null 2>&1
check "a write with the passphrase on stdin works" [ $? -eq 0 ]
lt_s "PASSPHRASE=wrong passphrase" ls / >/dev/null 2>"$W/err"
check "a wrong passphrase on stdin is refused" grep -q "wrong passphrase" "$W/err"

section "Quick unlock (the key the app keeps behind Touch ID)"
lt_s "PASSPHRASE=nope nope nope" --json quick-unlock enable >/dev/null 2>&1
check "enabling needs the right passphrase" [ $? -ne 0 ]
QK=$(lt_s "PASSPHRASE=$PW" --json quick-unlock enable | jget quick_key)
check "enable returns a 256-bit key" [ "${#QK}" = 64 ]
check "the key is not stored on this Mac" bash -c "! grep -rqF '$QK' '$W/home'"
check "status says on" [ "$("$LT" --json quick-unlock status | jget enabled)" = True ]
check "the key unlocks the vault without the passphrase" bash -c "printf 'QUICK_KEY=$QK\n\n' | '$LT' --stdin-secrets ls / | grep -q docs"
BADK=$(printf '%064d' 7)
lt_s "QUICK_KEY=$BADK" ls / >/dev/null 2>"$W/err"
check "a wrong key is refused" grep -q "wrong passphrase" "$W/err"
lt_s "PASSPHRASE=$PW\nNEW_PASSPHRASE=$PW and more" passwd --kdf-memory-mib 8 >/dev/null 2>&1
check "after a passphrase change the key still works" bash -c "printf 'QUICK_KEY=$QK\n\n' | '$LT' --stdin-secrets ls / | grep -q docs"
lt_s "PASSPHRASE=$PW and more\nNEW_PASSPHRASE=$PW" passwd --kdf-memory-mib 8 >/dev/null 2>&1
"$LT" quick-unlock disable >/dev/null
lt_s "QUICK_KEY=$QK" ls / >/dev/null 2>&1
check "after disable the key no longer works" [ $? -ne 0 ]
check "the passphrase still does" bash -c "printf 'PASSPHRASE=$PW\n\n' | '$LT' --stdin-secrets ls / | grep -q docs"
QK=$(lt_s "PASSPHRASE=$PW" --json quick-unlock enable | jget quick_key)

lt_s "PASSPHRASE=$PW" rm /docs/a.txt /docs/b.bin -y >/dev/null 2>&1

section "App-mode mount (hidden from Finder) unlocked with the quick key"
mkfifo "$W/in"
"$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse <"$W/in" >"$W/events" 2>"$W/mount.err" &
MPID=$!
exec 3>"$W/in"
printf 'QUICK_KEY=%s\n\n' "$QK" >&3
opened "$W/events" "$W/mount.err"
check "it reports a mounted event as JSON" grep -q '"event":"mounted"' "$W/events"
SOCK=$(head -1 "$W/events" | jget socket)
check "the macOS mount table shows it" bash -c "mount | grep -q ' on $MNT '"
ST=$(ctl '{"cmd":"status"}')
check "status over the socket: no job running" [ "$(echo "$ST" | jget data.job)" = None ]
check "vaults --json now shows it mounted" [ "$("$LT" --json vaults | jget vaults.0.mounted.pid)" = "$MPID" ]
lt_s "PASSPHRASE=$PW" put "$W/src/more" -y >/dev/null 2>"$W/err"
check "the CLI refuses a direct write while the app's mount holds the vault" [ $? -ne 0 ]

section "Upload from this Mac through the mount (the app's drop zone)"
P=$(ctl "{\"cmd\":\"upload_plan\",\"paths\":[\"$W/src/more\"],\"dest\":\"/\"}")
check "upload_plan returns the Pre-Flight Diff" bash -c "echo '$P' | grep -q 'c.txt'"
TOK=$(echo "$P" | jget data.token)
R=$(ctl '{"cmd":"upload","token":12345}')
check "a wrong token is refused" [ "$(echo "$R" | jget ok)" = False ]
R=$(ctl "{\"cmd\":\"upload\",\"token\":$TOK}")
check "the right token starts the upload in the background" [ "$(echo "$R" | jget data.started)" = True ]
ST=$(wait_job)
check "the upload finishes and reports 1 file" [ "$(echo "$ST" | jget data.last_job.ok)" = True ] && [ "$(echo "$ST" | jget data.last_job.data.files)" = 1 ]
R=$(ctl "{\"cmd\":\"upload\",\"token\":$TOK}")
check "the same preview cannot run twice" [ "$(echo "$R" | jget ok)" = False ]
# Two previews that look the same: one name, one size, the same number of files.
mkdir -p "$W/src/two/A" "$W/src/two/B"
echo "contents A" >"$W/src/two/A/same.txt"
echo "contents B" >"$W/src/two/B/same.txt"
plan_of() { ctl "{\"cmd\":\"upload_plan\",\"paths\":[\"$W/src/two/$1/same.txt\"],\"dest\":\"/\"}" | jget data.token; }
TA=$(plan_of A)
TB=$(plan_of B)
check "two previews never have the same token" [ -n "$TA" -a "$TA" != "$TB" ]
V0=$(ctl '{"cmd":"status"}' | jget data.vault_version)
N0=$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')
R=$(ctl "{\"cmd\":\"upload\",\"token\":$TA}")
check "the older one cannot be approved any more" [ "$(echo "$R" | jget ok)" = False ]
check "and it uploads nothing" [ "$(ctl '{"cmd":"status"}' | jget data.vault_version)" = "$V0" -a "$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')" = "$N0" ]
ctl "{\"cmd\":\"upload\",\"token\":$TB}" >/dev/null
check "the newer one uploads" [ "$(wait_job | jget data.last_job.ok)" = True ]

section "Pause, continue and stop an upload (the app's buttons)"
mkdir -p "$W/src/big"
head -c 160000000 /dev/urandom >"$W/src/big/big.bin"
# Each run starts the upload and presses the buttons from one process, on one status loop, so
# the timing does not depend on how fast this script starts programs.
drive_upload() {
    python3 -I - "$SOCK" "$W/src/big" "$1" <<'EOF'
import json, socket, sys, time
def ctl(o):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
    s.sendall(json.dumps(o).encode() + b"\n")
    buf = b""
    while not buf.endswith(b"\n"):
        c = s.recv(65536)
        if not c: break
        buf += c
    return json.loads(buf)
def job(): return ctl({"cmd": "status"})["data"]["job"]
def until(f, secs=30):
    t = time.time()
    while time.time() - t < secs:
        j = job()
        if f(j): return j
        time.sleep(0.01)
    sys.exit("timed out")
out = {}
t = ctl({"cmd": "upload_plan", "paths": [sys.argv[2]], "dest": "/"})["data"]["token"]
ctl({"cmd": "upload", "token": t})
j = until(lambda j: j is None or (j["can_pause"] and j["bytes_uploaded"] > 2_000_000))
out["could_pause"] = bool(j and j["can_pause"])
out["pause_ok"] = ctl({"cmd": "upload_pause"})["ok"]
a = until(lambda j: j is None or j["paused"])
time.sleep(1)
b = job()
out["held"] = bool(a and b and b["paused"] and a["bytes_uploaded"] == b["bytes_uploaded"])
out["sent_when_paused"] = b["bytes_uploaded"] if b else None
out["lock_refused"] = not ctl({"cmd": "unmount"})["ok"]
out["next_ok"] = ctl({"cmd": sys.argv[3]})["ok"]
until(lambda j: j is None)
d = ctl({"cmd": "status"})["data"]
out["last"] = {k: d["last_job"].get(k) for k in ("kind", "ok", "stopped", "message")}
out["late_ok"] = ctl({"cmd": "upload_pause"})["ok"]
print(json.dumps(out))
EOF
}
V0=$(ctl '{"cmd":"status"}' | jget data.vault_version)
N0=$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')
R=$(drive_upload upload_stop)
check "a running upload can be paused" [ "$(echo "$R" | jget could_pause)" = True ] && [ "$(echo "$R" | jget pause_ok)" = True ]
check "while paused, nothing is sent" [ "$(echo "$R" | jget held)" = True ]
check "a paused upload keeps the vault unlocked" [ "$(echo "$R" | jget lock_refused)" = True ]
check "stopping it is reported as stopped, not as a failure" [ "$(echo "$R" | jget last.stopped)" = True ]
check "the vault did not change" [ "$(ctl '{"cmd":"status"}' | jget data.vault_version)" = "$V0" ]
check "and nothing it sent is left on Drive" [ "$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')" = "$N0" ]
R=$(drive_upload upload_resume)
check "a paused upload continues and finishes" [ "$(echo "$R" | jget held)" = True ] && [ "$(echo "$R" | jget last.ok)" = True ]
check "with no upload running, pausing is refused" [ "$(echo "$R" | jget late_ok)" = False ]

section "Full Check through the mount: notice, pause and continue"
for i in 1 2 3 4 5 6; do head -c 1500000 /dev/urandom >"$W/src/more/r$i.bin"; done
P=$(ctl "{\"cmd\":\"upload_plan\",\"paths\":[\"$W/src/more\"],\"dest\":\"/\"}")
ctl "{\"cmd\":\"upload\",\"token\":$(echo "$P" | jget data.token)}" >/dev/null
wait_job >/dev/null
N=$(ctl '{"cmd":"check_plan"}')
check "check_plan gives the data-use notice" bash -c "echo '$N' | grep -q 'This check downloads about'"
ctl '{"cmd":"check_start","max_rate":2000000}' >/dev/null
sleep 1.2
R=$(ctl '{"cmd":"check_pause"}')
check "a running check can be paused" [ "$(echo "$R" | jget data.pausing)" = True ]
ST=$(wait_job)
check "it stops as paused, not finished" [ "$(echo "$ST" | jget data.last_job.data.finished)" = False ]
N=$(ctl '{"cmd":"check_plan"}')
check "the next notice says it continues" [ "$(echo "$N" | jget data.resuming)" = True ]
ctl '{"cmd":"check_start"}' >/dev/null
ST=$(wait_job)
check "continuing finishes it, clean" [ "$(echo "$ST" | jget data.last_job.data.finished)" = True ] && [ "$(echo "$ST" | jget data.last_job.data.clean)" = True ]
R=$(ctl '{"cmd":"repair_plan"}')
check "repair_plan on a healthy vault: nothing to do" [ "$(echo "$R" | jget data.empty)" = True ]

section "Recently Deleted, Clean Up, What Google Sees, parity and passphrase through the mount"
D=$(ctl '{"cmd":"deleted"}')
check "deleted lists the two deleted files, newest first" \
    [ "$(echo "$D" | jget data.items | python3 -I -c 'import json,sys; print(sorted(i["path"] for i in json.load(sys.stdin)))')" = "['/docs/a.txt', '/docs/b.bin']" ]
# As the app does it: the row's own identity.
ROW=$(echo "$D" | python3 -I -c 'import json,sys
i = next(i for i in json.load(sys.stdin)["data"]["items"] if i["path"] == "/docs/a.txt")
print(json.dumps({"cmd": "restore", "path": i["path"], "uid": i["uid"], "deleted_at": i["deleted_at"]}))')
R=$(ctl "$ROW")
check "restore brings one back" [ "$(echo "$R" | jget data.restored)" = /docs/a.txt ]
check "but not a second time" [ "$(ctl "$ROW" | jget ok)" = False ]
check "and it leaves the list" [ "$(ctl '{"cmd":"deleted"}' | jget data.items.0.path)" = /docs/b.bin ]
P=$(ctl '{"cmd":"cleanup_plan","repack":true}')
check "cleanup_plan previews removing the deleted file for good" \
    [ "$(echo "$P" | jget data.empty)" = False ] && [ "$(echo "$P" | jget data.purge_items)" = 1 ]
check "and counts strays and other files it leaves alone" \
    [ "$(echo "$P" | jget data.strays)" = 0 ] && [ "$(echo "$P" | jget data.foreign)" = 0 ]
W0=$(ctl '{"cmd":"storage"}' | jget data.wasted_bytes)
ctl '{"cmd":"cleanup","token":12345,"repack":true}' >/dev/null
ST=$(wait_job)
check "a wrong token is refused" [ "$(echo "$ST" | jget data.last_job.ok)" = False ]
ctl "{\"cmd\":\"cleanup\",\"token\":$(echo "$P" | jget data.token),\"repack\":true}" >/dev/null
ST=$(wait_job)
check "Clean Up runs as a job and succeeds" [ "$(echo "$ST" | jget data.last_job.kind)" = cleanup ] && [ "$(echo "$ST" | jget data.last_job.ok)" = True ]
check "nothing is left to restore" [ "$(ctl '{"cmd":"deleted"}' | jget data.items)" = "[]" ]
S=$(ctl '{"cmd":"storage"}')
check "storage counts no deleted files afterwards" [ "$(echo "$S" | jget data.deleted_files)" = 0 ]
check "and no more wasted space than before" [ "$(echo "$S" | jget data.wasted_bytes)" -le "$W0" ]
I=$(ctl '{"cmd":"inspect"}')
check "inspect lists every file Google sees, each one decoded" \
    [ "$(echo "$I" | python3 -I -c 'import json,sys,re; d=json.load(sys.stdin)["data"]["items"]; print(len(d)>3 and all(i["what"] and re.fullmatch(r"[0-9a-f-]{36}", i["name"]) for i in d))')" = True ]
check "inspect says what each file is responsible for" \
    [ "$(echo "$I" | python3 -I -c 'import json,sys; d=json.load(sys.stdin)["data"]["items"]; print(all(i["kind"] and i["role"] for i in d) and any(i["kind"] in ("blob","tail") and i["files"] for i in d) and all(i["protects"] for i in d if i["kind"]=="parity"))')" = True ]
LOCKTIGHT_HOME="$W/home2" lt_s "PASSPHRASE=Second-Vault-Pass9!" --json init --backend "local:$W/drive" --blob-size 1MiB --kdf-memory-mib 8 --parity 4+2 >/dev/null 2>&1
I=$(ctl '{"cmd":"inspect"}')
check "with a second vault in the folder, its files are labeled, not null" \
    [ "$(echo "$I" | python3 -I -c 'import json,sys; d=json.load(sys.stdin)["data"]["items"]; o=[i for i in d if not i["ours"]]; print(len(o)>0 and all(isinstance(i["what"],str) for i in d) and all(i["ours"] for i in d if i["what"]!="not this vault'"'"'s"))')" = True ]
check "parity shows 4+2" [ "$(ctl '{"cmd":"parity"}' | jget data.m)" = 2 ]
check "parity can be changed to 4+1" [ "$(ctl '{"cmd":"parity","set":"4+1"}' | jget data.m)" = 1 ]
check "and back to 4+2" [ "$(ctl '{"cmd":"parity","set":"4+2"}' | jget data.m)" = 2 ]
check "a bad parity value is refused" [ "$(ctl '{"cmd":"parity","set":"4+9"}' | jget ok)" = False ]
check "passwd refuses a wrong current passphrase" [ "$(ctl '{"cmd":"passwd","current":"wrong","new":"Another-Pass-3!"}' | jget ok)" = False ]
J=$(printf '{"cmd":"passwd","current":"%s","new":"weakpass"}' "$PW")
check "passwd refuses a new one that breaks the rule" [ "$(ctl "$J" | jget ok)" = False ]
J=$(printf '{"cmd":"passwd","current":"%s","new":"Another-Pass-3!"}' "$PW")
check "passwd changes it" [ "$(ctl "$J" | jget data.changed)" = True ]
J=$(printf '{"cmd":"passwd","current":"Another-Pass-3!","new":"%s"}' "$PW")
check "the new passphrase unlocks (checked by changing it back)" [ "$(ctl "$J" | jget data.changed)" = True ]

section "Two vaults, one folder in Finder"
OTHER="$W/home4"
LOCKTIGHT_HOME="$OTHER" lt_s "PASSPHRASE=$PW" --json init --backend "local:$W/drive4" --blob-size 1MiB \
    --kdf-memory-mib 8 --save-kit "$W/kit4.txt" >/dev/null 2>&1
second() { LOCKTIGHT_HOME="$OTHER" lt_s "PASSPHRASE=$PW" mount --app --at "$1" --nobrowse >/dev/null 2>"$W/second.err"; }
second "$MNT"
check "a second vault cannot be opened at the same folder" grep -q "another vault is open at" "$W/second.err"
second "$W/MNT"
check "nor with the folder's name spelled another way" grep -q "another vault is open at" "$W/second.err"
check "the first vault is still open and answers" [ "$(ctl '{"cmd":"status"}' | jget ok)" = True ]
check "and still in the mount table" bash -c "mount | grep -q ' on $MNT '"

section "Locking"
ctl '{"cmd":"check_start","max_rate":500000,"restart":true}' >/dev/null
sleep 0.5
R=$(ctl '{"cmd":"unmount"}')
check "locking is refused while a job runs (no cut-off uploads or checks)" [ "$(echo "$R" | jget ok)" = False ]
ctl '{"cmd":"check_pause"}' >/dev/null
wait_job >/dev/null
exec 3>&-
for _ in $(seq 1 40); do kill -0 "$MPID" 2>/dev/null || break; sleep 0.5; done
check "closing the app's pipe locks: the mount process exits" bash -c "! kill -0 $MPID 2>/dev/null"
check "and the volume is unmounted" bash -c "! mount | grep -q ' on $MNT '"
check "the last event says why" grep -q '"reason":"app closed"' "$W/events"
MPID=""
check "the vault still verifies fully" bash -c "printf 'QUICK_KEY=$QK\n\n' | '$LT' --stdin-secrets verify --full | grep -q '^OK'"
lt_s "QUICK_KEY=$QK" get /same.txt "$W/same.txt" >/dev/null 2>&1
check "and has the file that was approved, not the one before it" cmp -s "$W/same.txt" "$W/src/two/B/same.txt"

section "A vault whose recovery words nobody has shown on this Mac"
rm "$OTHER"/vaults/*/state.json
check "vaults --json says that this is not known" [ "$(LOCKTIGHT_HOME="$OTHER" "$LT" --json vaults | jget vaults.0.kit)" = unknown ]
mkfifo "$W/in4"
LOCKTIGHT_HOME="$OTHER" "$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse <"$W/in4" >"$W/events4" 2>"$W/err4" &
MPID=$!
exec 3>"$W/in4"
printf 'PASSPHRASE=%s\n\n' "$PW" >&3
opened "$W/events4" "$W/err4"
SOCK=$(head -1 "$W/events4" | jget socket)
check "it opens, so that its files can be read" [ "$(ctl '{"cmd":"status"}' | jget data.kit)" = unknown ]
upload_a() {
    ctl "{\"cmd\":\"upload\",\"token\":$(plan_of A)}" >/dev/null
    wait_job | jget data.last_job.ok
}
N0=$(ls "$W/drive4/LockTight" | wc -l | tr -d ' ')
check "but it takes no files" [ "$(upload_a)" = False -a "$(ls "$W/drive4/LockTight" | wc -l | tr -d ' ')" = "$N0" ]
K4=$(sed -nE 's/^ +[0-9].*/&/p' "$W/kit4.txt" | python3 -I -c 'import re, sys
print(" ".join(w for _, w in sorted((int(n), w) for n, w in re.findall(r"(\d+)\. ([a-z]+)", sys.stdin.read()))))')
J=$(printf '{"cmd":"confirm_kit","words":"%s"}' "$WORDS")
check "words of another vault do not change that" [ "$(ctl "$J" | jget ok)" = False ]
R=$(ctl '{"cmd":"new_kit"}')
check "new words can be asked for" [ "$(echo "$R" | jget data.words | wc -w | tr -d ' ')" = 24 ]
check "and it still takes no files" [ "$(upload_a)" = False ]
J=$(printf '{"cmd":"confirm_kit","words":"%s"}' "$K4")
check "the right words do, also the earlier ones" [ "$(ctl "$J" | jget data.confirmed)" = True ]
check "the status says so" [ "$(ctl '{"cmd":"status"}' | jget data.kit)" = confirmed ]
check "then it takes files" [ "$(upload_a)" = True ]
exec 3>&-
ended
LOCKTIGHT_HOME="$W/home5" lt_s "NEW_PASSPHRASE=$PW\nRECOVERY_WORDS=$K4" recover --backend "local:$W/drive4" --kdf-memory-mib 8 >/dev/null 2>&1
LOCKTIGHT_HOME="$W/home5" lt_s "PASSPHRASE=$PW" get /same.txt "$W/same5.txt" >/dev/null 2>&1
check "and another Mac gets them back with these words" cmp -s "$W/same5.txt" "$W/src/two/A/same.txt"

section "Locking at once, as when the Mac goes to sleep, while a job runs"
# lock_now JOB: opens the vault, starts JOB, locks at once, and prints how long its process lived.
lock_now() {
    rm -f "$W/in6"; mkfifo "$W/in6"
    "$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse <"$W/in6" >"$W/events6" 2>"$W/err6" &
    MPID=$!
    exec 3>"$W/in6"
    printf 'QUICK_KEY=%s\n\n' "$QK" >&3
    opened "$W/events6" "$W/err6"
    SOCK=$(head -1 "$W/events6" | jget socket)
    if [ "$1" = check ]; then
        ctl '{"cmd":"check_start","max_rate":200000,"restart":true}' >/dev/null
    else
        head -c 160000000 /dev/urandom >"$W/src/big/big.bin"
        TOK=$(ctl "{\"cmd\":\"upload_plan\",\"paths\":[\"$W/src/big\"],\"dest\":\"/\"}" | jget data.token)
        ctl "{\"cmd\":\"upload\",\"token\":$TOK}" >/dev/null
    fi
    sleep 0.3
    BUSY=$(ctl '{"cmd":"status"}' | jget data.job.kind)
    REFUSED=$(ctl '{"cmd":"unmount"}' | jget ok)
    python3 -I - "$SOCK" "$MPID" <<'EOF'
import os, socket, subprocess, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
t = time.time()
s.sendall(b'{"cmd":"unmount","now":true}\n')
def alive():
    st = subprocess.run(["ps", "-o", "stat=", "-p", sys.argv[2]], capture_output=True, text=True).stdout.strip()
    return st and not st.startswith("Z")
while alive() and time.time() - t < 30: time.sleep(0.1)
print(f"{time.time() - t:.0f}")
EOF
    exec 3>&-
    wait "$MPID" 2>/dev/null
    MPID=""
}
for JOB in check upload; do
    N0=$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')
    lock_now $JOB >"$W/took"
    T=$(cat "$W/took")
    check "a running $JOB: an ordinary lock is refused" [ "$BUSY" = $JOB -a "$REFUSED" = False ]
    check "a lock at once ends the vault's process ($T s, limit 14)" [ "$T" -le 14 ]
    gone "$T" "and the volume is gone"
done
if [ "$T" -ge 10 ]; then
    # On a very busy Mac the 10 seconds were over first. Then the process ends anyway, and Clean Up has the rest.
    printf "QUICK_KEY=$QK\n\n" | "$LT" --stdin-secrets gc -y >/dev/null 2>&1
    check "Clean Up removes what the cut-off upload left on Drive" [ "$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')" -le "$N0" ]
else
    check "the upload that was cut off left nothing on Drive" [ "$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')" = "$N0" ]
fi
check "and the vault verifies" bash -c "printf 'QUICK_KEY=$QK\n\n' | '$LT' --stdin-secrets verify --full | grep -q '^OK'"
if "$LT" help test-damage >/dev/null 2>&1; then
    # macOS can need many seconds to let go of the volume, for example while another network volume hangs.
    N0=$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')
    LOCKTIGHT_TEST_UNMOUNT_MS=4000 lock_now upload >"$W/took"
    T=$(cat "$W/took")
    check "with a volume that macOS holds for 4 s, a lock at once is in time too ($T s, limit 14)" [ "$T" -ge 4 -a "$T" -le 14 ]
    check "and the upload did not go on in that time: nothing of it is on Drive" [ "$(ls "$W/drive/LockTight" | wc -l | tr -d ' ')" = "$N0" ]
    # The last step of an upload publishes the new list of files. It cannot be stopped any more.
    lock_in_last_step() {
        rm -f "$W/in6"; mkfifo "$W/in6"
        LOCKTIGHT_TEST_LIST_MS=1500 "$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse <"$W/in6" >"$W/events6" 2>"$W/err6" &
        MPID=$!
        exec 3>"$W/in6"
        printf 'QUICK_KEY=%s\n\n' "$QK" >&3
        opened "$W/events6" "$W/err6"
        SOCK=$(head -1 "$W/events6" | jget socket)
        mkdir -p "$W/src/last"
        echo "$1" >"$W/src/last/$1.txt"
        TOK=$(ctl "{\"cmd\":\"upload_plan\",\"paths\":[\"$W/src/last/$1.txt\"],\"dest\":\"/\"}" | jget data.token)
        ctl "{\"cmd\":\"upload\",\"token\":$TOK}" >/dev/null
        for _ in $(seq 1 200); do
            case "$(ctl '{"cmd":"status"}' | jget data.job.phase)" in committing | "uploading catalog") break ;; esac
            sleep 0.05
        done
        STEP=$(ctl '{"cmd":"status"}' | jget data.job.can_pause)
        if [ "$2" = lock ]; then ctl '{"cmd":"unmount","now":true}' >/dev/null; fi
        exec 3>&-
        wait "$MPID" 2>/dev/null
        MPID=""
    }
    for HOW in lock quit; do
        lock_in_last_step "$HOW" "$HOW"
        check "$HOW while an upload is in its last step, which nothing can stop" [ "$STEP" = False ]
        printf "QUICK_KEY=$QK\n\n" | "$LT" --stdin-secrets status >"$W/st6" 2>&1
        check "the upload is finished first: the file is in the vault" bash -c "printf 'QUICK_KEY=$QK\n\n' | '$LT' --stdin-secrets ls / | grep -q '$HOW.txt'"
        check "and the next unlock does not ask about an unfinished upload" grep -qE "Catalog +v([0-9]+) \(uploaded v\1\)" "$W/st6"
    done
fi

section "A folder left behind by a crash"
mkfifo "$W/in2"
"$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse <"$W/in2" >"$W/events2" 2>"$W/err2" &
MPID=$!
exec 3>"$W/in2"
printf 'QUICK_KEY=%s\n\n' "$QK" >&3
opened "$W/events2" "$W/err2"
kill -9 "$MPID"
wait "$MPID" 2>/dev/null
check "the crashed process leaves its volume behind" bash -c "mount | grep -q ' on $MNT '"
second "$MNT" # opens, and locks at once, because its stdin ends
check "another vault may then use the folder" [ ! -s "$W/second.err" ]
check "and leaves it empty" bash -c "! mount | grep -q ' on $MNT '"
exec 3>&-
MPID=""

section "The app is gone without a word"
rm -f "$W/in6"; mkfifo "$W/in6"
(
    "$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse <"$W/in6" 2>"$W/err6"
    echo $? >"$W/exit6"
) | head -1 >"$W/events6" & # head reads one line, and then nobody listens any more
exec 3>"$W/in6"
printf 'QUICK_KEY=%s\n\n' "$QK" >&3
for _ in $(seq 1 60); do grep -q '"mounted"' "$W/events6" 2>/dev/null && break; sleep 0.25; done
check "the vault is open" bash -c "mount | grep -q ' on $MNT '"
T0=$SECONDS
exec 3>&-
for _ in $(seq 1 240); do [ -s "$W/exit6" ] && break; sleep 0.25; done
T=$((SECONDS - T0))
check "its process closes the vault in the usual way" [ "$(cat "$W/exit6")" = 0 ]
check "without an error" [ ! -s "$W/err6" ]
gone "$T" "and the volume is gone"

section "An error inside LockTight ends the vault's process"
if "$LT" help test-damage >/dev/null 2>&1; then
    mkdir -p "$W/src/inside"
    head -c 3000000 /dev/urandom >"$W/src/inside/new.bin"
    # open_failing: opens the vault with a process that fails when it uploads and $W/fail is there.
    open_failing() {
        rm -f "$W/in7"; mkfifo "$W/in7"
        LOCKTIGHT_TEST_FAIL_INSIDE="$W/fail" "$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse \
            <"$W/in7" >"$W/events7" 2>"$W/err7" &
        MPID=$!
        exec 3>"$W/in7"
        printf 'QUICK_KEY=%s\n\n' "$QK" >&3
        opened "$W/events7" "$W/err7"
        SOCK=$(head -1 "$W/events7" | jget socket)
        TOK=$(ctl "{\"cmd\":\"upload_plan\",\"paths\":[\"$W/src/inside\"],\"dest\":\"/\"}" | jget data.token)
    }
    touch "$W/fail"
    open_failing
    T0=$SECONDS
    ctl "{\"cmd\":\"upload\",\"token\":$TOK}" >/dev/null
    for _ in $(seq 1 60); do kill -0 "$MPID" 2>/dev/null || break; sleep 0.25; done
    T=$((SECONDS - T0))
    check "it ends by itself, so nothing waits for it" bash -c "! kill -0 $MPID 2>/dev/null"
    kill "$MPID" 2>/dev/null
    wait "$MPID" 2>/dev/null
    check "with an error, so the app says that it was not asked to" [ $? -eq 1 ]
    check "it says what happened" grep -q "internal error" "$W/err7"
    gone "$T" "the volume is gone, so no program hangs"
    exec 3>&-
    rm "$W/fail"
    open_failing
    ctl "{\"cmd\":\"upload\",\"token\":$TOK}" >/dev/null
    check "opened again, the same upload works" [ "$(wait_job | jget data.last_job.ok)" = True ]
    exec 3>&-
    ended
    check "and the vault verifies" bash -c "printf 'QUICK_KEY=$QK\n\n' | '$LT' --stdin-secrets verify --full | grep -q '^OK'"
else
    printf '  (skipped: this needs a build with test tools)\n'
fi

section "Memory of an open vault (full-size blobs and the real 1 GiB passphrase step)"
# Whole MiB, as Activity Monitor counts it.
mem() { footprint -p "$MPID" 2>/dev/null | python3 -I -c 'import re,sys
m = re.search(r"Footprint: ([\d.]+) (\w+)", sys.stdin.read())
print(int(float(m[1]) * {"KB": 1 / 1024, "MB": 1, "GB": 1024}[m[2]]) if m else 99999)'; }
export LOCKTIGHT_HOME="$W/home3"
MNT="$W/mnt3"
mkdir -p "$W/src3" "$MNT"
head -c 300000000 /dev/urandom >"$W/src3/big.bin"
lt_s "PASSPHRASE=$PW" --json init --backend "local:$W/drive3" --save-kit "$W/kit3.txt" >/dev/null 2>&1
mkfifo "$W/in3"
"$LT" --stdin-secrets mount --app --at "$MNT" --nobrowse <"$W/in3" >"$W/events3" 2>"$W/err3" &
MPID=$!
exec 3>"$W/in3"
printf 'PASSPHRASE=%s\n\n' "$PW" >&3
opened "$W/events3" "$W/err3"
SOCK=$(head -1 "$W/events3" | jget socket)
sleep 1
M=$(mem)
check "unlocked and idle: $M MB (limit 25)" [ "$M" -le 25 ]
TOK=$(ctl "{\"cmd\":\"upload_plan\",\"paths\":[\"$W/src3\"],\"dest\":\"/\"}" | jget data.token)
ctl "{\"cmd\":\"upload\",\"token\":$TOK}" >/dev/null
check "a 300 MB upload succeeds" [ "$(wait_job | jget data.last_job.ok)" = True ]
sleep 1
M=$(mem)
check "and leaves it at $M MB (limit 100)" [ "$M" -le 100 ]
exec 3>&-
ended

printf '\n\033[1m━━ Result: %d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
