#!/bin/bash
# Tests what the app does after Google signs LockTight out (every 7 days while the Google Cloud
# app is in Testing): it notices, asks for a new sign-in, refuses another Google account, and
# then uploads what waited. Runs the app's own logic without a window.
#
# Google, the browser and the storage are stand-ins inside a temporary folder: nothing is sent
# to Google, no browser opens, and the Keychain is not used. Needs development builds:
#
#   cargo build --release -p locktight-cli --features test-tools && (cd app && swift build)
#   scripts/app-signin-test.sh
set -uo pipefail
exec </dev/null
cd "$(dirname "$0")/.."
LT="${LT:-$PWD/target/release/locktight}"
APP="$PWD/app/.build/debug/LockTight"
[ -x "$APP" ] || { echo "build the app first: (cd app && swift build)"; exit 2; }
"$LT" test-stage --help >/dev/null 2>&1 || {
    echo "build the test tools first: cargo build --release -p locktight-cli --features test-tools"
    exit 2
}

T=$(cd "$(mktemp -d -t locktight-signin)" && pwd -P)
SRV=""
cleanup() {
    [ -n "$SRV" ] && { kill "$SRV" && wait "$SRV"; } 2>/dev/null
    if mount | grep -q " on $T/mnt "; then diskutil unmount force "$T/mnt" >/dev/null 2>&1; fi
    chmod -R u+w "$T/drive" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
mkdir -p "$T/drive" "$T/bin" "$T/home/drive"
export LOCKTIGHT_HOME="$T/home" LOCKTIGHT_MOUNTPOINT="$T/mnt" LOCKTIGHT_NOBROWSE=1 LOCKTIGHT_NO_NOTIFICATIONS=1

echo "== Stand-ins for Google and the browser"
# The sign-in server takes any code, and gives a token that names the account. A token it did not
# give is refused the way Google refuses an expired one. Only "mine" holds the LockTight folder.
cat >"$T/google.py" <<'PYEOF'
import http.server, json, sys, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, status, body):
        b = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        q = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
        if q.get("grant_type") == "authorization_code":
            t = "token-" + q["code"]
            self.reply(200, {"access_token": t, "refresh_token": t, "expires_in": 3600, "token_type": "Bearer"})
        elif q.get("refresh_token", "").startswith("token-"):
            self.reply(200, {"access_token": q["refresh_token"], "expires_in": 3600, "token_type": "Bearer"})
        else:
            self.reply(400, {"error": "invalid_grant"})
    def do_GET(self):
        mine = self.headers.get("Authorization") == "Bearer token-mine"
        if self.headers.get("Authorization") == "Bearer token-apioff":
            return self.reply(403, {"error": {"code": 403, "errors": [{"reason": "accessNotConfigured"}]}})
        if self.path.startswith("/drive/v3/about"):
            self.reply(200, {"user": {"permissionId": "1" if mine else "2"}})
        elif self.path.startswith("/drive/v3/files/folder-1?") and mine:
            self.reply(200, {"id": "folder-1"})
        else:
            self.reply(404, {"error": {"code": 404, "message": "File not found"}})
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(s.server_port))
s.serve_forever()
PYEOF
python3 -I "$T/google.py" "$T/port" &
SRV=$!
for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
[ -s "$T/port" ] || { echo "FAIL: the stand-in for Google did not start"; exit 1; }
PORT=$(cat "$T/port")
export LOCKTIGHT_DRIVE_TOKEN_URL="http://127.0.0.1:$PORT/token" LOCKTIGHT_DRIVE_API_BASE="http://127.0.0.1:$PORT"
export LOCKTIGHT_TOKEN_FILE="$T/token" LOCKTIGHT_SELFTEST_ACCOUNT="$T/account" LOCKTIGHT_SELFTEST_STORAGE="$T/drive/LockTight"

# "open" instead of the browser: goes straight back to LockTight with the chosen account.
cat >"$T/bin/open" <<'PYEOF'
#!/usr/bin/python3 -I
import os, sys, urllib.parse, urllib.request
q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(sys.argv[1]).query))
back = q["redirect_uri"]
assert back.startswith("http://127.0.0.1:"), back
code = open(os.environ["LOCKTIGHT_SELFTEST_ACCOUNT"]).read()
if os.fork():
    os._exit(0)  # like the real one, return at once
urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
    back + "/?" + urllib.parse.urlencode({"code": code, "state": q["state"]}), timeout=20).read()
PYEOF
printf '#!/bin/sh\nPATH="%s:$PATH" exec "%s" "$@"\n' "$T/bin" "$LT" >"$T/bin/locktight"
chmod +x "$T/bin/open" "$T/bin/locktight"
export LOCKTIGHT_CLI="$T/bin/locktight"

echo "== Throwaway vault with a Finder change that waits"
printf 'NEW_PASSPHRASE=Selftest-Passphrase!\n\n' | "$LT" --stdin-secrets --json init \
    --backend "local:$T/drive" --blob-size 4MiB --kdf-memory-mib 8 --parity 4+1 --save-kit "$T/kit.txt" >/dev/null 2>"$T/log" \
    || { cat "$T/log"; exit 1; }
printf 'PASSPHRASE=Selftest-Passphrase!\n\n' | "$LT" --stdin-secrets test-stage waiting.bin --size 1MiB >"$T/log" 2>&1 \
    || { cat "$T/log"; exit 1; }
# This Mac uses Google Drive too: a second vault there, a folder it knows, an expired sign-in.
python3 -I - "$T/home" <<'PYEOF'
import json, sys
h = sys.argv[1]
c = json.load(open(h + "/config.json"))
c.pop("sum", None)  # its checksum
c["vaults"]["0" * 32] = {"backend": {"type": "drive"}, "created_at": 1}
json.dump(c, open(h + "/config.json", "w"))
json.dump({"client_id": "test.apps.googleusercontent.com", "client_secret": "test"}, open(h + "/drive/oauth_client.json", "w"))
json.dump({"app_root": "folder-1"}, open(h + "/drive/folder.json", "w"))
PYEOF
echo "expired" >"$T/token"

echo "== The locktight command after Google signed it out"
says() { # says WHAT STATUS TEXT ARGS...: run locktight and compare
    local what="$1" want="$2" text="$3" st
    shift 3
    "$LT" "$@" >"$T/log" 2>&1
    st=$?
    if [ "$st" = "$want" ] && grep -qF -- "$text" "$T/log"; then
        echo "ok: $what"
    else
        echo "FAIL: $what (status $st)"
        tail -3 "$T/log"
        exit 1
    fi
}
says "a refused sign-in ends with status 3 and says what to do" 3 "Sign in with Google again" drive space
says "the app's own check reports it" 0 '"signed_in":false' --json drive status --verify
rm "$T/token"
says "no sign-in at all ends with status 3 too" 3 "" drive space

echo "== macOS does not hand over the saved sign-in (somebody clicked Deny)"
echo "expired" >"$T/token"
chmod 000 "$T/token"
says "the command says so, and does not call it signed out" 1 "macOS did not let LockTight use its saved Google sign-in" drive space
says "the app is told why" 0 '"kept":"macOS did not let' --json drive status --verify
chmod 600 "$T/token"

echo "== A Google Cloud project without the Drive API"
echo "token-apioff" >"$T/token"
got=$("$LT" --json drive status --verify)
if [ "$got" = '{"api_off":true,"configured":true,"signed_in":true}' ]; then
    echo "ok: the app is told that the Drive API is off"
else
    echo "FAIL: drive status said $got"
    exit 1
fi
echo "expired" >"$T/token"

echo "== App sign-in self-test"
echo "Selftest-Passphrase!" >"$T/pass"
LOCKTIGHT_SELFTEST=signin "$APP" --selftest <"$T/pass" &
pid=$!
( sleep 160 >/dev/null 2>&1; kill "$pid" 2>/dev/null && echo "FAIL: the self-test did not finish in 160 s" ) &
dog=$!
wait "$pid"
status=$?
{ kill "$dog" && wait "$dog"; } 2>/dev/null
if mount | grep -q " on $T/mnt "; then echo "FAIL: the test mount was left behind"; status=1; fi
exit $status
