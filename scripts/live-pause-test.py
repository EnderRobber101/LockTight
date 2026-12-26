#!/usr/bin/env python3
"""Live test of Pause, Resume, Stop and Finder tags on the real Google Drive.

    scripts/live-pause-test.py                 Google Drive, with this Mac's sign-in
    scripts/live-pause-test.py local:/path     dry run against a local folder

Makes a throwaway vault (64 MiB blobs, so every blob takes two requests and a pause can land in
the middle of one), mounts it hidden from Finder, and presses the app's buttons through the same
control socket the app uses. Checks that a stop leaves nothing on Drive, that a paused upload
continues after HOLD seconds (default 60) instead of starting over, that the files come back
bit-exact, and that Finder tags reach a "new Mac" that only has the recovery words.

At the end the vault is deleted: its files go to the Drive trash. Nothing else in the folder is
touched, and that is checked. The passphrase is random; it and the recovery words stay in this
program's memory. Uploads about 450 MiB and downloads about 300 MiB.
"""
import collections, hashlib, json, os, plistlib, secrets, shutil, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LT = os.environ.get("LT", ROOT + "/build/LockTight.app/Contents/Helpers/locktight")
TARGET = sys.argv[1] if len(sys.argv) > 1 else "drive"
HOLD = int(os.environ.get("HOLD", "60"))
MIB = 1 << 20
TAGS = "com.apple.metadata:_kMDItemUserTags"
NOTE = "com.apple.metadata:kMDItemFinderComment"
W = os.path.realpath(tempfile.mkdtemp(prefix="locktight-live-"))
HOME1, HOME2, MNT, SRC = (f"{W}/{d}" for d in ("home", "home2", "mnt", "src"))
PW = f"Pause-Test-{secrets.token_hex(8)}!"
passed = failed = 0


def check(what, ok, detail=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(f"  {'✓' if ok else '✗'} {what}" + (f"  ({detail})" if detail else ""), flush=True)
    return ok


def section(s):
    print(f"\n━━ {s}  ({time.strftime('%H:%M:%S')})", flush=True)


def lt(home, *args, secret=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOCKTIGHT_")}
    env["LOCKTIGHT_HOME"] = home
    lines = "".join(f"{k}={v}\n" for k, v in (secret or {"PASSPHRASE": PW}).items()) + "\n"
    return subprocess.run([LT, "--stdin-secrets", *args], input=lines, env=env, text=True,
                          capture_output=True)


def why(r):
    """The last lines of a failed command, without anything that looks like an address."""
    return " / ".join(l for l in (r.stderr + r.stdout).splitlines()[-3:] if "@" not in l)


def sha(path):
    h = hashlib.sha512()
    with open(path, "rb") as f:
        while b := f.read(MIB):
            h.update(b)
    return h.hexdigest()


def xattr(path, name):
    r = subprocess.run(["xattr", "-px", name, path], capture_output=True, text=True)
    return bytes.fromhex(r.stdout) if r.returncode == 0 else None


class Mount:
    def __init__(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("LOCKTIGHT_")}
        env["LOCKTIGHT_HOME"] = HOME1
        self.err = open(W + "/mount.err", "w")
        self.p = subprocess.Popen([LT, "--stdin-secrets", "mount", "--app", "--at", MNT, "--nobrowse"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err,
                                  env=env, text=True)
        self.p.stdin.write(f"PASSPHRASE={PW}\n\n")
        self.p.stdin.flush()
        for line in self.p.stdout:
            e = json.loads(line)
            if e.get("event") == "mounted":
                self.sock = e["socket"]
                return
        raise SystemExit("the test vault did not mount: " + open(W + "/mount.err").read()[-400:])

    def ctl(self, **req):
        s = socket.socket(socket.AF_UNIX)
        s.connect(self.sock)
        s.sendall(json.dumps(req).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            c = s.recv(65536)
            if not c:
                break
            buf += c
        return json.loads(buf)

    def status(self):
        return self.ctl(cmd="status")["data"]

    def until(self, f, secs):
        end = time.time() + secs
        while time.time() < end:
            j = self.status()["job"]
            if f(j):
                return j
            time.sleep(0.02)
        raise SystemExit("timed out waiting for the upload")

    def files(self):
        """Every file in the LockTight folder on Drive, as in `listing`."""
        r = self.ctl(cmd="inspect")
        assert r["ok"], r
        return listing(r["data"])

    def start(self, path):
        t = self.ctl(cmd="upload_plan", paths=[path], dest="/")
        assert t["ok"], t
        r = self.ctl(cmd="upload", token=t["data"]["token"])
        assert r["ok"], r

    def close(self):
        if self.p.poll() is None:
            self.p.stdin.close()  # as when the app quits: locks and unmounts
            try:
                self.p.wait(60)
            except subprocess.TimeoutExpired:
                self.p.terminate()
                self.p.wait(30)


def listing(d):
    """{(name, which copy): (size, whether it belongs to the test vault)}. Some files are there
    twice under one name, such as the newest file list."""
    files, seen = {}, collections.Counter()
    for r in sorted(d["items"], key=lambda r: (r["name"], r["size"])):
        seen[r["name"]] += 1
        files[r["name"], seen[r["name"]]] = (r["size"], r["ours"])
    return files


def others(files):
    return {n: s for n, (s, ours) in files.items() if not ours}


def upload_part(m, path, at_least):
    """Start an upload and return its state once `at_least` bytes have arrived."""
    m.start(path)
    j = m.until(lambda j: j is None or (j["can_pause"] and j["bytes_uploaded"] >= at_least), 180)
    if j is None:
        raise SystemExit("the upload ended before it could be paused")
    return j


def after_stop(m, what, before, version):
    s = m.status()
    last = s["last_job"]
    check(f"{what}: reported as stopped, not as a failure", last.get("stopped") is True, last["message"])
    check(f"{what}: the vault did not change", s["vault_version"] == version, f"version {version}")
    left = None
    for _ in range(10):  # Google's listing can lag a little
        left = set(m.files()) ^ set(before)
        if not left:
            break
        time.sleep(1)
    check(f"{what}: Drive holds exactly the files it had before", not left, f"{len(before)} files")


def clean_up(m, base, created):
    """Delete the test vault (and nothing else), then this program's own files."""
    if created:
        section("Delete the test vault (to the Drive trash)" if TARGET == "drive" else "Delete the test vault")
        mine = None
        try:  # whatever goes wrong here, the vault is still deleted
            m = m or Mount()
            now = m.files()
            mine = len(now) - len(others(now))
            if base is not None:
                check("every other file in the folder is as it was before the test",
                      others(now) == others(base), f"{len(others(now))} files")
        except (Exception, SystemExit) as e:
            check("the folder can be listed", False, type(e).__name__)
        if m:
            m.close()
        r = lt(HOME1, "destroy", "-y", "--discard-unsent")  # a test that failed can leave changes
        moved = next((l for l in r.stdout.splitlines() if l.startswith("Moved")), why(r))
        check(f"exactly the vault's own {mine} files moved to the trash",
              r.returncode == 0 and moved.startswith(f"Moved {mine} files"), moved)
        if r.returncode:
            print(f"  The vault's key is still in {HOME1}: delete the vault by hand with that folder.")
            return
    elif m:
        m.close()
    shutil.rmtree(W, ignore_errors=True)


def make_homes():
    """Two empty LockTight homes ("this Mac" and "a new Mac") that use this Mac's Google sign-in."""
    for d in (SRC, MNT, HOME1 + "/drive", HOME2 + "/drive"):
        os.makedirs(d)
    if TARGET == "drive":
        client = os.path.expanduser("~/Library/Application Support/LockTight/drive/oauth_client.json")
        if not os.path.exists(client):
            raise SystemExit("Sign in to Google Drive in LockTight first.")
        for h in (HOME1, HOME2):
            shutil.copy(client, h + "/drive/oauth_client.json")
            os.chmod(h + "/drive/oauth_client.json", 0o600)


def finish():
    print(f"\n━━ Result: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


def run():
    m = base = None
    created = False
    try:
        make_homes()
        os.makedirs(SRC + "/tagged/Folder")

        section("Throwaway vault on " + ("Google Drive" if TARGET == "drive" else TARGET))
        r = lt(HOME1, "--json", "init", "--backend", TARGET, "--blob-size", "64MiB",
               "--kdf-memory-mib", "64", "--save-kit", W + "/kit.txt", secret={"NEW_PASSPHRASE": PW})
        if r.returncode:
            raise SystemExit("could not create the vault: " + why(r))
        created = True
        words = json.loads(r.stdout)["words"]
        m = Mount()
        base = m.files()
        print(f"  {len(base)} files in the LockTight folder; {len(others(base))} are not this vault's")

        section("Finder tags")
        for name, tag in (("tagged/red.txt", "Red\n6"), ("tagged/Folder", "Blue\n4")):
            p = f"{SRC}/{name}"
            if not os.path.isdir(p):
                open(p, "w").write("a file with a red tag\n")
            subprocess.run(["xattr", "-wx", TAGS, plistlib.dumps([tag], fmt=plistlib.FMT_BINARY).hex(), p], check=True)
        subprocess.run(["xattr", "-wx", NOTE, plistlib.dumps("my comment", fmt=plistlib.FMT_BINARY).hex(),
                        SRC + "/tagged/red.txt"], check=True)
        want = {(n, a): xattr(f"{SRC}/{n}", a) for n, a in
                (("tagged/red.txt", TAGS), ("tagged/red.txt", NOTE), ("tagged/Folder", TAGS))}
        m.start(SRC + "/tagged")
        m.until(lambda j: j is None, 180)
        check("a tagged file and folder upload", m.status()["last_job"]["ok"], m.status()["last_job"]["message"])

        big = SRC + "/big"
        os.makedirs(big)
        with open(big + "/big.bin", "wb") as f:
            for _ in range(150):
                f.write(os.urandom(MIB))
        before, version = m.files(), m.status()["vault_version"]

        section("Stop, while paused")
        upload_part(m, big, 32 * MIB)
        t = time.time()
        check("Pause is accepted", m.ctl(cmd="upload_pause")["ok"])
        a = m.until(lambda j: j is None or j["paused"], 120)
        print(f"  the pieces on their way took {time.time() - t:.1f} s to arrive")
        time.sleep(5)
        b = m.status()["job"]
        check("nothing is sent while paused", a["bytes_uploaded"] == b["bytes_uploaded"],
              f"{b['bytes_uploaded'] // MIB} MiB sent")
        check("Lock is refused while paused", not m.ctl(cmd="unmount")["ok"])
        t = time.time()
        check("Stop is accepted", m.ctl(cmd="upload_stop")["ok"])
        m.until(lambda j: j is None, 120)
        print(f"  it stopped after {time.time() - t:.1f} s")
        after_stop(m, "Stop while paused", before, version)

        section("Stop, in the middle of sending")
        upload_part(m, big, 32 * MIB)
        t = time.time()
        check("Stop is accepted", m.ctl(cmd="upload_stop")["ok"])
        m.until(lambda j: j is None, 120)
        print(f"  it stopped after {time.time() - t:.1f} s")
        after_stop(m, "Stop while sending", before, version)

        section(f"Pause for {HOLD} s, then Resume")
        upload_part(m, big, 32 * MIB)
        m.ctl(cmd="upload_pause")
        a = m.until(lambda j: j is None or j["paused"], 120)
        time.sleep(HOLD)
        b = m.status()["job"]
        check(f"still paused after {HOLD} s, and nothing was sent",
              b["paused"] and a["bytes_uploaded"] == b["bytes_uploaded"], f"{b['bytes_uploaded'] // MIB} MiB sent")
        check("Resume is accepted", m.ctl(cmd="upload_resume")["ok"])
        first = m.until(lambda j: j is None or not j["paused"], 30)
        check("it continues from there and does not start over",
              first is not None and first["bytes_uploaded"] >= b["bytes_uploaded"])
        t = time.time()
        m.until(lambda j: j is None, 400)
        s = m.status()
        check("the upload finishes", s["last_job"]["ok"], f"{s['last_job']['message']} {time.time() - t:.0f} s after Resume")
        m.close()
        m = None

        section("Reading it back from Drive")
        for d in ("/out1", "/out2"):
            os.makedirs(W + d)  # `get` puts the item inside a folder that exists

        def new_mac():
            r = lt(HOME2, "recover", "--backend", TARGET, "--kdf-memory-mib", "64",
                   secret={"NEW_PASSPHRASE": PW, "RECOVERY_WORDS": words})
            return r, r.returncode == 0 and lt(HOME2, "get", "/tagged", W + "/out2")

        # The two Macs work at the same time, as they could in real life.
        with ThreadPoolExecutor(2) as pool:
            this = pool.submit(lt, HOME1, "get", "/big/big.bin", W + "/out1")
            (r2, _), r = pool.submit(new_mac).result(), this.result()
        got = W + "/out1/big.bin"
        check("the paused file comes back bit-exact",
              r.returncode == 0 and os.path.exists(got) and sha(got) == sha(big + "/big.bin"), why(r) if r.returncode else "150 MiB")
        check("a new Mac opens the vault with only the recovery words", r2.returncode == 0,
              why(r2) if r2.returncode else "")
        for (n, a), v in want.items():
            kind = "tag" if a == TAGS else "comment"
            check(f"the {kind} on {n} arrived there", v and xattr(f"{W}/out2/{n}", a) == v)
        r = lt(HOME1, "check", "--yes")
        check("Full Check finds no damage in any blob, file or parity", r.returncode == 0,
              why(r) if r.returncode else "")
    finally:
        clean_up(m, base, created)


if __name__ == "__main__":
    run()
    finish()
