#!/usr/bin/env python3
"""Updating from an earlier release: the app that people have makes everything, the new one takes
its place, and nothing may be lost or need a migration.

    scripts/upgrade-test.py [OLD.dmg]          LT=/path/to/locktight tests another build

OLD.dmg is a released installer. Without one it is build 1, build/LockTight-1.0.0-build-1.dmg. The
releases are on GitHub, and their checksums are below. The new version is the helper of
build/LockTight.app.

1. The old app makes a vault with parity, offline files and deleted files, edits in the folder that
   are not uploaded, a shared folder if it has Local Sharing, and a backup with two versions. A
   second vault is left as after a crash: its process died just after a file was saved, and an upload
   was cut off.
2. The new app takes its place. Everything has to be there: the vaults, the files, the edits, the
   offline files without the storage, the shared folder, the backup, and the settings of the app.
3. The new app goes on: it uploads the edits, finishes the upload, repairs damage with the old
   parity, and adds to the backup.
4. Another Mac still has the old version. It has to open what the new one wrote, and the other way
   round. Going back to the old version has to work too.

The folder is used through macOS's own NFS client, hidden from Finder. Touches nothing else: no
Google Drive, no Keychain, no ~/LockTight, no existing vault, no settings of an installed app. All of
it is removed at the end. The first run from a terminal app may make macOS ask whether that app may
access files on a network volume; allow it (System Settings > Privacy & Security > Files & Folders).
Takes about a minute and a half.
"""
import hashlib, json, os, shutil, signal, socket, ssl, subprocess, sys, tempfile, time, unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASED = {"44688f9978d00b2eb2256996e346cd092e36674757c8a96b36619fd0a374f250": "1.0.0 build 1",
            "2cf3dfc30447ea9d04e4e21b8bfd24980e12743ce62f5fa2a7675d8e7d8d13ef": "1.0.0 build 2, released as v1.1.0"}
OLD_DMG = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "build/LockTight-1.0.0-build-1.dmg")
NEW_APP = ROOT / "build/LockTight.app"
HELPER = "Contents/Helpers/locktight"
PASSPHRASE = "Selftest-Passphrase!"
SECRETS = f"PASSPHRASE={PASSPHRASE}\nNEW_PASSPHRASE={PASSPHRASE}\n\n"
TAGS = "com.apple.metadata:_kMDItemUserTags"
RED = "62706c6973743030a1015552656409360a080a000000000000010100000000000000020000000000000000000000000000000010"
passed, failed = 0, 0


def section(name):
    print(f"\n== {name}", flush=True)


def check(what, ok, why=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(f"  {'ok  ' if ok else 'FAIL'} {what}{'' if ok or not why else ': ' + str(why)[:600]}", flush=True)
    return ok


def wait_for(what, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if what():
            return True
        time.sleep(0.05)
    return False


def tree(folder):
    """What is in a folder: names, and the contents of files. Without the files that macOS makes."""
    out = {}
    for at, folders, files in os.walk(folder):
        for n in folders + files:
            if n == ".DS_Store" or n.startswith("._"):
                continue
            p = Path(at, n)
            name = unicodedata.normalize("NFC", str(p.relative_to(folder)))
            out[name] = "folder" if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def differ(a, b):
    """The names in which two folders differ."""
    return sorted(n for n in a.keys() | b.keys() if a.get(n) != b.get(n))


def tool(*args):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"FAIL: {args[0]}: {(r.stderr or r.stdout).strip()[-600:]}")


def tag(p):
    r = subprocess.run(["/usr/bin/xattr", "-px", TAGS, p], capture_output=True, text=True)
    return "".join(r.stdout.split()).lower()


class Mac:
    """A Mac with LockTight: the files that it keeps there, and the version that is installed."""

    def __init__(self, name, lt):
        self.dir = W / name
        self.lt = lt
        self.mnt = self.dir / "LockTight"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("LOCKTIGHT_")}
        self.env |= {"LOCKTIGHT_HOME": str(self.dir / "home"), "LOCKTIGHT_TOKEN_FILE": str(W / "no sign-in")}
        self.dir.mkdir()

    def run(self, *args, ok=True):
        r = subprocess.run([self.lt, "--stdin-secrets", *map(str, args)], input=SECRETS, text=True,
                           env=self.env, capture_output=True, timeout=180)
        if ok and r.returncode:
            raise SystemExit(f"FAIL: locktight {' '.join(map(str, args))}: {r.stderr[-900:]}")
        return r

    def json(self, *args):
        return json.loads(self.run("--json", *args).stdout)

    def files(self, vault, path="/Home"):
        """The files of the vault, copied out of it."""
        out = Path(tempfile.mkdtemp(dir=W))
        self.run("--vault", vault, "get", path, out)
        return out

    def mount(self, vault):
        return Mount(self, vault)


class Mount:
    """An unlocked vault, as the app runs it."""

    def __init__(self, mac, vault):
        self.mac = mac
        self.mnt = mac.mnt
        self.p = subprocess.Popen(
            [mac.lt, "--stdin-secrets", "--vault", vault, "mount", "--at", self.mnt, "--app", "--nobrowse"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(W / "mount.log", "a"), text=True, env=mac.env)
        mounts.append(self)
        self.p.stdin.write(f"PASSPHRASE={PASSPHRASE}\n\n")
        self.p.stdin.flush()
        self.sock = None
        while self.sock is None:
            line = self.p.stdout.readline()
            if not line:
                raise SystemExit(f"FAIL: the vault did not open: {(W / 'mount.log').read_text()[-900:]}")
            if line.startswith("{"):
                self.sock = json.loads(line).get("socket")

    def ask(self, cmd, **more):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(60)
            s.connect(self.sock)
            s.sendall((json.dumps({"cmd": cmd, **more}) + "\n").encode())
            answer = b""
            while not answer.endswith(b"\n"):
                part = s.recv(1 << 16)
                if not part:
                    break
                answer += part
        r = json.loads(answer)
        if r.get("error"):
            raise SystemExit(f"FAIL: {cmd}: {r['error']}")
        return r.get("data", r)

    def listed(self):
        return os.path.ismount(self.mnt)

    def lock(self):
        if self.p.poll() is None:
            self.p.stdin.close()
            try:
                self.p.wait(30)
            except subprocess.TimeoutExpired:
                self.crash()
        if self.listed():
            subprocess.run(["diskutil", "unmount", "force", self.mnt], capture_output=True)
        return not self.listed()

    def crash(self):
        self.p.kill()
        self.p.wait()
        subprocess.run(["diskutil", "unmount", "force", self.mnt], capture_output=True)


def released(dmg):
    """The app out of a released installer."""
    if not dmg.exists():
        raise SystemExit(f"{dmg} is missing. Download it from the project's releases on GitHub.")
    sha = hashlib.sha256(dmg.read_bytes()).hexdigest()
    app = W / "Applications/LockTight.app"
    app.parent.mkdir()
    # On the Mac's own disk: macOS shows an image in no folder of a memory disk.
    at = Path(tempfile.mkdtemp(prefix="lt-dmg.", dir="/private/tmp"))
    try:
        tool("hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", at, dmg)
        tool("ditto", at / "LockTight.app", app)
    finally:
        subprocess.run(["hdiutil", "detach", at], capture_output=True)
        at.rmdir()
    signed = subprocess.run(["codesign", "--verify", "--deep", "--strict", app], capture_output=True).returncode == 0
    name = RELEASED.get(sha)
    check(f"the installer is {name or dmg.name}, unchanged since its release", name is not None or len(sys.argv) > 1, sha)
    check("its signature is whole", signed)
    return app


def fill(home):
    """What was in the vault before anybody edited it in Finder."""
    names = ["letter.txt", "plan.txt", "budget.csv", "Überweisung März.txt",
             unicodedata.normalize("NFD", "Café Zürich.txt"), "家族 📎.txt", "empty.txt"]
    (home / "photos").mkdir(parents=True)
    (home / "Old name").mkdir()
    (home / "offline").mkdir()
    for n in names:
        (home / n).write_text("" if n == "empty.txt" else f"{n}\n" * 40)
    for i in range(10):
        (home / f"photos/{i}.bin").write_bytes(os.urandom(700_000 + i))
    (home / "Old name/inside.txt").write_text("this folder gets another name\n")
    (home / "offline/film.bin").write_bytes(os.urandom(5_000_000))


def edit(home):
    """What somebody did in the LockTight folder just before the update."""
    (home / "new before the update.txt").write_text("written with the old version\n")
    with open(home / "letter.txt", "a") as f:
        f.write("one more line\n")
    (home / ".budget.tmp").write_text("saved as apps do it: first a new file, then the old name\n")
    os.replace(home / ".budget.tmp", home / "budget.csv")
    (home / "Reports/2026").mkdir(parents=True)
    (home / "plan.txt").rename(home / "Reports/2026/plan.txt")
    (home / "Reports/2026/december.bin").write_bytes(b"december" * 300_000)
    (home / "Old name").rename(home / "New name")
    (home / "photos/3.bin").unlink()
    tool("/usr/bin/xattr", "-wx", TAGS, RED, home / "photos/1.bin")


def share_a_folder(m):
    """Shares /Home on this Mac only, as the page Local Sharing does it. Returns how things are then."""
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    m.ask("sharing", ask={"do": "set", "change": {"port": port, "bind_interfaces": ["lo0"]}})
    m.ask("sharing", ask={"do": "share", "share": {"slug": "home", "root_path": "/Home", "mode": "read_only",
                                                   "username": "home", "password": "device-password-1"}})
    m.ask("sharing", ask={"do": "allow", "address": "127.0.0.1"})
    return m.ask("sharing", ask={"do": "turn", "on": True})


def shared(state):
    """What the devices of a person know about the sharing, and what stays when it is off."""
    keep = ("port", "bind_interfaces", "acl_mode", "allowlist", "blocklist", "shares", "certificate")
    return {k: state.get(k) for k in keep}


def lets_in_tls12(state):
    """Whether a program comes in that has TLS 1.2 and nothing newer, as Finder does."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode, c.maximum_version = False, ssl.CERT_NONE, ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection(("127.0.0.1", state["port"]), 5) as s, c.wrap_socket(s) as t:
            return t.version() == "TLSv1.2"
    except OSError:
        return False


def killed_upload(mac, vault, folder, storage):
    """An upload whose process dies in the middle."""
    before = len(os.listdir(storage))
    p = subprocess.Popen([mac.lt, "--stdin-secrets", "--upload-concurrency", "1", "--vault", vault, "put", folder, "-y"],
                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True, env=mac.env)
    p.stdin.write(SECRETS)
    p.stdin.close()
    while p.poll() is None and len(os.listdir(storage)) < before + 6:
        time.sleep(0.001)
    p.kill()
    return p.wait() == -signal.SIGKILL


def in_the_app(mac, lt, sees):
    """The first start of the new app, with its real windows, which nobody sees."""
    if not shutil.which("swift"):
        return print("  (no Swift here: the windows of the app are not tested)")
    build = subprocess.run(["swift", "build", "--product", "LockTight"], cwd=ROOT / "app", capture_output=True, text=True)
    at = subprocess.run(["swift", "build", "--show-bin-path"], cwd=ROOT / "app", capture_output=True, text=True).stdout.strip()
    if not check("the app builds", build.returncode == 0, build.stdout[-600:]):
        return
    app = W / "Test.app/Contents"
    (app / "MacOS").mkdir(parents=True)
    (app / "Helpers").mkdir()
    shutil.copy(Path(at, "LockTight"), app / "MacOS")
    shutil.copy(lt, app / "Helpers/locktight")
    env = mac.env | {"LOCKTIGHT_MOUNTPOINT": str(mac.mnt), "LOCKTIGHT_NOBROWSE": "1", "LOCKTIGHT_NO_NOTIFICATIONS": "1",
                     "LOCKTIGHT_SELFTEST": "gui", "LOCKTIGHT_GUITEST": str(mac.dir), "LOCKTIGHT_GUITEST_STORY": "update",
                     "LOCKTIGHT_GUITEST_SEES": json.dumps(sees)}
    r = subprocess.run([app / "MacOS/LockTight", "--selftest"], input=PASSPHRASE + "\n", text=True, env=env,
                       capture_output=True, timeout=240)
    for line in r.stdout.splitlines():
        if line.startswith(("ok: ", "FAIL: ")) and not line.startswith(("ok: typed", "ok: pressed", "ok: opened")):
            check(line.split(": ", 1)[1], line.startswith("ok"))
        elif line.startswith("      "):
            print(line)
    check("the app went through all of it", r.returncode == 0, r.stderr[-600:])


def main():
    old_app = released(OLD_DMG)
    old = W / "old locktight"
    shutil.copy(old_app / HELPER, old)
    new = os.environ.get("LT") or NEW_APP / HELPER
    if not os.access(new, os.X_OK):
        raise SystemExit(f"{new} is missing: scripts/build-app.sh makes it, or set LT")

    section("The old version: a vault, a backup, and edits that are not uploaded")
    mac = Mac("mac", old_app / HELPER)
    storage, second_storage = W / "drive/LockTight", W / "drive2/LockTight"
    want, docs = W / "want", W / "documents"
    fill(want / "Home")
    mac.run("init", "--backend", f"local:{W / 'drive'}", "--blob-size", "1MiB", "--kdf-memory-mib", "8", "--parity", "4+2",
            "--name", "Family photos", "--save-kit", W / "kit.txt")
    vault = mac.json("vaults")["vaults"][0]["id"]
    mac.run("put", want / "Home", "-y")
    (want / "Home/photos/9.bin").unlink()
    mac.run("rm", "/Home/photos/9.bin", "-y")
    uploaded = tree(want / "Home")
    docs.mkdir()
    for i in range(6):
        (docs / f"{i}.txt").write_bytes(os.urandom(200_000))
    mac.run("backup", "init", "--target", f"local:{W / 'disk'}", "--folder", docs, "--key-folder", W / "usb")
    key = next(p for p in (W / "usb").iterdir() if p.is_file())
    mac.run("backup", "verify-key", key)
    mac.run("backup", "run")
    first_docs = tree(docs)
    (docs / "0.txt").write_text("changed\n")
    mac.run("backup", "run")
    second_docs = tree(docs)

    m = mac.mount(vault)
    mac.run("pin", "/Home/offline")
    check("offline files are on this Mac", wait_for(lambda: m.ask("status")["ssd"]["pinned_bytes"] >= 5_000_000))
    (m.mnt / "Home/.DS_Store").write_bytes(b"how Finder shows this folder")
    for d in (m.mnt, want):
        edit(d / "Home")
    changes, status = m.ask("changes"), m.ask("status")
    for cmd in ("status", "changes", "pins", "storage", "deleted", "inspect", "parity", "check_plan", "repair_plan", "resume_plan"):
        (mac.dir / f"{cmd}.json").write_text(json.dumps(m.ask(cmd)))
    try:
        m.ask("sharing", ask={"do": "state"})
        before = share_a_folder(m)
        (mac.dir / "sharing.json").write_text(json.dumps(before))
    except SystemExit:
        before = None  # Local Sharing came with build 2.
    if before:
        check("a folder is shared", before["on"] and before["shares"][0]["enabled"])
    check(f"{status['staged_items']} edits wait", status["staged_items"] > 5)
    check("the folder shows them", tree(m.mnt / "Home") == tree(want / "Home"))
    check("it locks", m.lock())

    second = json.loads(mac.run("--json", "init", "--backend", f"local:{W / 'drive2'}", "--blob-size", "1MiB",
                                "--kdf-memory-mib", "8", "--name", "Work", "--save-kit", W / "kit2.txt").stdout)["vault_id"]
    work = W / "want2/Home"
    fill(work)
    mac.run("--vault", second, "put", work, "-y")
    m = mac.mount(second)
    for d in (m.mnt / "Home", work):
        (d / "saved just before the crash.txt").write_text("this was saved\n")
    time.sleep(1)
    m.crash()
    big = W / "want2/Big"
    big.mkdir()
    for i in range(12):
        (big / f"{i}.bin").write_bytes(os.urandom(5_000_000))
    check("a second vault: its process died, and an upload was cut off", killed_upload(mac, second, big, second_storage))
    vaults = mac.json("vaults")["vaults"]

    section("The new version takes its place")
    if os.environ.get("LT"):
        (old_app / HELPER).unlink()
        shutil.copy(new, old_app / HELPER)
    else:
        shutil.rmtree(old_app)
        tool("ditto", NEW_APP, old_app)
    now = mac.json("vaults")["vaults"]
    same = [{k: v[k] for k in o} for v, o in zip(now, vaults)]
    check("it lists both vaults as before, with their names", same == vaults and len(now) == 2, now)
    got = mac.files(vault)
    check("the uploaded files are as they were", tree(got / "Home") == uploaded, differ(tree(got / "Home"), uploaded))
    in_the_app(mac, new, {"vaults": ["Family photos", "Work"], "edits": ["new before the update.txt", "december.bin"],
                          "deleted": "9.bin", "offline": "/Home/offline", "id": vault, "count": status["staged_items"],
                          "share": "/Home" if before else None})

    m = mac.mount(vault)
    (W / "drive").rename(W / "unplugged")
    try:
        film = (m.mnt / "Home/offline/film.bin").read_bytes()
    except OSError as e:
        film = e
    (W / "unplugged").rename(W / "drive")
    check("the offline file opens without the storage", film == (want / "Home/offline/film.bin").read_bytes(), film if isinstance(film, OSError) else "")
    after, now = m.ask("changes"), m.ask("status")
    known = {k: v for k, v in changes["changes"].items()}
    check("the same edits wait", {k: after["changes"].get(k) for k in known} == known
          and now["staged_items"] == status["staged_items"], after["changes"])
    check("the automatic upload can tell that they wait", now["last_change"] > 0)
    check("the folder shows them", tree(m.mnt / "Home") == tree(want / "Home"), differ(tree(m.mnt / "Home"), tree(want / "Home")))
    check("with the tag", tag(m.mnt / "Home/photos/1.bin") == RED)
    check("nothing is kept back or has a note", not now["notes"] and not now["incomplete_items"], now["notes"])
    state = m.ask("sharing", ask={"do": "state"})
    if before:
        check("the shared folder, the allowed device and the certificate are the same", shared(state) == shared(before), state)
        state = m.ask("sharing", ask={"do": "turn", "on": True})
    else:
        check("Local Sharing is off, with nothing shared", not state["on"] and not state["shares"], state)
        state = share_a_folder(m)
    check("Local Sharing works, with TLS 1.3 only as before", state["on"] and len(state["shares"]) == 1
          and not state["allow_tls12"] and not lets_in_tls12(state), state)
    now_shared = m.ask("sharing", ask={"do": "set", "change": {"allow_tls12": True}})
    check("and TLS 1.2 comes in when the person allows it", lets_in_tls12(now_shared))
    m.ask("sharing", ask={"do": "turn", "on": False})

    section("It goes on where the old one stopped")
    (m.mnt / "Home/after the update.txt").write_text("written with the new version\n")
    (want / "Home/after the update.txt").write_text("written with the new version\n")
    mac.run("commit", "-y")
    now = m.ask("status")
    check("the edits are uploaded", now["staged_items"] == 0 and now["last_change"] == 0, now["staged_items"])
    check("it locks", m.lock())
    got = mac.files(vault)
    check("the vault has them all", tree(got / "Home") == tree(want / "Home"), differ(tree(got / "Home"), tree(want / "Home")))
    check("and the tag", tag(got / "Home/photos/1.bin") == RED)
    mac.run("undelete", "/Home/photos/9.bin", "-y")
    check("a file that was deleted with the old version comes back", (mac.files(vault) / "Home/photos/9.bin").stat().st_size == 700_009)
    mac.run("rm", "/Home/photos/9.bin", "-y")

    m = mac.mount(second)
    check("the file that was saved before the crash is there", tree(m.mnt / "Home") == tree(work), differ(tree(m.mnt / "Home"), tree(work)))
    if m.ask("status")["incomplete_items"]:
        check("it is not held back", False, m.ask("status"))
    mac.run("--vault", second, "commit", "-y")
    m.lock()
    mac.run("--vault", second, "put", big, "-y")
    got = mac.files(second, "/Big")
    check("the second try of the upload works", tree(got / "Big") == tree(big))
    left = mac.run("--vault", second, "inspect").stdout.count("orphan")
    mac.run("--vault", second, "gc", "-y")
    after = mac.run("--vault", second, "inspect").stdout.count("orphan")
    check(f"Clean Up removes the {left} files that the first try left", left > 0 and after == 0, after)
    check("a check of all of it finds nothing", mac.run("--vault", second, "check", "-y", ok=False).returncode == 0)

    blobs = [l.split()[0] for l in mac.run("inspect").stdout.splitlines() if "blob (group 1," in l][:2]
    (storage / blobs[0]).unlink()
    data = bytearray((storage / blobs[1]).read_bytes())
    data[500_000:500_100] = bytes(100)
    (storage / blobs[1]).write_bytes(data)
    found = mac.run("check", "-y", ok=False)
    mac.run("repair", "-y")
    again = mac.run("check", "-y", ok=False)
    check("a lost and a damaged blob are rebuilt with the old parity", found.returncode != 0 and again.returncode == 0, again.stdout[-400:])
    got = mac.files(vault)
    check("the files are whole", tree(got / "Home") == tree(want / "Home"), differ(tree(got / "Home"), tree(want / "Home")))

    def restored(which):
        out = Path(tempfile.mkdtemp(dir=W))
        mac.run("backup", "restore", "--key-file", key, "--version", which, "--to", out)
        return tree(next(p for p in out.rglob("0.txt")).parent)

    check("the old backup restores", restored("latest") == second_docs and restored("previous") == first_docs)
    (docs / "after the update.txt").write_text("new\n")
    mac.run("backup", "run")
    check("and goes on", restored("latest") == tree(docs) and restored("previous") == second_docs)

    section("Another Mac still has the old version")
    other = Mac("other", old)
    other.run("recover", "--backend", f"local:{W / 'drive'}", "--kit-file", W / "kit.txt", "--kdf-memory-mib", "8")
    got = other.files(vault)
    check("it opens the vault that the new version wrote", tree(got / "Home") == tree(want / "Home"), differ(tree(got / "Home"), tree(want / "Home")))
    other.run("writer", "take-over", "--other-mac-stopped", "-y")
    (want / "Home/from the other Mac.txt").write_text("written with the old version\n")
    other.run("put", want / "Home/from the other Mac.txt", "--to", "/Home", "-y")
    mac.run("sync")
    got = mac.files(vault)
    check("the new version reads what it adds", tree(got / "Home") == tree(want / "Home"), differ(tree(got / "Home"), tree(want / "Home")))
    mac.run("writer", "take-over", "--other-mac-stopped", "-y")

    section("Back to the old version")
    m = mac.mount(vault)
    for d in (m.mnt, want):
        (d / "Home/not uploaded yet.txt").write_text("edited with the new version\n")
        (d / "Home/empty.txt").write_text("not empty any more\n")
    m.lock()
    mac.lt = old
    m = mac.mount(vault)
    check("it shows the edits of the new one", tree(m.mnt / "Home") == tree(want / "Home"), differ(tree(m.mnt / "Home"), tree(want / "Home")))
    if before:
        state = m.ask("sharing", ask={"do": "turn", "on": True})
        check("it shares the same folder, with the same certificate", state["on"] and shared(state) == shared(now_shared), state)
        check("and with TLS 1.3 only, as that version always does", not lets_in_tls12(state))
        m.ask("sharing", ask={"do": "turn", "on": False})
    mac.lt = new
    listed = mac.run("changes").stdout
    check("the new tool works with a folder that the old version has open", "not uploaded yet.txt" in listed, listed)
    mac.run("commit", "-y")
    mac.run("unmount")
    check("it closes it too", wait_for(lambda: m.p.poll() is not None and not m.listed()))
    mac.lt = old
    got = mac.files(vault)
    check("the vault has everything", tree(got / "Home") == tree(want / "Home"), differ(tree(got / "Home"), tree(want / "Home")))
    check("a check with the old version finds nothing", mac.run("check", "-y", ok=False).returncode == 0)


W = Path(tempfile.mkdtemp(prefix="lt-upgrade.")).resolve()
mounts = []
began = time.monotonic()
try:
    main()
finally:
    for m in mounts:
        m.lock()
    if any(m.listed() for m in mounts):
        print(f"macOS still lists a test volume in {W}. Remove it with: diskutil unmount force", file=sys.stderr)
    else:
        shutil.rmtree(W, ignore_errors=True)
print(f"\nResult: {passed} passed, {failed} failed, in {time.monotonic() - began:.0f} s")
sys.exit(1 if failed or not passed else 0)
