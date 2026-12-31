#!/usr/bin/env python3
"""Local Sharing with macOS's own WebDAV client.

    scripts/sharing-mount-test.py              LT=/path/to/locktight tests another build

Makes a throwaway vault on a local mock Drive in a temporary folder, shares a folder of it on this
Mac only (127.0.0.1), and mounts the share with `mount_webdav`, hidden from Finder. Then it works
with it as people do: copies, names in other scripts, folders, files with Finder tags, saving like
Mac apps do, a read-only and an upload-only share, a folder with many files, and switching sharing
off during a copy. After each change it looks into the vault's own folder.

macOS's client has no TLS 1.3, so Finder needs the switch for older encryption (docs/LOCAL_SHARING.md,
section 10). It also asks a person about the certificate, and no test can answer that. So a small relay
on 127.0.0.1 adds the encryption, with macOS's own `openssl`, after it has compared the fingerprint:
TLS 1.2 for a short part, and TLS 1.3 for the rest.

Touches nothing else: no Google Drive, no ~/LockTight, no existing vault, no other network. All of it
is removed at the end. The first run from a terminal app may make macOS ask whether that app may
access files on a network volume; allow it (System Settings > Privacy & Security > Files & Folders).
"""
import json, os, pty, re, secrets, select, shutil, signal, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LT = os.environ.get("LT") or os.path.join(ROOT, "target/release/locktight")
OPENSSL = "/usr/bin/openssl"
MIB = 1 << 20
passed, failed = 0, 0


def section(name):
    print(f"\n== {name}", flush=True)


def check(what, ok, why=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(f"  {'ok  ' if ok else 'FAIL'} {what}{'' if ok or not why else ': ' + str(why)[:300]}", flush=True)
    return ok


def sh(*cmd, **kw):
    """Runs a command. Returns its error text, or None if it went well."""
    r = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, **kw)
    return None if r.returncode == 0 else (r.stderr.strip() or f"exit code {r.returncode}")


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)
    return path


def arrives(path, data):
    """macOS shows a change that another device made after a second or two."""
    return wait_for(lambda: os.path.exists(path) and read(path) == data, 10)


def wait_for(what, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if what():
            return True
        time.sleep(0.1)
    return False


class Vault:
    """An unlocked throwaway vault, as the app runs it."""

    def __init__(self, w, source):
        self.env = dict(os.environ, LOCKTIGHT_HOME=f"{w}/home")
        self.pw = f"Throwaway-{secrets.token_hex(12)}!"
        self.mnt = f"{w}/vault"
        os.makedirs(f"{w}/drive")
        os.makedirs(self.mnt)
        self.tool("init", "--backend", f"local:{w}/drive", "--blob-size", "4MiB", "--kdf-memory-mib", "8",
                  "--save-kit", f"{w}/kit.txt", NEW_PASSPHRASE=self.pw)
        self.tool("put", source, "-y", PASSPHRASE=self.pw)
        self.p = subprocess.Popen([LT, "--stdin-secrets", "mount", "--at", self.mnt, "--app", "--nobrowse"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=self.env)
        self.p.stdin.write(f"PASSPHRASE={self.pw}\n\n")
        self.p.stdin.flush()
        self.sock = None
        while self.sock is None:
            line = self.p.stdout.readline()
            if not line:
                sys.exit("the vault did not open")
            if line.startswith("{"):
                self.sock = json.loads(line).get("socket")

    def tool(self, *args, **secret):
        text = "".join(f"{k}={v}\n" for k, v in secret.items()) + "\n"
        r = subprocess.run([LT, "--stdin-secrets", *args], input=text, text=True, env=self.env, capture_output=True)
        if r.returncode:
            sys.exit(f"locktight {args[0]}: {r.stderr}")

    def ask(self, **question):
        """One question to Local Sharing, as the app asks it."""
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(60)
            s.connect(self.sock)
            s.sendall((json.dumps({"cmd": "sharing", "ask": question}) + "\n").encode())
            answer = b""
            while not answer.endswith(b"\n"):
                part = s.recv(1 << 16)
                if not part:
                    break
                answer += part
        r = json.loads(answer)
        if r.get("error"):
            sys.exit(f"sharing, {question['do']}: {r['error']}")
        return r.get("data", r)

    def lock(self):
        if self.p.poll() is None:
            self.p.stdin.close()
            try:
                self.p.wait(30)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()


class Relay:
    """Plain connections to 127.0.0.1 go on encrypted to LockTight."""

    slow = False
    on = True  # off: takes no more connections, like LockTight when sharing is off
    tls = "-tls1_3"

    def __init__(self, port):
        self.to = f"127.0.0.1:{port}"
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def fingerprint(self):
        shown = subprocess.run([OPENSSL, "s_client", "-tls1_3", "-connect", self.to], stdin=subprocess.DEVNULL,
                               capture_output=True).stdout
        r = subprocess.run([OPENSSL, "x509", "-noout", "-fingerprint", "-sha256"], input=shown, capture_output=True)
        return r.stdout.decode().strip().partition("=")[2]

    def serve(self):
        while self.on:
            if select.select([self.listener], [], [], 0.1)[0]:
                c, _ = self.listener.accept()
                threading.Thread(target=self.one, args=(c,), daemon=True).start()
        self.listener.close()

    def one(self, c):
        p = subprocess.Popen([OPENSSL, "s_client", "-quiet", self.tls, "-connect", self.to], bufsize=0,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        def back():
            try:
                while data := p.stdout.read(1 << 16):
                    c.sendall(data)
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        threading.Thread(target=back, daemon=True).start()
        try:
            while data := c.recv(1 << 16):
                if self.slow:
                    time.sleep(len(data) / (2 * MIB))
                data = memoryview(data)
                while data:
                    data = data[p.stdin.write(data):]
        except OSError:
            pass
        p.kill()
        p.wait()
        c.close()


def mount(url, where, user, password):
    """`mount_webdav` asks for the name and the password on a terminal."""
    os.makedirs(where, exist_ok=True)
    pid, fd = pty.fork()
    if pid == 0:
        os.execv("/sbin/mount_webdav", ["mount_webdav", "-i", "-S", "-o", "nobrowse", url, where])
    said, answers, end = "", [("username", user), ("password", password)], time.monotonic() + 30
    while time.monotonic() < end:
        if not select.select([fd], [], [], 0.5)[0]:
            continue
        try:
            part = os.read(fd, 1000)
        except OSError:
            part = b""
        if not part:
            break
        said += part.decode(errors="replace").lower()
        if answers and answers[0][0] in said:
            os.write(fd, f"{answers.pop(0)[1]}\n".encode())
    else:
        os.kill(pid, signal.SIGKILL)
    code = os.waitpid(pid, 0)[1]
    os.close(fd)
    return None if code == 0 else f"mount_webdav: {code}"


def curl(url, password, *more):
    """What macOS's own `curl` gets: the number of the answer, or 000 without a connection."""
    r = subprocess.run(["/usr/bin/curl", "-skK", "-", "-m", "20", "-o", "/dev/null", "-w", "%{http_code}", *more, url],
                       input=f'user = "sam:{password}"\n', capture_output=True, text=True)
    return r.stdout


def older_encryption(v, relay, w, port, password):
    """Finder has TLS 1.2 and nothing newer. It gets in while the person allows that."""
    section("Programs with TLS 1.2 and nothing newer, such as Finder")
    url, old = f"https://127.0.0.1:{port}/ro/Sub/hello.txt", ("--tls-max", "1.2")
    check("TLS 1.3 works without the switch", curl(url, password) == "200")
    check("TLS 1.2 does not", curl(url, password, *old) == "000")
    outcomes = [d["last_outcome"] for d in v.ask(do="devices", query={})["items"]]
    check("the app can say why", outcomes == ["old_tls"], outcomes)
    v.ask(do="set", change={"allow_tls12": True})
    check("with the switch it does", curl(url, password, *old) == "200")
    relay.tls, where = "-tls1_2", f"{w}/old"
    why = mount(f"http://127.0.0.1:{relay.port}/rw/", where, "sam", password)
    try:
        if check("macOS mounts a share with it", why is None and is_mounted(where), why):
            write(f"{where}/with TLS 1.2.txt", b"x" * 300_000)
            check("a file goes into the vault", arrives(f"{v.mnt}/Work/with TLS 1.2.txt", b"x" * 300_000))
            check("and one comes out", read(f"{where}/Sub/hello.txt") == b"hello\n")
    finally:
        unmount(where)
        relay.tls = "-tls1_3"
    os.unlink(f"{v.mnt}/Work/with TLS 1.2.txt")
    v.ask(do="set", change={"allow_tls12": False})
    check("without the switch it does not again", curl(url, password, *old) == "000" and curl(url, password) == "200")


def mounts():
    return subprocess.run(["/sbin/mount"], capture_output=True, text=True).stdout


def is_mounted(where):
    return f" on {where} " in mounts()


def unmount(where):
    if is_mounted(where):
        subprocess.run(["/usr/sbin/diskutil", "unmount", "force", where], capture_output=True, timeout=60)


# Saves a text twice, as most Mac apps do it: with a new file that takes the place of the old one.
SAVE = """
ObjC.import('Foundation');
function run([path, text]) {
  const files = $.NSFileManager.defaultManager, target = $.NSURL.fileURLWithPath(path), e = Ref();
  const dir = files.URLForDirectoryInDomainAppropriateForURLCreateError(99, 1, target, true, e);
  if (dir.isNil()) throw new Error('no temporary folder: ' + e[0].localizedDescription.js);
  const fresh = dir.URLByAppendingPathComponent(target.lastPathComponent);
  if (!$(text).writeToURLAtomicallyEncodingError(fresh, false, 4, e)) throw new Error(e[0].localizedDescription.js);
  if (!files.replaceItemAtURLWithItemAtURLBackupItemNameOptionsResultingItemURLError(target, fresh, $(), 0, null, e))
    throw new Error('not replaced: ' + e[0].localizedDescription.js);
  files.removeItemAtURLError(dir, null);
  const second = target.URLByDeletingLastPathComponent.URLByAppendingPathComponent('second.txt');
  if (!$(text).writeToURLAtomicallyEncodingError(second, true, 4, e)) throw new Error(e[0].localizedDescription.js);
}
"""


# `cp` does not hear that an upload has failed. macOS says it only to a program that waits for it.
COPY = """
import os, sys
with open(sys.argv[1], "rb") as old, open(sys.argv[2], "wb") as new:
    new.write(old.read())
    new.flush()
    os.fsync(new.fileno())
"""


def work_with(share, vault, tmp):
    section("Reading")
    check("a file is the same as in the vault", read(f"{share}/file 1.bin") == read(f"{vault}/file 1.bin"))
    check("a file in a folder", read(f"{share}/Sub/hello.txt") == b"hello\n")

    section("Writing")
    big, small = write(f"{tmp}/big.bin", os.urandom(30 * MIB)), write(f"{tmp}/small.txt", b"one\n")
    empty = write(f"{tmp}/empty.txt", b"")
    for path in (small, big, empty):
        name = os.path.basename(path)
        why = sh("cp", path, f"{share}/{name}")
        check(f"copy {name}", why is None and read(f"{vault}/{name}") == read(path), why)
    check("read it back", read(f"{share}/big.bin") == read(big))
    with open(f"{share}/small.txt", "a") as f:
        f.write("more\n")
    check("add to a file", arrives(f"{vault}/small.txt", b"one\nmore\n"))
    with open(f"{share}/big.bin", "r+b") as f:
        f.seek(MIB + 5)
        f.write(b"XYZ")
    want = bytearray(read(big))
    want[MIB + 5:MIB + 8] = b"XYZ"
    check("change a few bytes of a big file", arrives(f"{vault}/big.bin", want))
    write(f"{share}/empty.txt", b"no longer")
    check("fill an empty file", arrives(f"{vault}/empty.txt", b"no longer"))

    section("Names")
    for name in ("with spaces", "Ümläut é", "100% sure", "a#b?c", "x & <y>", "한글 파일", "smile 😀", "semi;colon=1,2",
                 "plus+plus", "quote'\"s"):
        why = (sh("cp", small, f"{share}/{name}.txt")
               or (None if os.path.exists(f"{vault}/{name}.txt") else "not in the vault")
               or sh("mv", f"{share}/{name}.txt", f"{share}/new {name}.txt")
               or (None if read(f"{vault}/new {name}.txt") == b"one\n" else "wrong after the new name")
               or sh("rm", f"{share}/new {name}.txt")
               or (None if not os.path.exists(f"{vault}/new {name}.txt") else "still in the vault"))
        check(f"create, rename and delete {name}.txt", why is None, why)

    section("Folders")
    why = sh("mkdir", f"{share}/New folder") or sh("mv", f"{share}/small.txt", f"{share}/New folder/small.txt")
    check("move a file into a new folder", why is None and os.path.isfile(f"{vault}/New folder/small.txt"), why)
    why = sh("cp", empty, f"{share}/other.txt") or sh("mv", "-f", f"{share}/other.txt", f"{share}/New folder/small.txt")
    check("replace a file by moving another one", why is None and arrives(f"{vault}/New folder/small.txt", b""), why)
    why = sh("mv", f"{share}/New folder", f"{share}/Old folder")
    check("rename the folder", why is None and os.path.isfile(f"{vault}/Old folder/small.txt"), why)
    check("a folder with something in it is not removed", sh("rmdir", f"{share}/Old folder") is not None)
    why = sh("rm", "-r", f"{share}/Old folder")
    check("delete it with what is in it", why is None and not os.path.exists(f"{vault}/Old folder"), why)

    section("Files with Finder tags and other extra data")
    os.makedirs(f"{tmp}/tree/sub")
    for path in (f"{tmp}/tagged.txt", f"{tmp}/tree/a.txt", f"{tmp}/tree/sub/b.txt"):
        write(path, b"tagged\n")
        sh("xattr", "-w", "com.apple.metadata:_kMDItemUserTags", '("Red\n6")', path)
        sh("xattr", "-w", "com.example.note", "a note", path)
    for how, name in ((["cp", "-p"], "tagged.txt"), (["ditto"], "tagged.txt"), (["cp", "-R"], "tree"), (["ditto"], "tree")):
        to = f"{how[0]} {name}"
        why = sh(*how, f"{tmp}/{name}", f"{share}/{to}")
        there = [f"{vault}/{to}"] if name != "tree" else [f"{vault}/{to}/a.txt", f"{vault}/{to}/sub/b.txt"]
        check(f"{' '.join(how)} {name}", why is None and all(read(p) == b"tagged\n" for p in there), why)

    section("Saving like Mac apps do")
    write(f"{share}/doc.txt", b"old")
    why = sh("/usr/bin/osascript", "-l", "JavaScript", "-e", SAVE, f"{share}/doc.txt", "new text")
    check("both ways of saving", why is None, why)
    check("the vault has the new text", all(arrives(f"{vault}/{n}.txt", b"new text") for n in ("doc", "second")))
    names = {"Sub", "file 1.bin", "file 2.bin", "big.bin", "empty.txt", "cp tagged.txt", "ditto tagged.txt", "cp tree",
             "ditto tree", "doc.txt", "second.txt"}
    left = {n for d in (vault, f"{vault}/cp tree", f"{vault}/ditto tree") for n in os.listdir(d)}
    check("nothing else is left in the vault", left == names | {"a.txt", "sub"}, left ^ (names | {"a.txt", "sub"}))

    section("A file that a program on this Mac has open")
    write(f"{vault}/base.db", b"what the program writes")
    with open(f"{vault}/base.db", "r+b"):
        for what, *how in (("replace it", "cp", small), ("put another file in its place", "mv", "-f", f"{share}/doc.txt")):
            why = sh(*how, f"{share}/base.db")
            check(f"another device cannot {what}", why is not None and "busy" in why, why)
        why = sh("rm", "-f", f"{share}/base.db")
        check("or delete it", why is not None and read(f"{vault}/base.db") == b"what the program writes", why)
    why = sh("cp", small, f"{share}/base.db")
    check("once it is closed, it can", why is None and arrives(f"{vault}/base.db", b"one\n"), why)

    section("Changes on this Mac")
    write(f"{vault}/from here.txt", b"from here")
    seen = wait_for(lambda: "from here.txt" in os.listdir(share), 70)
    check("a new file shows up on the share", seen and read(f"{share}/from here.txt") == b"from here")


def run(w):
    source, tmp = f"{w}/Work", f"{w}/tmp"
    os.makedirs(f"{source}/Sub")
    os.makedirs(tmp)
    for i in (1, 2):
        write(f"{source}/file {i}.bin", os.urandom(200_000))
    write(f"{source}/Sub/hello.txt", b"hello\n")
    section("A throwaway vault that shares one folder")
    v = Vault(w, source)
    points = {slug: f"{w}/{slug}" for slug in ("rw", "ro", "drop")}
    try:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        v.ask(do="set", change={"port": port, "bind_interfaces": ["lo0"]})
        password = secrets.token_hex(12)
        for slug, mode in (("rw", "read_write"), ("ro", "read_only"), ("drop", "drop_box")):
            v.ask(do="share", share={"slug": slug, "root_path": "/Work", "mode": mode, "username": "sam",
                                     "password": password})
        for address in ("127.0.0.1", "::1"):
            v.ask(do="allow", address=address)
        state = v.ask(do="turn", on=True)
        relay = Relay(port)
        if not check("the certificate is the one that the app shows",
                     relay.fingerprint() == state["certificate"]["fingerprint"]):
            return
        older_encryption(v, relay, w, port, password)
        section("macOS's client with TLS 1.3")
        for slug, where in points.items():
            why = mount(f"http://127.0.0.1:{relay.port}/{slug}/", where, "sam", password)
            if not check(f"macOS mounts the share {slug}", why is None and is_mounted(where), why):
                return
        vault = f"{v.mnt}/Work"
        work_with(points["rw"], vault, tmp)

        section("Read-only and upload-only shares")
        lines = {slug: next(m for m in mounts().splitlines() if f" on {p} " in m) for slug, p in points.items()}
        check("macOS mounts only Read/Write for writing",
              [("read-only" in lines[slug]) for slug in ("rw", "ro", "drop")] == [False, True, True])
        check("the read-only one can be read", read(f"{points['ro']}/Sub/hello.txt") == b"hello\n")
        check("and not changed", sh("cp", f"{tmp}/small.txt", f"{points['ro']}/x.txt") is not None)
        check("the upload-only one looks empty", os.listdir(points["drop"]) == [])

        section("A folder with 500 files")
        os.mkdir(f"{vault}/Many")
        for i in range(500):
            write(f"{vault}/Many/file number {i}.txt", b"")
        start = time.monotonic()
        many = os.listdir(f"{points['ro']}/Many")
        check(f"all are listed, in {(time.monotonic() - start) * 1000:.0f} ms", len(many) == 500, len(many))

        section("Switched off during a copy")
        relay.slow = True
        copy = subprocess.Popen([sys.executable, "-c", COPY, f"{tmp}/big.bin", f"{points['rw']}/late.bin"],
                                stderr=subprocess.PIPE)
        wait_for(lambda: v.ask(do="state").get("connected", 1) and os.path.exists(f"{vault}/late.bin"))
        time.sleep(1.5)
        going = copy.poll() is None
        start = time.monotonic()
        v.ask(do="turn", on=False)
        took = time.monotonic() - start
        relay.on = False
        check(f"it is off after {took * 1000:.0f} ms", going and took < 3, "the copy was already over")
        try:
            check("the copy fails", copy.wait(40) != 0)
        except subprocess.TimeoutExpired:
            copy.kill()
            check("the copy fails", False, "it still waits after 40 s")
        size = os.path.getsize(f"{vault}/late.bin") if os.path.exists(f"{vault}/late.bin") else 0
        check("no half file is in the vault", size == 0, f"{size} bytes")
        with socket.socket() as s:
            check("nothing listens any more", s.connect_ex(("127.0.0.1", port)) != 0)
    finally:
        for where in points.values():
            unmount(where)
        v.lock()
        unmount(v.mnt)
        shutil.rmtree(f"{w}/home", ignore_errors=True)


def main():
    if not os.access(LT, os.X_OK):
        sys.exit(f"{LT} is not there. Build it first: cargo build --release -p locktight-cli")
    w = os.path.realpath(tempfile.mkdtemp(prefix="locktight-sharing-"))
    try:
        run(w)
    finally:
        if re.search(rf" on {re.escape(w)}/", mounts()):
            print(f"macOS still lists a test volume in {w}. Remove it with: diskutil unmount force")
        else:
            shutil.rmtree(w, ignore_errors=True)
    print(f"\n== Result: {passed} passed, {failed} failed")
    sys.exit(failed > 0 or passed == 0)


if __name__ == "__main__":
    main()
