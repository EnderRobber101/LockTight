#!/usr/bin/env python3
"""A vault and a backup with very many files: how long the usual steps take and how much memory.

  LT=target/release/locktight scripts/scale-test.py              # 100,000 files
  FILES=300000 STEPS=vault,finder,backup scripts/scale-test.py

A folder on this Mac plays Google Drive, so the times are LockTight's own work, without any
Internet. Everything is in a temporary folder and is removed at the end. Contents are compared,
so this is a test too: it fails when something is missing or not right.

LT must be a build with test tools (cargo build --release -p locktight-cli --features
locktight-cli/test-tools): only that can make a backup without the slow key derivation.
"""

import json, os, pathlib, random, re, shutil, socket, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
LT = os.environ.get("LT", str(ROOT / "target/release/locktight"))
FILES = int(os.environ.get("FILES", 100_000))
STEPS = os.environ.get("STEPS", "vault,finder,backup").split(",")
W = pathlib.Path(tempfile.mkdtemp(prefix="locktight-scale-")).resolve()
PW = "Scale-Test-Passphrase!"
ENV = {
    **{k: v for k, v in os.environ.items() if not k.startswith("LOCKTIGHT_")},
    "LOCKTIGHT_HOME": str(W / "home"),
    "LOCKTIGHT_PASSPHRASE": PW,
    "LOCKTIGHT_INSECURE_FAST_KDF": "1",
    "LOCKTIGHT_TOKEN_FILE": str(W / "no token"),
    # A quarter of what a thread normally gets, so that a need for more shows every time.
    "RUST_MIN_STACK": str(512 << 10),
}
rows, wrong = [], []


def note(what, secs, mib=None, more=""):
    rows.append((what, secs, mib))
    print(f"  {what:58} {secs:8.2f} s  {f'{mib:6.0f} MiB' if mib is not None else ' ' * 10}  {more}", flush=True)


def lt(*args, what=None, limit=1800):
    """Run a command and note its time and its peak memory."""
    t = time.time()
    p = subprocess.run(["/usr/bin/time", "-l", LT, *map(str, args)], env=ENV, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=limit)
    secs = time.time() - t
    m = re.search(r"(\d+)\s+peak memory footprint", p.stderr)
    if p.returncode:
        said = re.split(r"\s+[\d.]+ real", p.stderr)[0]
        wrong.append(f"{' '.join(map(str, args))[:90]}: exit {p.returncode}: {said[-500:]}")
    if what:
        note(what, secs, int(m.group(1)) / 2**20 if m else None)
    return p.stdout


def make_files(top):
    """Six in ten files in folders of 200, the rest in one folder."""
    rng = random.Random(1)
    n = 0
    for d in range(FILES * 6 // 10 // 200):
        at = top / "tree" / f"{d // 50:03}" / f"folder {d:05}"
        at.mkdir(parents=True)
        for i in range(200):
            (at / f"photo {i:04}.txt").write_bytes(rng.randbytes(rng.choice([0, 40, 900, 4000, 9000])))
            n += 1
    at = top / "flat"
    at.mkdir()
    while n < FILES:
        (at / f"entry {n:07}.txt").write_bytes(rng.randbytes(rng.choice([0, 40, 900, 4000, 9000])))
        n += 1


def same(a, b):
    """Whether two folders have the same files with the same contents."""
    r = subprocess.run(["diff", "-rq", a, b], capture_output=True, text=True)
    if r.returncode:
        wrong.append(f"{a} and {b} differ: {r.stdout[:400]}")


class Finder:
    """The vault is open (hidden from Finder), and this is what the app asks it."""

    def __init__(self):
        t = time.time()
        self.at = W / "mnt"
        self.run = subprocess.Popen(
            [LT, "--stdin-secrets", "mount", "--app", "--at", self.at, "--nobrowse"],
            env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(W / "mount.err", "w"), text=True,
        )
        self.run.stdin.write(f"PASSPHRASE={PW}\n\n")
        self.run.stdin.flush()
        self.socket = json.loads(self.run.stdout.readline())["socket"]
        self.took("open the vault in Finder", t)

    def took(self, what, since):
        mib = subprocess.run(["footprint", str(self.run.pid)], capture_output=True, text=True).stdout
        m = re.search(r"Footprint: ([\d.]+) (KB|MB|GB)", mib)
        note(what, time.time() - since, float(m.group(1)) * {"KB": 1 / 1024, "MB": 1, "GB": 1024}[m.group(2)] if m else None, "(memory: now)")

    def ask(self, cmd, **more):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(900)
        s.connect(self.socket)
        s.sendall(json.dumps({"cmd": cmd, **more}).encode() + b"\n")
        b = b""
        while not b.endswith(b"\n"):
            c = s.recv(1 << 20)
            if not c:
                break
            b += c
        r = json.loads(b or b'{"ok": false, "error": "no answer"}')
        if not r["ok"]:
            wrong.append(f"{cmd}: {r.get('error')}")
        return r.get("data") or {}

    def timed(self, what, cmd, **more):
        t = time.time()
        r = self.ask(cmd, **more)
        self.took(what, t)
        return r

    def upload(self, what, path, dest):
        t = time.time()
        plan = self.ask("upload_plan", paths=[str(path)], dest=dest)
        planned = time.time() - t
        self.ask("upload", token=plan["token"])
        slowest = 0
        while True:
            a = time.time()
            d = self.ask("status")
            slowest = max(slowest, time.time() - a)
            if not d["job"]:
                break
            time.sleep(0.02)
        if not (d["last_job"] or {}).get("ok"):
            wrong.append(f"{what}: {d['last_job']}")
        self.took(f"{what} (preview {planned:.1f} s, slowest status {slowest:.2f} s)", t)

    def close(self):
        t = time.time()
        self.run.stdin.close()
        if self.run.wait(120):
            wrong.append(f"the vault's process: {(W / 'mount.err').read_text()[-600:]}")
        note("lock it", time.time() - t)


def vault():
    print("The vault, command by command")
    lt("init", "--backend", f"local:{W}/drive", "--kdf-memory-mib", 8, "--save-kit", W / "kit.txt")
    lt("put", src, "--to", "/", "-y", what=f"upload {FILES:,} files")
    one = W / "one.txt"
    one.write_text("one more")
    lt("put", one, "-y", what="upload one more")
    one.write_text("another one")
    lt("put", one, "-y", what="upload it again, changed")
    lt("put", src, "--to", "/", "-y", what=f"upload the same {FILES:,} files again: nothing to do")
    lt("ls", "/src/flat", what="list the big folder")
    lt("status", what="status")
    lt("storage", what="storage overview")
    lt("inspect", what="what Google sees")
    lt("mv", "/src/tree", "/moved", "-y", what="move a folder with six in ten files")
    lt("mv", "/moved", "/src/tree", "-y")
    lt("rm", "/src/flat", "-r", "-y", what="delete the big folder")
    lt("undelete", "/src/flat", "-y", what="bring it back")
    lt("rm", "/one.txt", "-y")
    lt("gc", "--older-than", "0d", "-y", what="clean up")
    lt("verify", what="quick check")
    lt("check", "-y", what="full check")
    lt("get", "/src", W / "got", what="download everything")
    got = W / "got" / "src" if (W / "got" / "src").is_dir() else W / "got"
    same(src, got)
    shutil.rmtree(W / "got")
    db = max((W / "home" / "vaults").rglob("catalog.db"), key=lambda p: p.stat().st_size)
    snaps = sorted((p.stat().st_size for p in (W / "drive").rglob("*") if p.is_file()))
    print(f"  the file list is {db.stat().st_size / 2**20:.0f} MiB here; {len(snaps)} files in storage, {sum(snaps) / 2**20:.0f} MiB")


def finder():
    print("The vault, open in Finder")
    f = Finder()
    try:
        f.timed("status", "status")
        f.timed("changes to upload", "changes")
        f.timed("storage overview", "storage")
        f.timed("what Google sees", "inspect")
        f.timed("deleted files", "deleted")
        one = W / "two.txt"
        one.write_text("from the app")
        f.upload("upload one file", one, "/")
        one.write_text("from the app again")
        f.upload("upload it again, changed", one, "/")
        f.timed("look for changes of other Macs", "sync")
    finally:
        f.close()


def backup():
    print("A backup")
    keys = W / "keys"
    keys.mkdir()
    lt("backup", "init", "--target", f"local:{W}/drive2", "--folder", src, "--key-folder", keys)
    key = next(keys.iterdir())
    lt("backup", "verify-key", key)
    lt("backup", "run", what=f"first backup of {FILES:,} files")
    lt("backup", "run", what="again, nothing changed")
    changed = src / "flat" / "a new one.txt"
    changed.write_text("new")
    lt("backup", "run", what="again, one new file")
    lt("backup", "status", what="status")
    lt("backup", "versions", "--key-file", key, what="list the versions")
    lt("backup", "restore", "--key-file", key, "--to", W / "back", what="restore everything")
    got = next(p for p in (W / "back").rglob("flat")).parent
    same(src, got)
    shutil.rmtree(W / "back")
    changed.unlink()


ok = False
try:
    src = W / "src"
    src.mkdir()
    t = time.time()
    make_files(src)
    size = sum(p.stat().st_size for p in src.rglob("*") if p.is_file())
    print(f"{FILES:,} files, {size / 2**20:.0f} MiB, made in {time.time() - t:.0f} s, in {W}")
    for s in STEPS:
        {"vault": vault, "finder": finder, "backup": backup}[s]()
    ok = not wrong
finally:
    for x in wrong:
        print(f"WRONG {x}")
    print("PASS" if ok else f"FAIL; kept: {W}")
    if ok:
        shutil.rmtree(W)
sys.exit(0 if ok else 1)
