#!/usr/bin/env python3
"""Many `locktight` commands at once on one vault and one backup, as from several Terminal windows,
the app and a schedule. Then the vault is open in Finder (hidden), and many requests like the app's
come at once. The vault is a throwaway one in a temporary folder.

  LT=target/release/locktight scripts/at-once-test.py     # 1 to 2 minutes
  SEED=7 WORKERS=8 STEPS=40 scripts/at-once-test.py

Each worker has a folder of its own in the vault and knows what must be in it. A command either
does what it was asked or says why not, in words that fit. At the end everything that was accepted
is there and right, the whole vault and the backup are checked, and no lock is left behind.

It needs 8 GiB of free space where temporary files go (TMPDIR), of which it uses very little:
LockTight leaves up to 5 GiB of a disk alone, and what it refuses for that would look wrong here.

LT must be a build with test tools (cargo build --release -p locktight-cli --features
locktight-cli/test-tools): only that can make a backup without the slow key derivation.
"""

import collections, json, os, pathlib, random, re, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
LT = os.environ.get("LT", str(ROOT / "target/release/locktight"))
SEED = int(os.environ.get("SEED", random.randrange(10**6)))
WORKERS = int(os.environ.get("WORKERS", 6))
STEPS = int(os.environ.get("STEPS", 25))
W = pathlib.Path(tempfile.mkdtemp(prefix="locktight-at-once-")).resolve()
PW = "At-Once-Test-Passphrase!"
ENV = {
    **{k: v for k, v in os.environ.items() if not k.startswith("LOCKTIGHT_")},
    "LOCKTIGHT_HOME": str(W / "home"),
    "LOCKTIGHT_PASSPHRASE": PW,
    "LOCKTIGHT_NEW_PASSPHRASE": PW,
    "LOCKTIGHT_INSECURE_FAST_KDF": "1",
    "LOCKTIGHT_TOKEN_FILE": str(W / "no token"),
    # A quarter of what a thread normally gets, so that a need for more shows every time.
    "RUST_MIN_STACK": str(512 << 10),
    # Every change waits 2 seconds, in case another Mac begins one in the same moment. There is none.
    "LOCKTIGHT_TEST_SETTLE_MS": "20",
}
# Another command has the vault, or has just changed what this one was about to do.
FITS = [
    "another LockTight operation is changing this vault on this Mac",
    "changed since the preview",
    "this Mac is backing up right now",
    "a check of this vault is already running",
    "is running; try again when it is done",
]
if shutil.disk_usage(W).free < 8 << 30:
    W.rmdir()
    sys.exit(f"{W.parent} has less than 8 GiB of free space, see the start of this script")
began = time.time()


def took(what):
    print(f"{time.time() - began:5.0f} s  {what}", flush=True)


said = collections.Counter()
wrong = []
lock = threading.Lock()
starting = threading.Lock()


def lt(*args, ok=False, also="another LockTight operation"):
    p = subprocess.run([LT, *map(str, args)], env=ENV, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    text = (p.stderr.strip() or p.stdout.strip()).split("\n")[-1]
    if p.returncode and (ok or not any(f in p.stdout + p.stderr for f in [also, *FITS])):
        with lock:
            wrong.append(f"{' '.join(map(str, args))[:90]}: exit {p.returncode}: {(p.stdout + p.stderr).strip()[-600:]}")
    with lock:
        said[(args[0] if args[0] != "backup" else f"backup {args[1]}", re.sub(r"[0-9a-f]{8,}|\d+", "N", text)[:130] if p.returncode else "done")] += 1
    return p


class Worker(threading.Thread):
    def __init__(self, n):
        super().__init__()
        self.n, self.rng = n, random.Random(SEED * 100 + n)
        self.at, self.want, self.made = f"/w{n}", {}, 0
        self.tmp = W / f"w{n}"
        self.tmp.mkdir()

    def change(self, *args):
        """A change, again and again until nothing else is in the way."""
        for _ in range(40):
            p = lt(*args)
            if p.returncode == 0:
                return True
            time.sleep(self.rng.random() * 0.3)
        return False

    def path(self):
        return self.rng.choice(sorted(self.want)) if self.want else None

    def run(self):
        for _ in range(STEPS):
            try:
                self.step()
            except Exception as e:
                with lock:
                    wrong.append(f"worker {self.n}: {e!r}")
                return

    def step(self):
        what = self.rng.random()
        path = self.path()
        if what < 0.45 or not path:
            new = {}
            for _ in range(self.rng.choice([1, 1, 3])):
                again = path and self.rng.random() < 0.3
                name = path.rsplit("/", 1)[1] if again else f"f{self.made}"
                self.made += 1
                data = self.rng.randbytes(self.rng.choice([0, 10, 5000, 300000, 1500000]))
                (self.tmp / name).write_bytes(data)
                new[name] = data
            if self.change("put", *[self.tmp / n for n in new], "--to", self.at, "-y"):
                self.want.update({f"{self.at}/{n}": d for n, d in new.items()})
        elif what < 0.6:
            if self.change("rm", path, "-y"):
                self.want.pop(path)
        elif what < 0.7:
            to = f"{self.at}/m{self.made}"
            self.made += 1
            if self.change("mv", path, to, "-y"):
                self.want[to] = self.want.pop(path)
        else:
            to = self.tmp / "got"
            to.unlink(missing_ok=True)
            p = lt("get", path, to)
            # It downloads what another command may be moving to another blob in this moment.
            if p.returncode == 0 and to.read_bytes() != self.want[path]:
                with lock:
                    wrong.append(f"get {path} gave something else")


def everybody_else():
    rng = random.Random(SEED)
    jobs = [("gc", "-y"), ("defrag", "-y"), ("verify",), ("check", "-y"), ("ls", "/"), ("status",), ("storage",),
            ("inspect",), ("sync",), ("repair", "-y"), ("vaults",), ("name", "a name"),
            ("passwd", "--kdf-memory-mib", 8), ("backup", "run"), ("backup", "status"), ("backup", "run"), ("parity",)]
    while any(w.is_alive() for w in workers):
        lt(*rng.choice(jobs))


class Finder:
    """The vault is open, and this is the socket that the app talks to."""

    # Another request runs, or this one is about something that has changed since.
    FITS = [
        "is running; try again when it is done",
        "changed since the preview",
        "not the newest preview any more",
        "no check is running",
        "is not pinned",  # another worker was faster
    ]

    def __init__(self):
        self.at = W / "mnt"
        self.run = subprocess.Popen(
            [LT, "--stdin-secrets", "mount", "--app", "--at", self.at, "--nobrowse"],
            env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(W / "mount.err", "w"), text=True,
        )
        self.run.stdin.write(f"PASSPHRASE={PW}\n\n")
        self.run.stdin.flush()
        self.socket = json.loads(self.run.stdout.readline())["socket"]
        self.want, self.said = {}, collections.Counter()
        self.ever = collections.defaultdict(set)
        self.started = 0
        self.at_first = self.opened()

    def opened(self):
        """How many files and connections its process has open."""
        p = subprocess.run(["lsof", "-n", "-P", "-p", str(self.run.pid)], capture_output=True, text=True)
        return len(p.stdout.splitlines())

    def ask(self, cmd, ok=False, **more):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(120)
        s.connect(self.socket)
        s.sendall(json.dumps({"cmd": cmd, **more}).encode() + b"\n")
        b = b""
        while not b.endswith(b"\n"):
            c = s.recv(1 << 20)
            if not c:
                break
            b += c
        r = json.loads(b or b'{"ok": false, "error": "no answer"}')
        error = r.get("error") or ""
        if not r["ok"] and (ok or not any(f in error for f in self.FITS)):
            with lock:
                wrong.append(f"{cmd} {more}: {error}")
        with lock:
            self.said[(cmd, "done" if r["ok"] else re.sub(r"[0-9a-f]{8,}|\d+", "N", error)[:130])] += 1
        return r

    def start(self, cmd, **more):
        """Start a job. Says which one it is, or 0."""
        with starting:
            if not self.ask(cmd, **more)["ok"]:
                return 0
            self.started += 1
            return self.started

    def job_done(self, job):
        """Wait until the job ends. What became of it, if no other one has started since."""
        end = time.time() + 120
        while time.time() < end:
            with starting:
                d = self.ask("status")["data"]
                if self.started != job:
                    return None
                if not d["job"]:
                    return d["last_job"]
            time.sleep(0.05)
        raise TimeoutError(job)

    def uploads(self, n):
        rng = random.Random(SEED * 1000 + n)
        for i in range(STEPS):
            name = f"u{n}-{i}" if rng.random() < 0.7 else f"u{n}-0"
            f, path = W / name, f"/finder/{name}"
            data = rng.randbytes(rng.choice([10, 5000, 300000, 1500000]))
            f.write_bytes(data)
            with lock:
                self.ever[path].add(data)
            for _ in range(100):
                plan = self.ask("upload_plan", paths=[str(f)], dest="/finder")
                job = plan["ok"] and self.start("upload", token=plan["data"]["token"])
                if job:
                    last = self.job_done(job)
                    done = last and last["ok"]
                    if last and not done and not any(w in last["message"] for w in self.FITS):
                        with lock:
                            wrong.append(f"upload of {name}: {last}")
                    if done or last is None:
                        got = W / f"back{n}"
                        got.unlink(missing_ok=True)
                        r = lt("get", path, got, ok=done, also="not found")
                        there = r.returncode == 0 and got.read_bytes() == data
                        if done and not there:
                            with lock:
                                wrong.append(f"{name} was uploaded, and is not there")
                        if there:
                            with lock:
                                self.want[path] = data
                            break
                time.sleep(rng.random() * 0.2)
            else:
                with lock:
                    wrong.append(f"{name} never got its turn")

    def others(self, n):
        rng = random.Random(SEED * 1000 + 500 + n)
        while any(t.is_alive() for t in self.uploaders):
            what = rng.randrange(14)
            with lock:
                known = sorted(self.want)
            path = rng.choice(known) if known else "/"
            if what == 0:
                self.ask("pin", path=path)
            elif what == 1:
                pins = self.ask("pins")
                if pins["ok"] and pins["data"]["pins"]:
                    self.ask("unpin", path=rng.choice(pins["data"]["pins"]))
            elif what == 2:
                self.ask("mode", mode=rng.choice(["slow", "normal", "fast"]))
            elif what == 3:
                plan = self.ask("cleanup_plan", older_than_days=0, repack=True)
                if plan["ok"]:
                    self.start("cleanup", token=plan["data"]["token"], older_than_days=0, repack=True)
            elif what == 4:
                if self.start("check_start"):
                    time.sleep(rng.random() * 0.3)
                    self.ask("check_pause")
            elif what == 5:
                plan = self.ask("repair_plan")
                if plan["ok"] and plan["data"].get("token"):
                    self.start("repair", token=plan["data"]["token"])
            elif what == 6:
                self.ask("name", set=f"name {rng.randrange(9)}")
            elif what == 7:
                self.ask("passwd", current=PW, new=PW)
            elif what == 8:
                to = W / f"got{n}"
                to.unlink(missing_ok=True)
                p = lt("get", path, to) if known else None
                if p and p.returncode == 0 and to.read_bytes() not in self.ever[path]:
                    with lock:
                        wrong.append(f"get {path} gave something else")
            elif what == 9:
                lt(*rng.choice([("ls", "/"), ("status",), ("verify",), ("storage",), ("backup", "run"), ("vaults",)]))
            else:
                self.ask(["storage", "inspect", "deleted", "changes", "parity"][what - 10 if what < 14 else 0])

    def close(self):
        """Lock the vault, as when the app is quit."""
        self.run.stdin.close()
        try:
            code = self.run.wait(60)
            if code:
                wrong.append(f"the vault's process ended with {code}: {(W / 'mount.err').read_text()[-600:]}")
        except subprocess.TimeoutExpired:
            wrong.append("the vault does not lock")
            subprocess.run(["umount", "-f", self.at], capture_output=True)
            self.run.kill()

    def go(self):
        self.uploaders = [threading.Thread(target=self.uploads, args=[n]) for n in range(2)]
        rest = [threading.Thread(target=self.others, args=[n]) for n in range(WORKERS - 1)]
        for t in self.uploaders + rest:
            t.start()
        for t in self.uploaders + rest:
            t.join()
        if self.run.poll() is not None:
            raise RuntimeError(f"the vault's process ended: {(W / 'mount.err').read_text()[-600:]}")
        self.job_done(self.started)
        time.sleep(1)
        if (now := self.opened()) > self.at_first + 20:
            wrong.append(f"the open vault had {self.at_first} files open at first, and {now} at the end")
        print("What the open vault said:")
        for (cmd, text), n in sorted(self.said.items()):
            print(f"  {n:4} {cmd:14} {text}")


print(f"seed {SEED}, {WORKERS} workers, {STEPS} steps each, in {W}")
ok = False
try:
    lt("init", "--backend", f"local:{W}/drive", "--blob-size", "1MiB", "--kdf-memory-mib", 8, "--parity", "3+2", "--save-kit", W / "kit.txt", ok=True)
    docs = W / "docs"
    docs.mkdir()
    for i in range(20):
        (docs / f"d{i}").write_bytes(random.Random(i).randbytes(40000))
    (W / "keys").mkdir()
    lt("backup", "init", "--target", f"local:{W}/drive", "--folder", docs, "--key-folder", W / "keys", "--blob-size", "1MiB", ok=True)
    key = next((W / "keys").iterdir())
    lt("backup", "verify-key", key, ok=True)
    if wrong:
        sys.exit("\n".join(wrong))
    workers = [Worker(n) for n in range(WORKERS)]
    others = [threading.Thread(target=everybody_else) for _ in range(2)]
    for t in workers + others:
        t.start()
    for t in workers + others:
        t.join()
    took(f"{sum(said.values())} commands at once")
    finder = Finder()
    try:
        finder.go()
    finally:
        finder.close()
    took(f"{sum(finder.said.values())} requests to the open vault")
    print("What the commands said:")
    for (cmd, text), n in sorted(said.items()):
        print(f"  {n:4} {cmd:14} {text}")
    # Nothing is left that has to be finished or that is in the way.
    for args in [("sync",), ("verify", "--full"), ("check", "-y"), ("gc", "-y"), ("verify", "--full"), ("backup", "run")]:
        p = lt(*args, ok=True)
        if args[0] == "check" and "damaged" in p.stdout and "0 damaged" not in p.stdout:
            wrong.append(p.stdout[-800:])
    lt("get", "/", W / "all", ok=True)
    want = {**finder.want, **{p: d for w in workers for p, d in w.want.items()}}
    got = {}
    for f in (W / "all").rglob("*"):
        if f.is_file():
            rel = "/" + str(f.relative_to(W / "all"))
            got[rel] = f.read_bytes()
    for p in sorted(want.keys() | got.keys()):
        if want.get(p) != got.get(p):
            wrong.append(f"{p}: {'missing' if p not in got else 'must not be there' if p not in want else 'not right'}")
    lt("backup", "restore", "--key-file", key, "--to", W / "back", ok=True)
    back = {f.name: f.read_bytes() for f in (W / "back").rglob("d*") if f.is_file()}
    if back != {f.name: f.read_bytes() for f in docs.iterdir()}:
        wrong.append(f"the backup gave back {len(back)} files, or not the same ones")
    ok = not wrong
    print(f"{len(want)} files in the vault, all compared")
finally:
    for w in wrong:
        print(f"WRONG {w}")
    print("PASS" if ok else f"FAIL (SEED={SEED}); kept: {W}")
    if ok:
        shutil.rmtree(W)
sys.exit(0 if ok else 1)
