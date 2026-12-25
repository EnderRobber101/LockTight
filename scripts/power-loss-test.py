#!/usr/bin/env python3
"""What does a power cut in the middle of the work leave behind?

    scripts/power-loss-test.py [--cuts N] [STORY ...]

Each story runs LockTight on a small disk image of its own, with throwaway data. At moments that
nobody chose, the program is frozen and the image is copied. The copy has what reached the disk by
then, and not what macOS still had in memory, as after a power cut. Then every copy is attached as
if the Mac had started again, and checked:

  * everything that was reported as done is there, whole;
  * what was under way is either done or not, and never half;
  * LockTight goes on working, and its own full check finds nothing wrong.

Stories: "google" keeps storage outside the image (Google does not lose power), "disk" keeps it on
the same disk (a folder or an external drive), "repair" damages the vault and repairs it, "backup"
makes backups and changes the backup key, and "saves" saves files through the Finder folder.

This cannot show what a disk does that loses or reorders writes it has confirmed. No Google
account, no real vault and no settings of this Mac are used."""
import argparse, hashlib, json, os, random, shutil, signal, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LT = os.environ.get("LT", str(ROOT / "target/release/locktight"))
W = Path(os.path.realpath(tempfile.mkdtemp(prefix="locktight-power-")))
STORIES = ["google", "disk", "repair", "backup", "saves", "saves-disk"]
PASS = ["Throwaway-Power-1!", "Throwaway-Power-2!"]
SEED = os.environ.get("SEED") or str(random.randrange(10**6))


class Failed(Exception):
    pass


def sh(*a, **k):
    r = subprocess.run([str(x) for x in a], capture_output=True, text=True, stdin=subprocess.DEVNULL, **k)
    if r.returncode:
        raise Failed(f"{Path(str(a[0])).name} {' '.join(str(x) for x in a[1:3])}: {(r.stdout + r.stderr)[-600:]}")
    return r.stdout


def tree(d):
    d = Path(d)
    return {str(f.relative_to(d)): hashlib.sha256(f.read_bytes()).hexdigest()[:12]
            for f in sorted(d.rglob("*")) if f.is_file()} if d.is_dir() else {}


class Story:
    """One disk image, the program that works on it, and the copies made meanwhile."""

    def __init__(self, name, cuts):
        self.name, self.want = name, cuts
        self.dir = W / name
        self.vol = self.dir / "volume"
        self.vol.mkdir(parents=True)
        self.inside = name in ("disk", "backup", "saves-disk")
        self.drive = (self.vol if self.inside else self.dir) / "storage"
        self.src = self.dir / "src"
        self.rnd = random.Random(f"{name} {SEED}")
        # The cuts have numbers of their own, so that SEED gives the same files and damage again.
        self.when = random.Random(f"{name} {SEED} cuts")
        self.child, self.lock, self.stop = None, threading.Lock(), False
        self.cuts, self.states, self.doing, self.took = [], [{}], "", {}
        # LockTight always leaves 1 GiB free.
        sh("hdiutil", "create", "-size", "1700m", "-fs", "APFS", "-volname", f"LT {name}", "-layout", "NONE",
           "-quiet", self.dir / "disk.dmg")
        self.attach(self.dir / "disk.dmg")

    def attach(self, image):
        sh("hdiutil", "attach", image, "-nobrowse", "-noautoopen", "-quiet", "-mountpoint", self.vol)

    def detach(self):
        for i in range(20):
            if not os.path.ismount(self.vol):
                return
            subprocess.run(["hdiutil", "detach", str(self.vol), "-quiet"] + (["-force"] if i > 10 else []),
                           capture_output=True)
            time.sleep(0.2)
        raise Failed("the test volume cannot be detached")

    def env(self):
        n = getattr(self, "password", 0)
        return {**os.environ, "LOCKTIGHT_HOME": str(self.vol / "home"), "LOCKTIGHT_PASSPHRASE": PASS[n],
                "LOCKTIGHT_NEW_PASSPHRASE": PASS[1 - n], "LT_POWER_VOL": str(self.vol),
                "LT_POWER_DRIVE": str(self.drive), "LT_POWER_LEDGER": str(self.dir / "ledger")}

    def run(self, *a, check=True):
        """Run a program that can be cut off."""
        with self.lock:
            p = self.child = subprocess.Popen([str(x) for x in a], env=self.env(), stdin=subprocess.DEVNULL,
                                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out = p.communicate()[0]
        with self.lock:
            self.child = None
        if check and p.returncode:
            raise Failed(f"{' '.join(str(x) for x in a[1:4])}: exit {p.returncode}: {out[-900:]}")
        return out

    def lt(self, *a, **k):
        return self.run(LT, *a, **k)

    def step(self, what, after, *a):
        """A command, and the files there are once it has said that it is done."""
        self.doing, self.next = what, after
        begun = time.time()
        self.lt(*a)
        self.took[what] = time.time() - begun
        with self.lock:
            self.states.append(after)
            self.doing = ""

    # ------------------------------------------------------------------------------- cutting

    def cutter(self):
        last = None
        while not self.stop and len(self.cuts) < self.want:
            # One cut in each command, anywhere in the time that such a command takes.
            p = self.child
            if self.name.startswith("saves"):
                time.sleep(self.when.uniform(0.05, 0.6))
            elif p is None or p is last or not self.ready():
                time.sleep(0.005)
                continue
            else:
                last = p
                time.sleep(self.when.uniform(0, 1.05 * self.took.get(self.doing, 0.4)))
            with self.lock:
                if self.child is not p or p is None or p.poll() is not None or not self.ready():
                    continue
                os.kill(p.pid, signal.SIGSTOP)
                try:
                    n = len(self.cuts)
                    to = self.dir / f"cut{n}"
                    to.mkdir()
                    sh("cp", "-c", self.dir / "disk.dmg", to / "disk.dmg")
                    if not self.inside and self.drive.exists():
                        sh("cp", "-Rc", self.drive, to / "storage")
                    if (self.dir / "ledger").exists():
                        shutil.copy(self.dir / "ledger", to)
                    doing = self.doing
                    if self.name.startswith("saves"):
                        last = (to / "ledger").read_text().splitlines()[-1].split()
                        doing = {"start": "remove" if last[2] == "gone" else last[1].rstrip("0123456789"),
                                 "upload": "upload"}.get(last[0], "")
                    about = {"done": self.states[-1], "doing": doing,
                             "next": self.next if self.doing else None, **self.also()}
                    self.cuts.append((to, about))
                finally:
                    os.kill(p.pid, signal.SIGCONT)

    def ready(self):
        if self.name.startswith("saves"):
            f = self.dir / "ledger"
            return f.exists() and f.stat().st_size > 0
        return getattr(self, "set_up", False)

    def also(self):
        return {k: getattr(self, k) for k in ("password", "keys", "key") if hasattr(self, k)}

    def files(self, n):
        shutil.rmtree(self.src, ignore_errors=True)
        out = {}
        for i in range(n):
            f = self.src / "docs" / f"{'abcdefgh'[i % 8]}{self.rnd.randrange(4)}.bin"
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(self.rnd.randbytes(self.rnd.randrange(1000, 500_000)))
        for k, v in tree(self.src).items():
            out[k] = v
        return out

    # ------------------------------------------------------------------------------- the work

    def work(self):
        t = threading.Thread(target=self.cutter)
        t.start()
        try:
            end = time.time() + 150
            if self.name.startswith("saves"):
                self.saves()
            else:
                getattr(self, "prepare_backup" if self.name == "backup" else "prepare_vault")()
                self.set_up = True
                while len(self.cuts) < self.want and time.time() < end:
                    {"repair": self.repair, "backup": self.backup}.get(self.name, self.change)()
        finally:
            self.stop = True
            t.join()

    def prepare_vault(self):
        self.password = 1  # `init` takes the "new" passphrase, which is the first one
        self.lt("init", "--backend", f"local:{self.drive}", "--blob-size", "1MiB", "--kdf-memory-mib", "8",
                "--parity", "4+2", "--save-kit", self.dir / "kit.txt")
        self.password = 0
        new = self.files(8)
        self.step("first put", new, "put", self.src / "docs", "-y")

    def change(self):
        now = dict(self.states[-1])
        kinds = ["put", "mv", "put", "rm", "gc", "put", "defrag", "passwd"]
        self.turn = getattr(self, "turn", self.rnd.randrange(8)) + 1
        what = kinds[self.turn % len(kinds)]
        some = self.rnd.choice(sorted(now)) if now else None
        if what == "put" or not some:
            self.step("put", {**now, **self.files(self.rnd.randrange(1, 7))}, "put", self.src / "docs", "-y")
        elif what == "mv":
            to = f"docs/moved{self.rnd.randrange(1000)}.bin"
            self.step("mv", {**{k: v for k, v in now.items() if k != some}, to: now[some]}, "mv", f"/{some}", f"/{to}", "-y")
        elif what == "rm":
            self.step("rm", {k: v for k, v in now.items() if k != some}, "rm", f"/{some}", "-y")
        elif what == "passwd":
            self.step("passwd", now, "passwd")
            self.password = 1 - self.password
        else:
            self.step(what, now, what, "-y")

    def repair(self):
        now = self.states[-1]
        all_blobs = sorted(f for f in (self.drive / "LockTight").iterdir() if f.is_file() and f.stat().st_size == 1 << 20)
        hit = self.rnd.choice(all_blobs)
        if self.rnd.random() < 0.5:
            hit.unlink()
        else:
            with open(hit, "r+b") as f:
                f.seek(self.rnd.randrange(1 << 19, 1 << 20) - 64)
                f.write(self.rnd.randbytes(64))
        self.doing, self.next = "check", now
        if self.list_is_lost(self.look_for_damage()):
            self.step("list back", now, "repair", "--catalog-from-mac", "-y")
        self.step("repair", now, "repair", "-y")
        self.step("put", {**now, **self.files(2)}, "put", self.src / "docs", "-y")

    def look_for_damage(self):
        """A Full Check. It ends with an error when it finds something, so what it says has to show that it ran."""
        said = self.lt("check", "--restart", "-y", check=False)
        if "Objects checked:" not in said and not self.list_is_lost(said):
            raise Failed(f"the check did not run: {said[-600:]}")
        return said

    def list_is_lost(self, said):
        """The newest file list was hit. LockTight does not put this Mac's copy in its place unasked."""
        return "rollback detected" in said and "Restore File List" in said

    def prepare_backup(self):
        self.live = self.vol / "Documents"
        for i in range(6):
            f = self.live / f"n{i}.bin"
            f.parent.mkdir(exist_ok=True)
            f.write_bytes(self.rnd.randbytes(self.rnd.randrange(1000, 400_000)))
        k = self.dir / "key0"
        k.mkdir()
        self.lt("backup", "init", "--folder", self.live, "--target", f"local:{self.drive}", "--key-folder", k,
                "--blob-size", "1MiB")
        self.keys, self.key = [str(next(k.iterdir()))], 0
        self.lt("backup", "verify-key", self.keys[0])
        self.step("first run", tree(self.live), "backup", "run")

    def backup(self):
        for f in self.rnd.sample(sorted(self.live.iterdir()), 2):
            f.write_bytes(self.rnd.randbytes(self.rnd.randrange(1000, 400_000)))
        sh("sync")
        if self.rnd.random() < 0.3:
            k = self.dir / f"key{len(self.keys)}"
            k.mkdir()
            with self.lock:
                self.keys = self.keys + [str(k)]
            self.doing, self.next = "new-key", self.states[-1]
            self.lt("backup", "new-key", "--key-folder", k, "--yes")
            with self.lock:
                self.keys = self.keys[:-1] + [str(next(k.iterdir()))]
            self.lt("backup", "verify-key", self.keys[-1])
        self.step("run", tree(self.live), "backup", "run")
        self.key = len(self.keys) - 1

    def saves(self):
        exe = harness()
        p = threading.Thread(target=lambda: setattr(self, "said", self.run(
            exe, "--ignored", "--exact", "work", "--nocapture", check=False)))
        p.start()
        end = time.time() + 120
        while len(self.cuts) < self.want and time.time() < end and p.is_alive():
            time.sleep(0.1)
        if not p.is_alive():
            raise Failed(f"the writer stopped: {self.said[-900:]}")
        with self.lock:
            self.child.kill()
        p.join()

    # ------------------------------------------------------------------------------- the checks

    def check(self):
        self.detach()
        bad, seen = [], {}
        for to, about in self.cuts:
            what = about["doing"] or "between"
            seen[what] = seen.get(what, 0) + 1
            self.attach(to / "disk.dmg")
            try:
                if not self.inside and not self.name.startswith("none"):
                    shutil.rmtree(self.drive, ignore_errors=True)
                    if (to / "storage").exists():
                        sh("cp", "-Rc", to / "storage", self.drive)
                if self.name.startswith("saves"):
                    shutil.copy(to / "ledger", self.dir / "ledger")
                    out = self.run(harness(), "--ignored", "--exact", "check", "--nocapture", check=False)
                    if "CUT OK" not in out:
                        raise Failed(out[-1500:])
                    for x in out.split("CUT OK ")[1].splitlines()[0].split():
                        k, v = x.split("=")
                        seen[f"({k})"] = seen.get(f"({k})", 0) + int(v)
                elif self.name == "backup":
                    self.check_backup(about)
                else:
                    self.check_vault(about)
            except Failed as e:
                bad.append(f"{to.name} during {what}: {e}")
            finally:
                self.detach()
        return bad, seen

    def compare(self, out, about, when):
        got = tree(out)
        if got != about["done"] and got != about["next"]:
            w = about["done"]
            raise Failed(f"{when}: missing {sorted(set(w) - set(got))[:4]}, more {sorted(set(got) - set(w))[:4]}, "
                         f"other contents {[k for k in w if k in got and got[k] != w[k]][:4]}")
        shutil.rmtree(out, ignore_errors=True)
        return got

    def check_vault(self, about):
        self.password = about.get("password", 0)
        # The passphrase that was reported last works, or, in the middle of a change, the new one.
        if "Vault" not in self.lt("status", check=False) and about["doing"] == "passwd":
            self.password = 1 - self.password
        out = self.dir / "out"
        repair = self.name == "repair"
        read = self.lt("get", "/docs", out / "docs", check=False)
        if repair and self.list_is_lost(read):
            self.lt("repair", "--catalog-from-mac", "-y")
            read = self.lt("get", "/docs", out / "docs", check=False)
        if about["done"] and not out.exists():
            raise Failed(f"cannot read: {read[-600:]}")
        if not repair:
            self.compare(out, about, "at once")
        shutil.rmtree(out, ignore_errors=True)
        self.lt("resume", "-y", check=False)
        if repair:
            self.look_for_damage()
            self.lt("repair", "-y", check=False)
        self.lt("get", "/docs", out / "docs")
        now = self.compare(out, about, "after resume")
        more = self.dir / "more"
        more.mkdir(exist_ok=True)
        (more / "new.txt").write_bytes(self.rnd.randbytes(3000))
        self.lt("put", more / "new.txt", "--to", "/docs", "-y")
        self.lt("gc", "-y")
        said = self.lt("verify", "--full")
        self.lt("get", "/docs", out / "docs")
        if tree(out) != {**now, "docs/new.txt": tree(more)["new.txt"]}:
            raise Failed(f"not the same files after going on: {said[-300:]}")
        shutil.rmtree(out)

    def check_backup(self, about):
        out = self.dir / "out"
        why, ok = [], None
        keys = [Path(k) for k in about["keys"]]
        keys = [next(k.iterdir()) if k.is_dir() and any(k.iterdir()) else k for k in keys]
        for key in reversed(keys[max(0, about["key"]):]):
            if not key.is_file():
                continue
            said = self.lt("backup", "restore", "--key-file", key, "--target", f"local:{self.drive}", "--to", out, check=False)
            got = tree(out)
            got = {k.split("/", 1)[-1]: v for k, v in got.items()}
            shutil.rmtree(out, ignore_errors=True)
            if got and got in (about["done"], about["next"]):
                ok = key
                break
            why.append(f"{key.parent.name}: {len(got)} files, {said[-300:]}")
        if not ok:
            raise Failed(f"no key gives the last backup: {why}")
        # It goes on. A new key that was cut off before it was saved is made again.
        self.lt("backup", "verify-key", keys[-1] if keys[-1].is_file() else ok, check=False)
        run = self.lt("backup", "run", check=False)
        got = {}
        for key in [k for k in keys if k.is_file()]:
            self.lt("backup", "restore", "--key-file", key, "--target", f"local:{self.drive}", "--to", out, check=False)
            got = {k.split("/", 1)[-1]: v for k, v in tree(out).items()}
            shutil.rmtree(out, ignore_errors=True)
            if got == tree(self.vol / "Documents"):
                return
        raise Failed(f"the next run did not give a complete backup: {run[-700:]}")


HARNESS = threading.Lock()


def harness():
    """The program that saves files, which is a test of locktight-mount."""
    with HARNESS:
        if not hasattr(harness, "exe"):
            out = sh("cargo", "test", "--no-run", "-p", "locktight-mount", "--test", "power_loss",
                     "--message-format=json", cwd=ROOT)
            found = [json.loads(l) for l in out.splitlines() if '"executable":"' in l]
            harness.exe = [f["executable"] for f in found if f["target"]["name"] == "power_loss"][-1]
        return harness.exe


def play(name, cuts):
    s = None
    try:
        s = Story(name, cuts)
        s.work()
        bad, seen = s.check()
        if len(s.cuts) < cuts:
            bad.append(f"only {len(s.cuts)} of {cuts} cuts were made")
    except Failed as e:
        bad, seen = [f"during the work: {e}"], {}
    finally:
        if s:
            s.stop = True
            s.detach()
    return name, bad, seen


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--cuts", type=int, default=12, help="power cuts in each story (12)")
    a.add_argument("--keep", action="store_true", help="keep the copies of a story that failed")
    a.add_argument("story", nargs="*", help=", ".join(STORIES))
    a = a.parse_args()
    stories = a.story or STORIES
    if any(s.startswith("saves") for s in stories):
        harness()
    failed = 0
    with ThreadPoolExecutor(len(stories)) as pool:
        for name, bad, seen in pool.map(lambda n: play(n, a.cuts), stories):
            where = ", ".join(f"{k} {n}" for k, n in sorted(seen.items()))
            print(f"{'FAIL' if bad else 'ok  '} {name}: {where}")
            for b in bad[:6]:
                print("     ", b)
            failed += bool(bad)
    if failed and a.keep:
        print(f"kept: {W}")
    else:
        shutil.rmtree(W, ignore_errors=True)
    print("PASS" if not failed else f"FAIL: {failed} of {len(stories)} stories (SEED={SEED})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
