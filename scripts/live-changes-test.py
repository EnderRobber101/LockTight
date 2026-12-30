#!/usr/bin/env python3
"""Live test of an upload that starts some time after the last change, on the real Google Drive.

    scripts/live-changes-test.py                 Google Drive, with this Mac's sign-in
    scripts/live-changes-test.py local:/path     dry run against a local folder

Makes a throwaway vault with small blobs and runs the app itself, without a window, as if
Settings → Uploads said After changes with a wait of 2 minutes. This holds for the test's run only:
the settings of the installed app are neither used nor changed.

A file is saved in the mounted folder, and saved again a little later. Nothing may go up before 2
minutes after the second time, and then one upload takes it. After that, a change waits while the
vault is locked. It has to go up at once after the next unlock. Both files are read back on a "new
Mac" that has only the recovery words.

At the end the vault is deleted: its files go to the Drive trash. Nothing else in the folder is
touched, and that is checked. Uploads about 20 MiB and takes about 3 minutes. macOS lets Terminal write
into the mounted vault, but may refuse it to other programs, so run it in Terminal.
"""
import importlib.util, json, os, socket, subprocess, time

spec = importlib.util.spec_from_file_location(
    "live", os.path.join(os.path.dirname(os.path.abspath(__file__)), "live-pause-test.py"))
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
from_live = ("W", "HOME1", "HOME2", "MNT", "PW", "TARGET", "MIB", "LT", "Mount", "check", "section", "lt", "why", "others")
W, HOME1, HOME2, MNT, PW, TARGET, MIB, LT, Mount, check, section, lt, why, others = (getattr(live, n) for n in from_live)

APP = os.path.join(os.path.dirname(os.path.dirname(LT)), "MacOS", "LockTight")
WAIT = 2  # minutes, the shortest wait that the app offers


class App:
    """The app without a window: it unlocks the vault, uploads by itself, and locks again."""

    def __init__(self, sock):
        self.sock = sock
        env = {**os.environ, "LOCKTIGHT_HOME": HOME1, "LOCKTIGHT_MOUNTPOINT": MNT, "LOCKTIGHT_NOBROWSE": "1",
               "LOCKTIGHT_SELFTEST": "upload"}
        self.out = W + "/app.out"
        self.p = subprocess.Popen(
            [APP, "--selftest", "-autoUploadWhen", "changes", "-autoUploadWait", f"<integer>{WAIT}</integer>"],
            stdin=subprocess.PIPE, stdout=open(self.out, "w"), stderr=subprocess.DEVNULL, env=env, text=True)
        self.p.stdin.write(PW + "\n")
        self.p.stdin.close()
        end = time.monotonic() + 90
        while not (os.path.ismount(MNT) and self.status()):
            if self.p.poll() is not None or time.monotonic() > end:
                raise SystemExit("the app did not open the test vault")
            time.sleep(0.05)
        self.opened = time.monotonic()

    def status(self):
        """What the vault says, or None when it is not open."""
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(5)
        try:
            s.connect(self.sock)
            s.sendall(b'{"cmd":"status"}\n')
            buf = b""
            while not buf.endswith(b"\n"):
                c = s.recv(65536)
                if not c:
                    return None
                buf += c
            return json.loads(buf)["data"]
        except OSError:
            return None
        finally:
            s.close()

    def watch(self, since, version):
        """Follow it until it has locked: when the first upload began (seconds after `since`), and
        the version of the vault at the end."""
        began = None
        while self.p.poll() is None:
            s = self.status()
            if s:
                if began is None and (s["job"] or s["vault_version"] > version):
                    began = time.monotonic() - since
                version = max(version, s["vault_version"])
            time.sleep(0.1)
        return began, version

    def lines(self):
        """{what it checked: whether that was right}"""
        said = [l for l in open(self.out) if l.startswith(("ok:", "FAIL"))]
        return {l.split(": ", 1)[1].strip(): l.startswith("ok:") for l in said}


def save(name, data):
    try:
        with open(f"{MNT}/{name}", "wb") as f:
            f.write(data)
    except OSError as e:
        raise SystemExit(f"macOS does not let this program write into the mounted vault ({e.strerror}). Run it in Terminal.")
    return time.monotonic()


def after_the_last_change(sock, version, second):
    section(f"A file is saved twice, and {WAIT} minutes have to pass after the second time")
    app = App(sock)
    time.sleep(2.5)  # the app has looked once: these are changes from after the unlock
    save("plan.bin", os.urandom(MIB))
    time.sleep(7.5)
    last = save("plan.bin", second)
    began, now = app.watch(last, version)
    said = "never" if began is None else f"after {began:.0f} s"
    check(f"the upload begins {WAIT} minutes after the second time", began is not None and WAIT * 60 - 1 <= began <= WAIT * 60 + 10, said)
    check("one upload takes it", now == version + 1, f"version {version} to {now}")
    # What the app says about it does not count here. Its own test expects a change that waits at the
    # unlock, and it stops looking after 150 s, which can be in the middle of this upload.
    check("then the app closes the vault", not os.path.ismount(MNT) and app.status() is None)
    return now


def before_the_unlock(sock, version, late):
    section("A change that waited while the vault was locked")
    m = Mount()
    save("late.bin", late)
    m.close()
    app = App(sock)
    began, now = app.watch(app.opened, version)
    check("it goes up at once after the unlock", began is not None and began < 15, "never" if began is None else f"after {began:.0f} s")
    check("one upload takes it", now == version + 1, f"version {version} to {now}")
    lines = app.lines()
    check("the app says so too, and locks", len(lines) >= 4 and all(lines.values()) and app.p.returncode == 0,
          "; ".join(l for l, ok in lines.items() if not ok))


def run():
    m = base = None
    created = False
    try:
        live.make_homes()
        section("Throwaway vault on " + ("Google Drive" if TARGET == "drive" else TARGET))
        r = lt(HOME1, "--json", "init", "--backend", TARGET, "--blob-size", "8MiB", "--save-kit", W + "/kit.txt", secret={"NEW_PASSPHRASE": PW})
        if r.returncode:
            raise SystemExit("could not create the vault: " + why(r))
        created = True
        words = json.loads(r.stdout)["words"]
        m = Mount()
        base, sock, version = m.files(), m.sock, m.status()["vault_version"]
        print(f"  {len(base)} files in the LockTight folder; {len(others(base))} are not this vault's")
        m.close()
        m = None
        plan, late = os.urandom(3 * MIB), os.urandom(2 * MIB)
        version = after_the_last_change(sock, version, plan)
        before_the_unlock(sock, version, late)

        section("On a new Mac, with only the recovery words")
        r = lt(HOME2, "recover", "--backend", TARGET, "--kdf-memory-mib", "64", secret={"NEW_PASSPHRASE": PW, "RECOVERY_WORDS": words})
        ok = r.returncode == 0
        for name, data in (("plan.bin", plan), ("late.bin", late)):
            got = f"{W}/back-{name}"
            r = lt(HOME2, "get", "/" + name, got) if ok else r
            same = r.returncode == 0 and os.path.exists(got) and open(got, "rb").read() == data
            check(f"{name} is there as it was saved last", same, "" if same else why(r))
    finally:
        live.clean_up(m, base, created)


if __name__ == "__main__":
    run()
    live.finish()
