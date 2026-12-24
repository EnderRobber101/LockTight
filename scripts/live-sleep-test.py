#!/usr/bin/env python3
"""Live test of a Mac that goes to sleep during an upload and a download, on Google Drive.

    scripts/live-sleep-test.py                 Google Drive, with this Mac's sign-in
    scripts/live-sleep-test.py local:/path     dry run: LockTight is frozen for a while instead

Makes a throwaway vault, and starts an upload and a download that are slowed down so that they
last. Then it asks you to put the Mac to sleep (Apple menu, Sleep) and to wake it a few minutes
later. It sees by itself when the Mac slept and for how long. After that both have to end well by
themselves, bit-exact, and without starting over. Sleep for more than 15 minutes to also let the
vault's lease run out; everything else is the same.

At the end the vault is deleted: its files go to the Drive trash. Nothing else in the folder is
touched, and that is checked. Uploads about 350 MiB and downloads about 150 MiB.
"""
import importlib.util, json, os, signal, sys, time

spec = importlib.util.spec_from_file_location(
    "outage", os.path.join(os.path.dirname(os.path.abspath(__file__)), "live-outage-test.py"))
outage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(outage)
live = outage.live
W, HOME1, HOME2, PW, TARGET, MIB = (getattr(live, n) for n in ("W", "HOME1", "HOME2", "PW", "TARGET", "MIB"))
Mount, check, section, lt, sha, why, others = (getattr(live, n) for n in ("Mount", "check", "section", "lt", "sha", "why", "others"))
DRIVE = TARGET == "drive"
SLOW = 512 * 1024  # bytes a second, each way
PATIENCE = 240  # seconds for the person to put the Mac to sleep
LEASE = 900


class SlowLine(outage.Line):
    """The relay of the outage test, which can be slowed down."""

    slow = False

    def pump(self, a, b, way):
        me = self

        class Slowly:
            def sendall(self, d):
                for i in range(0, len(d), 1 << 14):
                    with me.turn[way]:
                        if me.slow:
                            time.sleep((1 << 14) / SLOW)
                    b.sendall(d[i:i + (1 << 14)])

            def shutdown(self, how):
                b.shutdown(how)

        super().pump(a, Slowly(), way)

    def __init__(self):
        import threading
        self.turn = {"up": threading.Lock(), "down": threading.Lock()}
        super().__init__()


def slept():
    """Seconds that this Mac has slept: one clock goes on meanwhile and the other does not."""
    return time.time() - time.monotonic()


def let_it_sleep(pids):
    """Wait until the Mac slept and woke up. In a dry run, freeze LockTight instead."""
    if not DRIVE:
        for p in pids:
            os.kill(p, signal.SIGSTOP)
        time.sleep(4)
        for p in pids:
            os.kill(p, signal.SIGCONT)
        return 4
    before = slept()
    print(f"""
  >>> Now put this Mac to sleep: Apple menu, then Sleep. <<<
  Wait a few minutes, wake it, and come back here. You have {PATIENCE // 60} minutes to start.
""", flush=True)
    end = time.monotonic() + PATIENCE
    while time.monotonic() < end:
        time.sleep(1)
        if (n := slept() - before) > 20:
            return n
    return 0


def run():
    m = base = None
    created = False
    line = SlowLine() if DRIVE else None
    try:
        live.make_homes()
        section("Throwaway vault on " + ("Google Drive" if DRIVE else TARGET))
        r = lt(HOME1, "--json", "init", "--backend", TARGET, "--blob-size", "64MiB", "--save-kit", W + "/kit.txt",
               secret={"NEW_PASSPHRASE": PW})
        if r.returncode:
            raise SystemExit("could not create the vault: " + why(r))
        created = True
        words = json.loads(r.stdout)["words"]
        m = Mount()
        base = m.files()
        first, second = outage.random_file("first.bin", 150 * MIB), outage.random_file("second.bin", 200 * MIB)
        m.start(first)
        m.until(lambda j: j is None, 600)
        check("a first file is in the vault", m.status()["last_job"]["ok"], m.status()["last_job"]["message"])
        r = lt(HOME2, "recover", "--backend", TARGET, secret={"NEW_PASSPHRASE": PW, "RECOVERY_WORDS": words})
        check("a second copy of LockTight opens the vault", r.returncode == 0, why(r) if r.returncode else "")
        os.makedirs(W + "/out")

        section("Sleep in the middle of an upload and a download")
        up0, down0 = (line.up, line.down) if line else (0, 0)
        if line:
            line.slow = True
        m.start(second)
        get = outage.start(HOME2, "get", "/first.bin", W + "/out")
        if line:
            check("both are under way", outage.wait(lambda: line.up - up0 > MIB and line.down - down0 > MIB, 60))
        n = let_it_sleep([m.p.pid, get.pid])
        if not check("the Mac slept" if DRIVE else "LockTight was frozen", n, f"{n / 60:.1f} minutes" if n > 60 else f"{n:.0f} s"):
            print("  (Nothing was tested. Run it again and choose Sleep in the Apple menu.)")
        if n > LEASE:
            print("  That was longer than the vault's lease lasts.")
        if line:
            check("the upload was still going on", m.status()["job"] is not None)
            line.slow = False
        t, sent = time.time(), 0
        while (j := m.status()["job"]) is not None and time.time() - t < 900:
            sent = max(sent, j["bytes_uploaded"])
            time.sleep(0.2)
        last = m.status()["last_job"]
        check("the upload finishes by itself", j is None and last["ok"], f"{last['message']} {time.time() - t:.0f} s after waking up")
        if line:
            extra = (line.up - up0 - sent) / MIB
            check("it continued and did not start over", extra <= 70, f"{sent / MIB:.0f} MiB of blobs, {extra:.0f} MiB sent twice")
        get.wait(900)
        got = W + "/out/first.bin"
        check("the download finishes by itself, bit-exact (SHA-512)", get.returncode == 0 and os.path.exists(got) and sha(got) == sha(first))
        m.close()
        m = None
        os.makedirs(W + "/out2")
        r = lt(HOME2, "get", "/second.bin", W + "/out2")
        got = W + "/out2/second.bin"
        check("what was uploaded during the sleep comes back bit-exact", r.returncode == 0 and sha(got) == sha(second), why(r) if r.returncode else "")
        r = lt(HOME1, "check", "--yes")
        check("Full Check finds no damage", r.returncode == 0, why(r) if r.returncode else "")
    finally:
        if line:
            line.slow = False
        live.clean_up(m, base, created)


if __name__ == "__main__":
    run()
    live.finish()
