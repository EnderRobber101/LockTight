#!/usr/bin/env python3
"""Live test of a dropped connection, a crash, Clean Up and automatic upload on Google Drive.

    scripts/live-outage-test.py                 Google Drive, with this Mac's sign-in
    scripts/live-outage-test.py local:/path     dry run against a local folder (no connection to drop)

Uses a throwaway vault with 64 MiB blobs. LockTight's own connection goes through a small relay in
this program, which passes the encrypted traffic on unread. The test "unplugs" that relay in the
middle of an upload and of a download; the rest of the Mac stays online. Then it kills an upload
half-way, checks that Clean Up removes exactly what that left on Drive, and lets the app upload a
Finder change by itself, as it does on its schedule.

At the end the vault is deleted: its files go to the Drive trash. Nothing else in the folder is
touched, and that is checked. Uploads about 700 MiB and downloads about 200 MiB, with the app's
normal limits (2 uploads and 4 downloads at once).

The last part writes into the mounted vault, which macOS allows from Terminal but may refuse to
other programs; it is skipped (and says so) if macOS refuses.
"""
import importlib.util, json, os, re, signal, socket, subprocess, threading, time

spec = importlib.util.spec_from_file_location(
    "live", os.path.join(os.path.dirname(os.path.abspath(__file__)), "live-pause-test.py"))
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
from_live = ("W", "HOME1", "HOME2", "SRC", "MNT", "PW", "TARGET", "MIB", "LT", "Mount", "check", "section", "lt", "sha", "why", "others")
W, HOME1, HOME2, SRC, MNT, PW, TARGET, MIB, LT, Mount, check, section, lt, sha, why, others = (getattr(live, n) for n in from_live)

DRIVE = TARGET == "drive"
OUTAGE = int(os.environ.get("OUTAGE", "20"))
SIZE = 160 * MIB
APP = os.path.join(os.path.dirname(os.path.dirname(LT)), "MacOS", "LockTight")
STAGER = os.environ.get("STAGER")  # dry runs: a CLI built with test-tools, which can stage a file


class Line:
    """A relay for HTTPS (CONNECT) that can be unplugged. It never sees inside the encryption."""

    def __init__(self):
        self.up = self.down = 0
        self.plugged = True
        self.socks = set()
        self.lock = threading.Lock()
        self.srv = socket.create_server(("127.0.0.1", 0), backlog=64)
        threading.Thread(target=self.serve, daemon=True).start()
        os.environ["HTTPS_PROXY"] = os.environ["https_proxy"] = "http://127.0.0.1:%d" % self.srv.getsockname()[1]

    def serve(self):
        while True:
            c, _ = self.srv.accept()
            threading.Thread(target=self.relay, args=(c,), daemon=True).start()

    def relay(self, c):
        s = None
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                b = c.recv(4096)
                if not b:
                    return
                head += b
            verb, dest, _ = head.split(b"\r\n", 1)[0].decode().split(" ")
            host, port = dest.rsplit(":", 1)
            if verb != "CONNECT" or port != "443" or not host.endswith(".googleapis.com") or not self.plugged:
                return
            s = socket.create_connection((host, 443), 20)
            s.settimeout(None)
            with self.lock:
                self.socks |= {c, s}
            c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            t = threading.Thread(target=self.pump, args=(s, c, "down"), daemon=True)
            t.start()
            self.pump(c, s, "up")
            t.join()
        except (OSError, ValueError):
            pass
        finally:
            for x in (c, s):
                if x:
                    self.socks.discard(x)
                    x.close()

    def pump(self, a, b, way):
        try:
            while d := a.recv(1 << 18):
                b.sendall(d)
                with self.lock:
                    setattr(self, way, getattr(self, way) + len(d))
        except OSError:
            pass
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def unplug(self):
        self.plugged = False
        with self.lock:
            for x in list(self.socks):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def plug_in(self):
        self.plugged = True


def wait(f, secs, step=0.1):
    end = time.time() + secs
    while time.time() < end:
        if v := f():
            return v
        time.sleep(step)
    return None


def offline(m):
    """Since when the running upload waits for the Internet, as the app shows it."""
    return (m.status()["job"] or {}).get("offline_since")


def start(home, *args):
    """A CLI command in the background, for cutting off or killing."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOCKTIGHT_")}
    env["LOCKTIGHT_HOME"] = home
    p = subprocess.Popen([LT, "--stdin-secrets", *args], stdin=subprocess.PIPE, env=env, text=True,
                         stdout=open(W + "/out.txt", "w"), stderr=subprocess.STDOUT)
    p.stdin.write(f"PASSPHRASE={PW}\n\n")
    p.stdin.close()
    return p


def random_file(name, size):
    with open(f"{SRC}/{name}", "wb") as f:
        for _ in range(size // MIB):
            f.write(os.urandom(MIB))
    return f"{SRC}/{name}"


def upload_with_outage(m, line, path):
    section(f"Upload {SIZE // MIB} MiB; the connection drops for {OUTAGE} s half-way" if line else f"Upload {SIZE // MIB} MiB")
    up0 = line.up if line else 0
    m.start(path)
    sent = 0
    if line:
        check("LockTight's traffic goes through the test's line", wait(lambda: line.up - up0 > 60 * MIB, 180))
        line.unplug()
        t = time.time()
        check("the app is told the upload waits for the Internet", wait(lambda: offline(m), 60),
              f"after {time.time() - t:.0f} s")
        time.sleep(max(0, OUTAGE - (time.time() - t)))
        check("the upload is still there when the connection returns", m.status()["job"] is not None)
        line.plug_in()
        t = time.time()
        check("and carries on by itself", wait(lambda: not offline(m), 90), f"after {time.time() - t:.0f} s")
    while (j := m.status()["job"]) is not None:
        sent = max(sent, j["bytes_uploaded"])
        time.sleep(0.2)
    last = m.status()["last_job"]
    check("the upload finishes", last["ok"], last["message"])
    if line:
        extra = (line.up - up0 - sent) / MIB
        check("it continued and did not start over", extra <= 70, f"{sent / MIB:.0f} MiB of blobs, {extra:.0f} MiB sent twice")


def download_with_outage(line, words, want):
    section("Restore on a new Mac; the connection drops half-way" if line else "Restore on a new Mac")
    r = lt(HOME2, "recover", "--backend", TARGET, secret={"NEW_PASSPHRASE": PW, "RECOVERY_WORDS": words})
    check("the new Mac opens the vault", r.returncode == 0, why(r) if r.returncode else "")
    os.makedirs(W + "/out")
    down0 = line.down if line else 0
    p = start(HOME2, "get", "/first.bin", W + "/out")
    if line:
        check("the download is under way", wait(lambda: line.down - down0 > 50 * MIB, 90))
        line.unplug()
        time.sleep(OUTAGE)
        check("the download waits", p.poll() is None)
        line.plug_in()
    p.wait(300)
    got = W + "/out/first.bin"
    check("the file comes back bit-exact (SHA-512)", p.returncode == 0 and sha(got) == want,
          f"{(line.down - down0) / MIB:.0f} MiB received" if line else "")


def crash_and_clean_up(line, path):
    section("Kill an upload half-way (as in a crash), then Clean Up")
    m = Mount()
    before, version = m.files(), m.status()["vault_version"]
    m.close()
    up0 = line.up if line else 0
    p = start(HOME1, "--upload-concurrency", "1", "put", "--yes", path)
    if line:
        wait(lambda: line.up - up0 > 150 * MIB or p.poll() is not None, 180)
    else:
        folder = TARGET.split(":", 1)[1]
        count = lambda: sum(1 for d, _, fs in os.walk(folder) for f in fs if re.fullmatch(r"[0-9a-f-]{36}", f) and os.path.getsize(f"{d}/{f}") >= 64 * MIB)
        n = count()
        wait(lambda: count() > n or p.poll() is not None, 60, 0.005)
    p.send_signal(signal.SIGKILL)
    p.wait()
    check("the upload was cut off", p.returncode == -signal.SIGKILL)
    m = Mount()
    # One blob at a time, so at least two were complete. Google's listing can lag a little.
    left = wait(lambda: set(m.files()) - set(before), 20, 1) or set()
    check("the vault is as it was before", m.status()["vault_version"] == version, f"version {version}")
    print(f"  {len(left)} files were left on Drive")
    plan = m.ctl(cmd="cleanup_plan")["data"]
    check("Clean Up lists what was left, and leaves other files alone", not plan["empty"] and plan["foreign"] == len(others(before)),
          f"{plan.get('strays')} strays, {plan['foreign']} files that are not the vault's")
    m.ctl(cmd="cleanup", token=plan["token"])
    wait(lambda: m.status()["job"] is None, 120)
    last = m.status()["last_job"]
    check("Clean Up succeeds", last["ok"], last["message"])
    same = wait(lambda: not (set(m.files()) & left), 20, 1)
    check("nothing the crash left is on Drive any more", len(left) > 0 and same)
    return m


def automatic_upload(m):
    """The app itself (without a window) finds a Finder change at an upload time and uploads it."""
    section("Automatic upload")
    if STAGER:
        m.close()
        env = {**os.environ, "LOCKTIGHT_HOME": HOME1}
        r = subprocess.run([STAGER, "--stdin-secrets", "test-stage", "auto.bin", "--size", "3MiB"],
                           input=f"PASSPHRASE={PW}\n\n", env=env, text=True, capture_output=True)
        if r.returncode:
            raise SystemExit("could not stage a file: " + why(r))
    else:
        try:
            with open(MNT + "/auto.bin", "wb") as f:
                f.write(os.urandom(3 * MIB))
        except OSError as e:
            print(f"  skipped: macOS does not let this program write into the mounted vault ({e.strerror}). Run it in Terminal.")
            return m
        m.close()
    env = {**os.environ, "LOCKTIGHT_HOME": HOME1, "LOCKTIGHT_MOUNTPOINT": MNT, "LOCKTIGHT_NOBROWSE": "1",
           "LOCKTIGHT_SELFTEST": "upload"}
    try:
        r = subprocess.run([APP, "--selftest"], input=PW + "\n", env=env, text=True, capture_output=True, timeout=240)
        lines = [l for l in r.stdout.splitlines() if l.startswith(("ok:", "FAIL"))]
        for l in lines:
            check(l.split(": ", 1)[1], l.startswith("ok:"))
        check("the app's part ran to its end", r.returncode == 0 and len(lines) >= 4)
    except subprocess.TimeoutExpired:
        check("the app's part ran to its end", False, "it took more than 240 s")
    m = Mount()
    check("the file is in the vault", any("/auto.bin" in i["files"] for i in m.ctl(cmd="inspect")["data"]["items"]))
    return m


def run():
    m = base = None
    created = False
    line = Line() if DRIVE else None
    try:
        live.make_homes()
        section("Throwaway vault on " + ("Google Drive" if DRIVE else TARGET))
        r = lt(HOME1, "--json", "init", "--backend", TARGET, "--blob-size", "64MiB", "--save-kit", W + "/kit.txt", secret={"NEW_PASSPHRASE": PW})
        if r.returncode:
            raise SystemExit("could not create the vault: " + why(r))
        created = True
        words = json.loads(r.stdout)["words"]
        m = Mount()
        base = m.files()
        print(f"  {len(base)} files in the LockTight folder; {len(others(base))} are not this vault's")
        first, second = random_file("first.bin", SIZE), random_file("second.bin", 256 * MIB)
        upload_with_outage(m, line, first)
        m.close()
        m = None
        download_with_outage(line, words, sha(first))
        m = crash_and_clean_up(line, second)
        m = automatic_upload(m)
    finally:
        if line:
            line.plug_in()
        live.clean_up(m, base, created)


if __name__ == "__main__":
    run()
    live.finish()
