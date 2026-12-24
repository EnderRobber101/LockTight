#!/usr/bin/env python3
"""Live test of one file that needs several full-size blobs, on the real Google Drive.

    scripts/live-bigfile-test.py                 Google Drive, with this Mac's sign-in
    scripts/live-bigfile-test.py local:/path     dry run against a local folder

Makes a throwaway vault with the normal 256 MiB blobs, uploads a random file of SIZE bytes
(default 600,000,000) the way the app does, and restores it on a "new Mac" that has only the
recovery words, so every byte comes from storage. Compares the two files, runs a Full Check, and
measures the memory of the open vault.

At the end the vault is deleted: its files go to the Drive trash. Nothing else in the folder is
touched, and that is checked. By default it uploads about 1.3 GB (the last blob is padded to full
size, and two parity files are added) and downloads about 1.9 GB.
"""
import importlib.util, json, os, re, subprocess, time

spec = importlib.util.spec_from_file_location(
    "live", os.path.join(os.path.dirname(os.path.abspath(__file__)), "live-pause-test.py"))
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
from_live = ("W", "HOME1", "HOME2", "SRC", "PW", "TARGET", "MIB", "Mount", "check", "section", "lt", "sha", "why", "others")
W, HOME1, HOME2, SRC, PW, TARGET, MIB, Mount, check, section, lt, sha, why, others = (getattr(live, n) for n in from_live)

SIZE = int(os.environ.get("SIZE", "600000000"))
BLOB = 256 * MIB


def memory(pid):
    """What Activity Monitor would show, in MB."""
    out = subprocess.run(["footprint", "-p", str(pid)], capture_output=True, text=True).stdout
    n, unit = re.search(r"Footprint: ([\d.]+) (\w+)", out).groups()
    return round(float(n) * {"KB": 1 / 1024, "MB": 1, "GB": 1024}[unit])


def rate(n, t):
    return f"{n / MIB:.0f} MiB in {t:.0f} s, {n / MIB / t:.1f} MiB/s"


def run():
    m = base = None
    created = False
    try:
        live.make_homes()
        section("Throwaway vault on " + ("Google Drive" if TARGET == "drive" else TARGET))
        r = lt(HOME1, "--json", "init", "--backend", TARGET, "--save-kit", W + "/kit.txt", secret={"NEW_PASSPHRASE": PW})
        if r.returncode:
            raise SystemExit("could not create the vault: " + why(r))
        created = True
        words = json.loads(r.stdout)["words"]
        m = Mount()
        base = m.files()
        print(f"  {len(base)} files in the LockTight folder; {len(others(base))} are not this vault's")
        free = (m.ctl(cmd="storage")["data"]["space"] or {}).get("free")
        if free is not None:
            print(f"  {free / 1e9:.0f} GB free there")
            if free < 3 * SIZE:
                raise SystemExit("not enough free space for this test")
        print(f"  the open vault uses {memory(m.p.pid)} MB of memory")

        big = SRC + "/big.bin"
        with open(big, "wb") as f:
            left = SIZE
            while left:
                left -= f.write(os.urandom(min(MIB, left)))
        want = sha(big)

        section(f"Upload one file of {SIZE:,} bytes")
        t = time.time()
        m.start(big)
        peak = 0
        while (j := m.status()["job"]) is not None:
            peak = max(peak, memory(m.p.pid))
            sent = j["bytes_uploaded"]
            time.sleep(1)
        t = time.time() - t
        last = m.status()["last_job"]
        check("the upload finishes", last["ok"], last["message"])
        print(f"  {rate(sent, t)} with padding and parity")
        time.sleep(2)
        print(f"  memory: at most {peak} MB during the upload, {memory(m.p.pid)} MB after it")
        items = [i for i in m.ctl(cmd="inspect")["data"]["items"] if i["ours"]]
        data = [i for i in items if i["kind"] in ("blob", "tail") and i["files"]]
        need = -(-SIZE // BLOB)
        check(f"the file is spread over {need} blobs", len(data) == need, f"{len(data)} blobs")
        check("each blob is full size, so its size says nothing about the file",
              len({i["size"] for i in data}) == 1 and data[0]["size"] >= BLOB, f"{data[0]['size']:,} bytes each")
        parity = [i for i in items if i["kind"] == "parity"]
        check("the full blobs have two parity files", len(parity) == 2)
        m.close()
        m = None

        section("Restore it on a new Mac that has only the recovery words")
        r = lt(HOME2, "recover", "--backend", TARGET, secret={"NEW_PASSPHRASE": PW, "RECOVERY_WORDS": words})
        check("the new Mac opens the vault", r.returncode == 0, why(r) if r.returncode else "")
        os.makedirs(W + "/out")
        t = time.time()
        r = lt(HOME2, "get", "/big.bin", W + "/out")
        t = time.time() - t
        got = W + "/out/big.bin"
        same = r.returncode == 0 and os.path.getsize(got) == SIZE and sha(got) == want
        check("the file comes back bit-exact (size and SHA-512)", same, why(r) if r.returncode else rate(SIZE, t))

        section("Full Check")
        r = lt(HOME1, "check", "--yes")
        check("no damage in any blob, file or parity", r.returncode == 0, why(r) if r.returncode else "")
    finally:
        live.clean_up(m, base, created)


run()
live.finish()
