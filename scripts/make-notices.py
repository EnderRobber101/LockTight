#!/usr/bin/env python3
"""Write the licenses of everything that ships inside the app to one text file.

    scripts/make-notices.py OUT.txt

Covers the Rust libraries that end up in the `locktight` helper (as `cargo` resolves them for
Apple silicon), the C code they contain, and Rust's standard library. The Swift side uses only
Apple's own frameworks. Reads the copies cargo already downloaded and needs no connection.
scripts/build-app.sh runs this and puts the file into the app. It stops with an error when a
library has no license text, so that none is left out by accident.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OURS = {"locktight-cli", "locktight-core", "locktight-mount", "locktight-share"}
NAMES = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.I)
# CC0 asks for no notice, and this library ships no file for it.
NO_TEXT_NEEDED = {"CC0-1.0"}


def run(*cmd):
    return subprocess.run(cmd, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout.decode()


def texts(folder):
    """Every license text in a library, including those of the C code inside it."""
    found = []
    for path, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in ("target", ".git", "tests", "benches"))
        for name in sorted(files):
            if NAMES.match(name) and not name.lower().endswith((".rs", ".c", ".h", ".py", ".go")):
                with open(os.path.join(path, name), encoding="utf-8", errors="replace") as f:
                    text = f.read().strip()
                if text:
                    found.append(text)
    return found


def main():
    meta = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked",
                          "--filter-platform", "aarch64-apple-darwin"))
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] == "locktight-cli"]
    used = set()
    while todo:
        i = todo.pop()
        if i not in used:
            used.add(i)
            todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

    by_text, order, missing, listing = {}, [], [], []

    def add(who, text):
        key = re.sub(r"\s+", " ", text)
        if key not in by_text:
            by_text[key] = (text, [])
            order.append(key)
        if who not in by_text[key][1]:
            by_text[key][1].append(who)

    for p in sorted((packages[i] for i in used), key=lambda p: (p["name"], p["version"])):
        if p["name"] in OURS:
            continue
        who = "%s %s" % (p["name"], p["version"])
        listing.append("%s (%s)" % (who, p["license"] or "see below"))
        found = texts(os.path.dirname(p["manifest_path"]))
        for t in found:
            add(who, t)
        if not found and p["license"] not in NO_TEXT_NEEDED:
            missing.append(who)

    rust = os.path.join(run("rustc", "--print", "sysroot").strip(), "share", "doc", "rust")
    listing.append("Rust standard library (MIT OR Apache-2.0)")
    found = [t for t in texts(rust)] if os.path.isdir(rust) else []
    for t in found:
        if len(t) < 100_000 and not t.lstrip().lower().startswith(("<!doctype", "<html")):
            add("Rust standard library", t)

    if missing:
        sys.exit("no license text found for: " + ", ".join(missing))
    line = "=" * 78
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write("Third-party notices for LockTight\n\n"
                "LockTight contains the software listed here. Each part stays under its own license.\n"
                "The license texts follow the list. LockTight's own license is in the file LICENSE.\n\n")
        f.write("\n".join(listing) + "\n")
        for key in order:
            text, who = by_text[key]
            f.write("\n%s\nUsed by: %s\n%s\n\n%s\n" % (line, ", ".join(who), line, text))
    print("%d libraries, %d license texts" % (len(listing), len(order)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main()
