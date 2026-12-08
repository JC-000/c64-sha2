#!/usr/bin/env python3
"""A changed CONTRACT_* set must reach every artifact, whatever the mtimes say.

GNU Make 3.81 compares whole-second mtimes. When staleness rested on a stamp
file's mtime, an override given in the same second as the previous build was
dropped, and stayed dropped because the stamp already recorded it. This makes
that case deterministic by future-dating every output before each change, then
reads the slots out of the BUILT objects with od65.

Usage: check_flags.py [make]   (the make to test; default: make)
Builds only in a temporary directory.
"""
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
MAKE = sys.argv[1] if len(sys.argv) > 1 else "make"
DEFAULT = {"sha2_src": 0x80, "sha2_len": 0x82}
MOVED = {"sha2_src": 0x02, "sha2_len": 0x04}
OVERRIDE = "CONTRACT_ZP_DEFINES=-D sha2_src=0x02 -D sha2_len=0x04"
ARCHIVE = {"lib-sha256": "sha2-sha256.a", "lib-sha512": "sha2-sha512.a"}

# A parent make's flags and command-line variables must not leak in.
ENV = {k: v for k, v in os.environ.items()
       if k not in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKELEVEL",
                    "BUILD_DIR", "CONTRACT_DEFINES", "CONTRACT_ZP_DEFINES")}


def make(build, *args):
    return subprocess.run([MAKE, "-C", ROOT, f"BUILD_DIR={build}", *args],
                          env=ENV, text=True, capture_output=True)


def must(build, *args):
    r = make(build, *args)
    if r.returncode:
        sys.exit(f"build failed: {args}\n{r.stdout}{r.stderr}")


def slots(build, target):
    """Slot values read from zp_config.o inside the shipped archive."""
    with tempfile.TemporaryDirectory() as work:
        archive = os.path.join(build, "lib", ARCHIVE[target])
        subprocess.run(["ar65", "x", archive, "zp_config.o"], cwd=work, check=True)
        out = subprocess.run(["od65", "--dump-exports", "zp_config.o"], cwd=work,
                             check=True, text=True, capture_output=True).stdout
    found = {}
    for entry in re.split(r"\n\s*Index:\s*\d+\s*\n", out)[1:]:
        n = re.search(r'Name:\s*"([^"]+)"', entry)
        v = re.search(r"Value:\s*0x([0-9A-Fa-f]+)", entry)
        if n and v:
            found[n.group(1)] = int(v.group(1), 16)
    return {k: found.get(k) for k in DEFAULT}


def future_date(build):
    """Make every output newer than anything the next make can write."""
    t, n = time.time() + 3600, 0
    for d, _, files in os.walk(build):
        for f in files:
            if f.endswith((".o", ".a", ".prg")):
                os.utime(os.path.join(d, f), (t, t))
                n += 1
    if not n:
        sys.exit("future_date: no outputs found")


def main():
    failures = []

    def expect(what, got, want):
        print(f"  {'ok  ' if got == want else 'FAIL'} {what}: {got}")
        if got != want:
            failures.append(f"{what}: got {got}, want {want}")

    with tempfile.TemporaryDirectory() as tmp:
        b = os.path.join(tmp, "b")
        must(b, "lib-sha256", "lib-sha512")
        expect("default build, sha256", slots(b, "lib-sha256"), DEFAULT)
        expect("default build, sha512", slots(b, "lib-sha512"), DEFAULT)
        expect("make -q when up to date", make(b, "-q", "lib-sha256").returncode, 0)

        future_date(b)
        expect("make -q with a changed override",
               make(b, "-q", "lib-sha256", OVERRIDE).returncode, 1)
        make(b, "-n", "lib-sha256", OVERRIDE)
        expect("make -n leaves the archive alone", slots(b, "lib-sha256"), DEFAULT)
        must(b, "lib-sha256", OVERRIDE)
        expect("override reaches the built variant", slots(b, "lib-sha256"), MOVED)
        # The stamp now records the override, but this variant was not built
        # with it: it must not be served stale.
        must(b, "lib-sha512", OVERRIDE)
        expect("override reaches a variant built later", slots(b, "lib-sha512"), MOVED)

        future_date(b)
        must(b, "lib-sha256")
        expect("dropping the override restores defaults", slots(b, "lib-sha256"), DEFAULT)

    if failures:
        print("CHECK-FLAGS FAILURES:")
        for f in failures:
            print("  " + f)
        sys.exit(1)
    print("OK: CONTRACT_* changes reach every archive")


main()
