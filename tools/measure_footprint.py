#!/usr/bin/env python3
"""measure_footprint.py - measure each shipped archive and check its manifest.

    python3 tools/measure_footprint.py            # print the size table
    python3 tools/measure_footprint.py --check    # also fail on any mismatch

For every archive in build/lib/ this:
  1. links test/footprint_stub.s (the whole public surface) against the
     archive with the SHIPPED build/lib/sha2-example.cfg and reads the ld65
     map's segment list -> bytes of CODE, RODATA, TABLES, BSS as placed;
  2. extracts the archive's members (ar65 x) and reads every member's exports
     and segments with od65.

Checks (--check), each per archive:
  * RESIDENT: LIB_SHA2_RESIDENT_BYTES >= CODE+RODATA+TABLES as placed (§5
    basis), a multiple of 256, and less than 256 above the measurement
    (rounded up to the next page, not loosened further).
  * ZP: LIB_SHA2_ZP_USAGE_BYTES == 2 x the zeropage exports of zp_config.o
    (every slot is a 2-byte pointer/counter; see src/zp_config.s).
  * REU_BANKS_USED == 0 and COLD_BYTES == 0 (no REU, nothing overlayable).
  * §8.4: LIB_SHA2_PRECALC_sha384_k_SIZE == 640 == measured K table, and
    LIB_SHA2_PRECALC_sha384_rotr_lut_SIZE present iff the TABLES segment is,
    and equal to its size.
  * §1/§8.4 carve-out: no bare LIB_VERSION_* / LIB_ABI_VERSION /
    LIB_PRECALC_* export in any member.
  * §4: no member defines a default-named segment (CODE, RODATA, DATA, BSS).

The population is checked to be non-empty at every step, so the check cannot
pass by examining nothing.
"""

import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LIB = os.path.join(ROOT, "build", "lib")
WORK = os.path.join(ROOT, "build", "footprint")
CFG = os.path.join(LIB, "sha2-example.cfg")
STUB = os.path.join(ROOT, "test", "footprint_stub.s")

ARCHIVES = ["sha2.a", "sha2-sha512.a", "sha2-sha512-compact.a"]
SEG = "LIB_SHA2_SHA512_"
K_TABLE_BYTES = 640
DEFAULT_SEGS = {"CODE", "RODATA", "DATA", "BSS", "ZEROPAGE"}


def run(cmd, cwd=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"FAILED: {' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return r.stdout


def map_segments(path):
    segs, on = {}, False
    for line in open(path):
        if line.startswith("Segment list:"):
            on = True
            continue
        if on:
            m = re.match(r"^(\S+)\s+([0-9A-F]{6})\s+([0-9A-F]{6})\s+([0-9A-F]{6})", line)
            if m:
                segs[m.group(1)] = (int(m.group(2), 16), int(m.group(4), 16))
            elif segs and not line.strip():
                break
    return segs


def od65_exports(obj):
    # Parsed per "Index:" entry: a relocatable label has no Value line (its
    # value is an expression resolved at link), so parallel lists misalign.
    # \s* not \s+ after "Name:": od65 drops the space for 24-char names.
    out = run(["od65", "--dump-exports", obj])
    count = re.search(r"Count:\s*(\d+)", out)
    entries = re.split(r"\n\s*Index:\s*\d+\s*\n", out)[1:]
    if count is None or len(entries) != int(count.group(1)):
        sys.exit(f"od65 export parse mismatch in {obj}")
    result = {}
    for e in entries:
        n = re.search(r'Name:\s*"([^"]+)"', e)
        s = re.search(r"Address size:\s*0x[0-9A-Fa-f]+\s+\((\w+)\)", e)
        v = re.search(r"Value:\s*0x([0-9A-Fa-f]+)", e)
        if n is None or s is None:
            sys.exit(f"od65 export entry unparsed in {obj}:\n{e}")
        result[n.group(1)] = (int(v.group(1), 16) if v else None, s.group(1))
    return result


def od65_segments(obj):
    """Names of the segments this object puts bytes in. ca65 emits the
    default segments (CODE, RODATA, BSS, DATA, ZEROPAGE, NULL) in every
    object at size 0, so only a non-zero size counts."""
    out = run(["od65", "--dump-segments", obj])
    segs = re.findall(r'Name:\s*"([^"]+)"\s*\n\s*Flags:\s*\d+\s*\n\s*Size:\s*(\d+)',
                      out)
    if not segs:
        sys.exit(f"od65 segment parse found nothing in {obj}")
    return [n for n, size in segs if int(size) > 0]


def measure(archive):
    tag = archive[:-2]
    work = os.path.join(WORK, tag)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    apath = os.path.join(LIB, archive)
    stub_o = os.path.join(work, "footprint_stub.o")
    run(["ca65", "--cpu", "6502", "-o", stub_o, STUB])
    mapf = os.path.join(work, "link.map")
    run(["ld65", "-C", CFG, "-m", mapf, "-o", os.path.join(work, "link.prg"),
         stub_o, apath])
    segs = map_segments(mapf)

    members = run(["ar65", "t", apath]).split()
    if not members:
        sys.exit(f"{archive}: ar65 lists no members")
    run(["ar65", "x", apath] + members, cwd=work)   # x needs explicit names
    exports, member_segs = {}, {}
    for m in members:
        p = os.path.join(work, m)
        for n, v in od65_exports(p).items():
            exports[n] = (v[0], v[1], m)
        member_segs[m] = od65_segments(p)
    return segs, members, exports, member_segs


def main():
    check = "--check" in sys.argv
    failures = []
    rows = []
    for archive in ARCHIVES:
        if not os.path.exists(os.path.join(LIB, archive)):
            failures.append(f"{archive}: not built")
            continue
        segs, members, exp, msegs = measure(archive)

        def fail(msg):
            failures.append(f"{archive}: {msg}")

        if not members or not exp or not segs:
            fail("empty measurement population")
            continue
        size = {k: segs.get(SEG + k, (0, 0))[1]
                for k in ("CODE", "RODATA", "TABLES", "BSS")}
        if size["CODE"] == 0 or size["RODATA"] == 0 or size["BSS"] == 0:
            fail(f"library segments missing from the link map: {size}")
        resident = size["CODE"] + size["RODATA"] + size["TABLES"]
        rows.append((archive, size, resident, exp))

        def val(name):
            if name not in exp:
                fail(f"{name} not exported")
                return None
            return exp[name][0]

        r = val("LIB_SHA2_RESIDENT_BYTES")
        if r is not None and not (r >= resident and r % 256 == 0
                                  and r - resident < 256):
            fail(f"RESIDENT_BYTES {r} vs measured {resident} "
                 f"(want the next multiple of 256 at or above it: "
                 f"{(resident + 255) // 256 * 256})")
        zp = [n for n, (v, s, m) in exp.items()
              if m == "zp_config.o" and s == "zeropage"]
        if not zp:
            fail("zp_config.o exports no zeropage slot")
        z = val("LIB_SHA2_ZP_USAGE_BYTES")
        if z is not None and z != 2 * len(zp):
            fail(f"ZP_USAGE_BYTES {z} != 2 x {len(zp)} slots {sorted(zp)}")
        for n in ("LIB_SHA2_REU_BANKS_USED", "LIB_SHA2_COLD_BYTES"):
            v = val(n)
            if v not in (None, 0):
                fail(f"{n} = {v}, expected 0")
        if val("LIB_SHA2_UPDATE_MAX") not in (None, 0xFFFF):
            fail("UPDATE_MAX is not 65535 (sha2_len is 16-bit)")
        k = val("LIB_SHA2_PRECALC_sha384_k_SIZE")
        if k is not None and k != K_TABLE_BYTES:
            fail(f"precalc sha384_k SIZE {k} != {K_TABLE_BYTES}")
        rot = exp.get("LIB_SHA2_PRECALC_sha384_rotr_lut_SIZE")
        if size["TABLES"] and (rot is None or rot[0] != size["TABLES"]):
            fail(f"TABLES is {size['TABLES']} B but sha384_rotr_lut row is {rot}")
        if not size["TABLES"] and rot is not None:
            fail("sha384_rotr_lut row exported but archive ships no TABLES")
        bare = [n for n in exp if n.startswith(("LIB_VERSION_", "LIB_PRECALC_"))
                or n == "LIB_ABI_VERSION"]
        if bare:
            fail(f"bare exports present: {bare}")
        for m, ss in msegs.items():
            bad = DEFAULT_SEGS.intersection(ss)
            if bad:
                fail(f"member {m} defines default segment(s) {sorted(bad)}")

    print(f"{'archive':24s} {'code':>6s} {'rodata':>6s} {'tables':>6s} "
          f"{'bss':>6s} {'resident':>8s} {'declared':>8s} {'zp':>3s}")
    for archive, s, res, exp in rows:
        dec = exp.get("LIB_SHA2_RESIDENT_BYTES", (None,))[0]
        zp = exp.get("LIB_SHA2_ZP_USAGE_BYTES", (None,))[0]
        print(f"{archive:24s} {s['CODE']:6d} {s['RODATA']:6d} {s['TABLES']:6d} "
              f"{s['BSS']:6d} {res:8d} {str(dec):>8s} {str(zp):>3s}")
    if failures:
        print("\nFOOTPRINT CHECK FAILURES:" if check else "\nMismatches:")
        for f in failures:
            print(f"  {f}")
        if check:
            sys.exit(1)
    elif check:
        print(f"\nOK: {len(rows)} archives checked")


if __name__ == "__main__":
    main()
