#!/usr/bin/env python3
"""measure_footprint.py - measure each shipped archive and check its manifest.

    python3 tools/measure_footprint.py [--check] [--build-dir DIR]

--build-dir defaults to <repo>/build; the Makefile passes its BUILD_DIR, so the
check examines the tree it was asked about (it once read ./build whatever
BUILD_DIR said, and went green on a stale tree).

Population: the archive variants come from the Makefile (`make
print-variants`: archive name and member list), and each archive's
algorithms are derived from its members. Any .a in <build-dir>/lib that no
variant builds is a failure, as is an archive whose members differ from the
Makefile's list.

For every archive in that population this:
  1. links test/footprint_stub.s (assembled with the archive's algorithm
     switches, so it imports that archive's whole public surface) against the
     archive with the SHIPPED <build-dir>/lib/sha2-example.cfg, and reads the
     ld65 map (segment list) and label file (-Ln);
  2. extracts the archive's members (ar65 x) and reads every member's
     exports and segments with od65.

Checks (--check), each per archive:
  * RESIDENT: LIB_SHA2_RESIDENT_BYTES >= CODE+RODATA+TABLES as placed (§5
    basis), a multiple of 256, and less than 256 above the measurement.
  * ZP: zp_config.o's zeropage exports == the union of the other members'
    zeropage imports (the claim is what the code uses, in both directions),
    and LIB_SHA2_ZP_USAGE_BYTES == 2 x that count (every slot is a 2-byte
    pointer/counter; see src/zp_config.s).
  * REU_BANKS_USED == 0, COLD_BYTES == 0, UPDATE_MAX == 65535.
  * §8.4 rows: present iff the algorithm is. SIZE is MEASURED from the link
    (end label minus start label for the K tables, the TABLES segment for the
    rotate LUTs), REGION from the segment the table was placed in, SHARED
    must be NO. A row for an algorithm the archive lacks is a failure.
  * Segments: each algorithm's CODE/RODATA/BSS are in the link; no segment of
    an algorithm the archive lacks is.
  * Surface: each algorithm member exports EXACTLY its API (no helpers).
  * §1/§8.4 carve-out: no bare LIB_VERSION_* / LIB_ABI_VERSION /
    LIB_PRECALC_* export in any member.
  * §4: no member puts bytes in a default-named segment.
And once:
  * ZP census: src/zp_config.s assembled with NO consumer -D (the shipped
    defaults, every slot claimed) must not overlap any default zero-page
    claim in SIBLING_ZP below. That table is a census taken by hand from the
    sibling repositories at the commits listed; this leg catches our defaults
    drifting back into it, NOT siblings moving (re-take the census for that).
    The same defaults must also lie outside the consumer ZP area the shipped
    example cfg declares (ld65 cannot see equates, so nothing else would).

The population is checked to be non-empty at every step, so the check cannot
pass by examining nothing.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STUB = os.path.join(ROOT, "test", "footprint_stub.s")
ZP_SRC = os.path.join(ROOT, "src", "zp_config.s")

# The archive population is NOT listed here: it comes from the Makefile
# (`make print-variants`), and an archive's algorithms are derived from its
# members. A member name not in this map or in COMMON_MEMBERS fails the check.
ALG_OF_MEMBER = {"sha512": "sha512", "sha512_compact": "sha512", "sha256": "sha256"}
COMMON_MEMBERS = {"lib_version", "zp_config", "lib_manifest", "precalc_manifest"}
SEG = {"sha512": "LIB_SHA2_SHA512_", "sha256": "LIB_SHA2_SHA256_"}
STUB_DEF = {"sha512": "FP_SHA512", "sha256": "FP_SHA256"}
MEMBERS = {"sha512": ("sha512.o", "sha512_compact.o"), "sha256": ("sha256.o",)}
SURFACE = {
    "sha512": {"sha384_init", "sha512_init", "sha384_update", "sha512_update",
               "sha384_final", "sha512_final", "sha384_digest", "sha512_digest"},
    "sha256": {"sha256_init", "sha256_update", "sha256_final",
               "sha256_compress", "sha256_digest", "sha256_block",
               "sha256_ctx", "SHA256_CTX_SIZE"},
}
# §8.4 K-table rows, measured as (end label - start label) in the link.
K_ROWS = {"sha512": ("sha384_k", "k_table", "k_table_end"),
          "sha256": ("sha256_k", "sha256_k_table", "sha256_k_table_end")}
# src/precalc_table.inc
REGION_RAM, REGION_RODATA, SHARED_NO = 0x01, 0x03, 0x00
DEFAULT_SEGS = {"CODE", "RODATA", "DATA", "BSS", "ZEROPAGE"}
KINDS = ("CODE", "RODATA", "TABLES", "BSS")

# Default zero-page claims of the sibling libraries (inclusive ranges), read
# from each repository's committed HEAD on 2026-12-06. See src/zp_config.s
# for the census narrative.
SIBLING_ZP = {
    "c64-https edaab56 (constants.inc, zp_canon.inc; ip65 ZP $02-$1B; "
    "ZP_CRYPTO/ZP_WIDE $22-$7F, ML-KEM at $40-$4F)":
        [(0x02, 0x3F), (0x40, 0x7F), (0xFB, 0xFF)],
    "c64-wireguard 4d10903 (zp_config.inc, cc20_work $40-$7F)":
        [(0x02, 0x2D), (0x40, 0x7F), (0xFB, 0xFE)],
    "c64-x25519 1fbf967 (zp_config.s, fe_wide $40-$7F)":
        [(0x14, 0x16), (0x1C, 0x1C), (0x1E, 0x2F), (0x40, 0x7F)],
    "c64-ChaCha20-Poly1305 d99f832 (zp_config.s, cc20_work $40-$7F)":
        [(0x02, 0x09), (0x14, 0x1F), (0x40, 0x7F), (0xFB, 0xFE)],
    "c64-polyval 8815ecd (zp_config.s)":
        [(0x02, 0x09), (0x10, 0x30), (0xFB, 0xFE)],
    "c64-mlkem 2948f0f (zp_config.s, standalone default)":
        [(0x30, 0x3F)],
    "c64-nist-curves 3583788 (zp_config.s)":
        [(0x02, 0x0B), (0x22, 0x2A), (0x2C, 0x2D), (0x3B, 0x3C), (0xFB, 0xFE)],
    "c64-aes256-ecdsa 820afdd (zp_config.s)":
        [(0x02, 0x12), (0x22, 0x2B), (0x39, 0x3C), (0xFB, 0xFE)],
    "KERNAL work area": [(0x90, 0xFA)],
}

LIB = WORK = CFG = None


def set_build_dir(path):
    global LIB, WORK, CFG
    b = os.path.abspath(path)
    LIB = os.path.join(b, "lib")
    WORK = os.path.join(b, "footprint")
    CFG = os.path.join(LIB, "sha2-example.cfg")
    print(f"Build dir: {b}")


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


def link_labels(path):
    """name -> address from an ld65 -Ln file; a name seen twice maps to None
    (ambiguous), so a check can refuse it instead of guessing."""
    out = {}
    for line in open(path):
        m = re.match(r"^al\s+([0-9A-Fa-f]+)\s+\.(\S+)", line)
        if m:
            n, a = m.group(2), int(m.group(1), 16)
            out[n] = a if n not in out else None
    return out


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


def od65_imports(obj):
    """name -> address size of every import of obj."""
    out = run(["od65", "--dump-imports", obj])
    count = re.search(r"Count:\s*(\d+)", out)
    entries = re.split(r"\n\s*Index:\s*\d+\s*\n", out)[1:]
    if count is None or len(entries) != int(count.group(1)):
        sys.exit(f"od65 import parse mismatch in {obj}")
    result = {}
    for e in entries:
        n = re.search(r'Name:\s*"([^"]+)"', e)
        s = re.search(r"Address size:\s*0x[0-9A-Fa-f]+\s+\((\w+)\)", e)
        if n is None or s is None:
            sys.exit(f"od65 import entry unparsed in {obj}:\n{e}")
        result[n.group(1)] = s.group(1)
    return result


def population(failures):
    """archive -> (algorithms, expected members), from `make print-variants`.

    Also fails any .a in the lib dir that no variant produces."""
    out = run(["make", "-s", "-C", ROOT, "print-variants"])
    pop = {}
    for line in out.splitlines():
        words = line.split()
        if not words:
            continue
        archive, members = words[0], words[1:]
        algs = []
        for m in members:
            if m in ALG_OF_MEMBER:
                if ALG_OF_MEMBER[m] not in algs:
                    algs.append(ALG_OF_MEMBER[m])
            elif m not in COMMON_MEMBERS:
                failures.append(f"{archive}: unknown member {m} (Makefile)")
        if not algs:
            failures.append(f"{archive}: no algorithm member (Makefile)")
        pop[archive] = (tuple(algs), sorted(m + ".o" for m in members))
    if not pop:
        sys.exit("make print-variants listed no archive variant")
    if os.path.isdir(LIB):
        for f in sorted(os.listdir(LIB)):
            if f.endswith(".a") and f not in pop:
                failures.append(f"{f}: in {LIB} but no Makefile variant builds it")
    return pop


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


def measure(archive, algs):
    work = os.path.join(WORK, archive[:-2])
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    apath = os.path.join(LIB, archive)
    stub_o = os.path.join(work, "footprint_stub.o")
    defs = []
    for a in algs:
        defs += ["-D", f"{STUB_DEF[a]}=1"]
    run(["ca65", "--cpu", "6502"] + defs + ["-o", stub_o, STUB])
    mapf = os.path.join(work, "link.map")
    lblf = os.path.join(work, "link.lbl")
    run(["ld65", "-C", CFG, "-m", mapf, "-Ln", lblf,
         "-o", os.path.join(work, "link.prg"), stub_o, apath])
    segs = map_segments(mapf)
    labels = link_labels(lblf)

    members = run(["ar65", "t", apath]).split()
    if not members:
        sys.exit(f"{archive}: ar65 lists no members")
    run(["ar65", "x", apath] + members, cwd=work)   # x needs explicit names
    exports, member_exports, member_segs, zp_imports = {}, {}, {}, set()
    for m in members:
        p = os.path.join(work, m)
        member_exports[m] = od65_exports(p)
        for n, v in member_exports[m].items():
            exports[n] = (v[0], v[1], m)
        member_segs[m] = od65_segments(p)
        if m != "zp_config.o":
            zp_imports |= {n for n, s in od65_imports(p).items()
                           if s == "zeropage"}
    return (segs, labels, members, exports, member_exports, member_segs,
            zp_imports)


def region_of(addr, segs):
    """§8.4 region code of the placed segment holding addr (None if none)."""
    for name, (start, size) in segs.items():
        if start <= addr < start + size:
            if name.endswith(("_RODATA", "_TABLES")):
                return REGION_RODATA
            if name.endswith("_BSS"):
                return REGION_RAM
            return ("unclassified", name)
    return None


def zp_census(failures):
    """The shipped ZP defaults must clear every sibling's default claim."""
    work = os.path.join(WORK, "zp_census")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    obj = os.path.join(work, "zp_config.o")
    # Every slot claimed (SHA-512 fast + SHA-256), no consumer -D.
    run(["ca65", "--cpu", "6502", "-I", os.path.join(ROOT, "src"),
         "-D", "SHA2_WITH_SHA512=1", "-D", "SHA2_WITH_SHA256=1",
         "-o", obj, ZP_SRC])
    slots = {n: v for n, (v, s) in od65_exports(obj).items() if s == "zeropage"}
    if len(slots) != 4 or None in slots.values():
        failures.append(f"zp census: expected 4 valued default slots, got {slots}")
        return slots
    for n, v in sorted(slots.items()):
        for who, ranges in SIBLING_ZP.items():
            for lo, hi in ranges:
                if v <= hi and v + 1 >= lo:
                    failures.append(
                        f"zp census: default {n} ${v:02X}-${v + 1:02X} overlaps "
                        f"{who} claim ${lo:02X}-${hi:02X}")
    # The shipped example cfg hands the consumer a ZP memory area for its own
    # ZEROPAGE segment; ld65 cannot see our equates, so it must avoid them.
    with open(CFG) as f:
        m = re.search(r"^\s*ZP:\s*start\s*=\s*\$([0-9A-Fa-f]+)\s*,"
                      r"\s*size\s*=\s*\$([0-9A-Fa-f]+)", f.read(), re.M)
    if not m:
        failures.append(f"zp census: no `ZP: start = $.., size = $..` area in {CFG}")
        return slots
    lo = int(m.group(1), 16)
    hi = lo + int(m.group(2), 16) - 1
    for n, v in sorted(slots.items()):
        if v <= hi and v + 1 >= lo:
            failures.append(
                f"zp census: default {n} ${v:02X}-${v + 1:02X} lies in the "
                f"example cfg's consumer ZP area ${lo:02X}-${hi:02X}")
    return slots


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--build-dir", default=os.path.join(ROOT, "build"))
    args = ap.parse_args()
    check = args.check
    set_build_dir(args.build_dir)
    failures = []
    rows = []
    pop = population(failures)
    for archive, (algs, want_members) in pop.items():
        if not os.path.exists(os.path.join(LIB, archive)):
            failures.append(f"{archive}: not built")
            continue
        if not algs:
            continue
        segs, labels, members, exp, mexp, msegs, zp_imp = measure(archive, algs)

        def fail(msg, archive=archive):
            failures.append(f"{archive}: {msg}")

        if not members or not exp or not segs or not labels:
            fail("empty measurement population")
            continue
        if sorted(members) != want_members:
            fail(f"members {sorted(members)} != Makefile {want_members}")

        size = {k: 0 for k in KINDS}
        for a in algs:
            for k in ("CODE", "RODATA", "BSS"):
                if segs.get(SEG[a] + k, (0, 0))[1] == 0:
                    fail(f"{SEG[a]}{k} missing from the link map")
            for k in KINDS:
                size[k] += segs.get(SEG[a] + k, (0, 0))[1]
        for a in SEG:
            if a not in algs:
                stray = [s for s in segs if s.startswith(SEG[a])]
                if stray:
                    fail(f"segments of an algorithm it does not ship: {stray}")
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
        # The claim must be what the code uses: zp_config's slots must equal
        # the union of the other members' zeropage imports. (Comparing the
        # manifest with zp_config alone is a self-comparison: both come from
        # the same switches, so an over-claim in both passed.)
        if not zp_imp:
            fail("no member imports a zeropage slot")
        if set(zp) != zp_imp:
            fail(f"zp_config slots {sorted(zp)} != slots the members import "
                 f"{sorted(zp_imp)}")
        z = val("LIB_SHA2_ZP_USAGE_BYTES")
        if z is not None and z != 2 * len(zp):
            fail(f"ZP_USAGE_BYTES {z} != 2 x {len(zp)} slots {sorted(zp)}")
        for n in ("LIB_SHA2_REU_BANKS_USED", "LIB_SHA2_COLD_BYTES"):
            v = val(n)
            if v not in (None, 0):
                fail(f"{n} = {v}, expected 0")
        if val("LIB_SHA2_UPDATE_MAX") not in (None, 0xFFFF):
            fail("UPDATE_MAX is not 65535 (sha2_len is 16-bit)")

        # §8.4 rows: present iff the algorithm is; every field measured.
        def row_check(name, size_meas, region_meas):
            got = {f: val(f"LIB_SHA2_PRECALC_{name}_{f}")
                   for f in ("SIZE", "REGION", "SHARED")}
            if got["SIZE"] is not None and got["SIZE"] != size_meas:
                fail(f"precalc {name} SIZE {got['SIZE']} != measured {size_meas}")
            if got["REGION"] is not None and got["REGION"] != region_meas:
                fail(f"precalc {name} REGION {got['REGION']} != measured "
                     f"{region_meas} (placed segment)")
            if got["SHARED"] is not None and got["SHARED"] != SHARED_NO:
                fail(f"precalc {name} SHARED {got['SHARED']} != NO "
                     f"(no §8 shared primitive here)")

        for a, (name, lo, hi) in K_ROWS.items():
            key = f"LIB_SHA2_PRECALC_{name}_SIZE"
            if a not in algs:
                if key in exp:
                    fail(f"precalc row {name} exported but {a} is not shipped")
                continue
            s, e = labels.get(lo), labels.get(hi)
            if s is None or e is None:
                fail(f"cannot measure {name}: labels {lo}/{hi} missing or "
                     f"ambiguous in the link")
                continue
            row_check(name, e - s, region_of(s, segs))
        tab = SEG["sha512"] + "TABLES"
        rot = "LIB_SHA2_PRECALC_sha384_rotr_lut_SIZE"
        if size["TABLES"]:
            row_check("sha384_rotr_lut", size["TABLES"],
                      region_of(segs[tab][0], segs))
        elif rot in exp:
            fail("sha384_rotr_lut row exported but archive ships no TABLES")

        # Surface: each algorithm member exports exactly its API.
        for a in algs:
            found = [m for m in MEMBERS[a] if m in mexp]
            if len(found) != 1:
                fail(f"expected one {a} member of {MEMBERS[a]}, found {found}")
                continue
            got = set(mexp[found[0]])
            if got != SURFACE[a]:
                extra, missing = sorted(got - SURFACE[a]), sorted(SURFACE[a] - got)
                fail(f"{found[0]} surface: extra {extra}, missing {missing}")

        bare = [n for n in exp if n.startswith(("LIB_VERSION_", "LIB_PRECALC_"))
                or n == "LIB_ABI_VERSION"]
        if bare:
            fail(f"bare exports present: {bare}")
        for m, ss in msegs.items():
            bad = DEFAULT_SEGS.intersection(ss)
            if bad:
                fail(f"member {m} defines default segment(s) {sorted(bad)}")

    slots = zp_census(failures)

    print(f"{'archive':24s} {'code':>6s} {'rodata':>6s} {'tables':>6s} "
          f"{'bss':>6s} {'resident':>8s} {'declared':>8s} {'zp':>3s}")
    for archive, s, res, exp in rows:
        dec = exp.get("LIB_SHA2_RESIDENT_BYTES", (None,))[0]
        zp = exp.get("LIB_SHA2_ZP_USAGE_BYTES", (None,))[0]
        print(f"{archive:24s} {s['CODE']:6d} {s['RODATA']:6d} {s['TABLES']:6d} "
              f"{s['BSS']:6d} {res:8d} {str(dec):>8s} {str(zp):>3s}")
    print("ZP defaults: " + ", ".join(
        f"{n}=${v:02X}" for n, v in sorted(slots.items(), key=lambda x: x[1] or 0)
        if v is not None))
    if failures:
        print("\nFOOTPRINT CHECK FAILURES:" if check else "\nMismatches:")
        for f in failures:
            print(f"  {f}")
        if check:
            sys.exit(1)
    elif check:
        print(f"\nOK: {len(rows)} archives checked, ZP census clear")


if __name__ == "__main__":
    main()
