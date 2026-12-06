#!/usr/bin/env python3
"""bench_https_sha256.py - build c64-https's original SHA-256 standalone and
measure it the same way tools/bench_sha256.py measures c64-sha2's.

    <harness python> tools/bench_https_sha256.py --https-repo PATH [--commit REV] [--seed N]

Reads c64-https only through `git show REV:...` (never its working tree):
  src/crypto/sha256.s   assembled unmodified
  src/constants.inc     only the three ZP equates sha256.s uses are taken
                        (sha_temp1, sha_temp2, sha256_round), at their
                        c64-https addresses
  src/data.s            the block from `.export input_buffer` through
                        `sha256_len:` is copied verbatim into a BSS stub, so
                        the state layout (and sha256.s's contiguity asserts)
                        match c64-https
Everything is written under build/https/. The original links with
test/test_main.s (-D TEST_HTTPS) into a PRG with the same bench_run (CIA2
32-bit cycle counter, IRQs masked, display off) as c64-sha2's test PRGs.

Measurements (each gated by an oracle before its cycles are kept):
  * size: CRYPTO_AUX_CODE / CRYPTO_RODATA from the ld65 map, and the BSS
    stub's size;
  * sha256_process_block on random blocks from the IV: the result must equal
    the host FIPS compression oracle (tools/test_sha256.py). The original's
    rotate primitives branch on data (`bcc` in sha256_rotr1/rotl1), so the
    count varies with the block: min / max / mean over --blocks blocks are
    reported, not one number;
  * the original's one-shot sha256_update + sha256_final (input_buffer,
    <= 255 bytes) for a 55-byte message, checked against hashlib.
"""

import argparse
import hashlib
import os
import random
import re
import secrets
import statistics
import subprocess
import sys

from c64_test_harness import Labels, read_bytes, write_bytes, jsr

import sha2_vice as sv
from bench_sha512 import timed_call
from test_sha256 import IV, host_compress

ROOT = sv.PROJECT_ROOT
OUT = os.path.join(ROOT, "build", "https")
TRAMPOLINE = 0xC000

CFG = """\
MEMORY {
    LOADADDR: start = $07FF, size = $0002, file = %O;
    MAIN:     start = $0801, size = $97FF, file = %O;
}
SEGMENTS {
    LOADADDR:        load = LOADADDR, type = ro;
    EXEHDR:          load = MAIN, type = ro;
    CODE:            load = MAIN, type = ro;
    CRYPTO_AUX_CODE: load = MAIN, type = ro;
    CRYPTO_RODATA:   load = MAIN, type = ro;
    BSS:             load = MAIN, type = bss;
    HTTPS_SHA_BSS:   load = MAIN, type = bss;
}
"""


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        sys.exit(f"FAILED: {' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return r.stdout


def git_show(repo, rev, path):
    return run(["git", "-C", repo, "show", f"{rev}:{path}"])


def build(repo, rev):
    os.makedirs(OUT, exist_ok=True)
    sha = git_show(repo, rev, "src/crypto/sha256.s")
    consts = git_show(repo, rev, "src/constants.inc")
    data = git_show(repo, rev, "src/data.s")

    zp = []
    for name in ("sha_temp1", "sha_temp2", "sha256_round"):
        m = re.search(rf"^{name}\s*=\s*\$([0-9A-Fa-f]+).*$", consts, re.M)
        if not m:
            sys.exit(f"{name} not found in {rev}:src/constants.inc")
        zp.append(m.group(0))
    with open(os.path.join(OUT, "constants.inc"), "w") as f:
        f.write(f"; extracted from c64-https {rev}:src/constants.inc\n")
        f.write("\n".join(zp) + "\n")

    lines = data.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == ".export input_buffer")
    end = next(i for i, l in enumerate(lines) if l.startswith("sha256_len:"))
    with open(os.path.join(OUT, "https_data.s"), "w") as f:
        f.write(f"; verbatim from c64-https {rev}:src/data.s lines "
                f"{start + 1}-{end + 1}\n.segment \"HTTPS_SHA_BSS\"\n")
        f.write("\n".join(lines[start:end + 1]) + "\n")
    with open(os.path.join(OUT, "sha256.s"), "w") as f:
        f.write(sha)
    with open(os.path.join(OUT, "https.cfg"), "w") as f:
        f.write(CFG)

    objs = []
    for src, extra in ((os.path.join(OUT, "sha256.s"), []),
                       (os.path.join(OUT, "https_data.s"), []),
                       (os.path.join(ROOT, "test", "test_main.s"), ["-D", "TEST_HTTPS=1"])):
        obj = os.path.join(OUT, os.path.basename(src)[:-2] + ".o")
        run(["ca65", "--cpu", "6502", "-g", "-I", OUT] + extra + ["-o", obj, src])
        objs.append(obj)
    prg = os.path.join(OUT, "https-sha256.prg")
    mapf = os.path.join(OUT, "https-sha256.map")
    raw = os.path.join(OUT, "labels-raw.txt")
    run(["ld65", "-C", os.path.join(OUT, "https.cfg"), "-o", prg, "-m", mapf,
         "-Ln", raw, objs[2], objs[0], objs[1]])
    labels = os.path.join(OUT, "labels.txt")
    with open(raw) as fi, open(labels, "w") as fo:
        for l in fi:
            fo.write(re.sub(r"^al ([0-9A-Fa-f]{2})([0-9A-Fa-f]{4}) ", r"al C:\2 ", l))
    sizes = {}
    on = False
    for l in open(mapf):
        if l.startswith("Segment list:"):
            on = True
        m = on and re.match(r"^(\S+)\s+[0-9A-F]{6}\s+[0-9A-F]{6}\s+([0-9A-F]{6})", l)
        if m:
            sizes[m.group(1)] = int(m.group(2), 16)
    return prg, labels, sizes


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--https-repo", required=True)
    ap.add_argument("--commit", default="edaab56")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--blocks", type=int, default=8)
    args = ap.parse_args()
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    rng = random.Random(seed)
    print(f"c64-https {args.commit} SHA-256, seed {seed}")

    prg, labels_path, sizes = build(args.https_repo, args.commit)
    print(f"size: CRYPTO_AUX_CODE {sizes.get('CRYPTO_AUX_CODE')} B, "
          f"CRYPTO_RODATA {sizes.get('CRYPTO_RODATA')} B, "
          f"SHA state BSS {sizes.get('HTTPS_SHA_BSS')} B "
          f"(incl. input_buffer 256 + input_length 1)")
    L = Labels.from_file(labels_path)
    for n in ("sha256_init", "sha256_process_block", "sha256_update",
              "sha256_final", "sha256_block", "sha256_h0", "sha256_hash",
              "input_buffer", "input_length", "bench_run", "bench_rts"):
        if L.address(n) is None:
            sys.exit(f"FATAL: label {n} missing")

    failures = 0
    with sv.start_manager(prg) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        sv.wait_ready(t)
        cal = [timed_call(t, L, L["bench_rts"], 10.0) for _ in range(3)]
        if len(set(cal)) != 1:
            sys.exit(f"FATAL: calibration not stable: {cal}")
        print(f"Calibration: {cal[0]} cycles")

        cycles = []
        for i in range(args.blocks):
            blk = bytes(rng.getrandbits(8) for _ in range(64))
            jsr(t, L["sha256_init"], timeout=10.0)
            write_bytes(t, L["sha256_block"], blk)
            cyc = timed_call(t, L, L["sha256_process_block"], 60.0) - cal[0]
            raw = read_bytes(t, L["sha256_h0"], 32)
            got = [int.from_bytes(raw[j:j + 4], "big") for j in range(0, 32, 4)]
            if got != host_compress(list(IV), blk):
                print(f"  block {i}: ORACLE MISMATCH, cycles dropped")
                failures += 1
                continue
            cycles.append(cyc)
            print(f"  process_block #{i}: {cyc:,} cycles (oracle OK)", flush=True)

        # one-shot update + final for a 55-byte message
        msg = bytes(rng.getrandbits(8) for _ in range(55))
        write_bytes(t, L["input_buffer"], msg)
        write_bytes(t, L["input_length"], bytes([55]))
        code = bytes([0x20, L["sha256_init"] & 0xFF, L["sha256_init"] >> 8,
                      0x20, L["sha256_update"] & 0xFF, L["sha256_update"] >> 8,
                      0x20, L["sha256_final"] & 0xFF, L["sha256_final"] >> 8, 0x60])
        write_bytes(t, TRAMPOLINE, code)
        one = timed_call(t, L, TRAMPOLINE, 60.0) - cal[0]
        got = read_bytes(t, L["sha256_hash"], 32)
        if got != hashlib.sha256(msg).digest():
            print("  one-shot 55 B: ORACLE MISMATCH")
            failures += 1
        else:
            print(f"  one-shot init+update+final, 55 B (1 block): {one:,} cycles (oracle OK)")
        mgr.release(inst)

    if cycles:
        print(f"\nprocess_block over {len(cycles)} random blocks: "
              f"min {min(cycles):,}  max {max(cycles):,}  "
              f"mean {statistics.mean(cycles):,.0f}  "
              f"spread {max(cycles) - min(cycles):,} cycles "
              f"({'DATA-DEPENDENT' if len(set(cycles)) > 1 else 'constant'})")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
