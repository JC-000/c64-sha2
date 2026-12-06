#!/usr/bin/env python3
"""bench_sha512.py - exact cycle counts for c64-sha2 SHA-384/512 under VICE.

    <harness python> tools/bench_sha512.py --profile fast|compact [--seed N]
                                           [--build-dir DIR]

Method
------
The test PRG's bench_run (test/test_main.s) times one call of (bench_vec)
with IRQs masked, the VIC display off (no badline DMA) and CIA2 timers A+B
chained into a 32-bit phi2 counter, so a result is an exact cycle count at
the emulated 1 MHz clock, not a jiffy estimate. A calibration run against a
bare RTS is subtracted.

Whole messages: for each length L the host writes a trampoline at $C000
    JSR <alg>_init ; per 1 KB chunk: set sha2_src/sha2_len, JSR <alg>_update ;
    JSR <alg>_final ; RTS
and points bench_vec at it. Chunks above 1 KB re-read the same 1 KB staging
buffer, so the bytes hashed are the buffer repeated.

Update cost: init is called untimed, then ONE <alg>_update of L bytes (L below
one block, so no compression) is timed on its own, then final is called
untimed and its digest checked. L=0 gives the fixed cost of a call; the slope
between the shortest and longest non-zero L gives the per-byte cost.

Gates (a length that fails one is reported UNVERIFIED and its cycles are
dropped; any UNVERIFIED row makes the tool exit 1):
  * oracle: the digest each TIMED run left in <alg>_digest must equal hashlib
    over exactly the bytes that run hashed;
  * data independence (L > 0 only): the same L is timed on five buffers,
    all-zero, all-$FF, alternating $55/$AA, and two random ones, and all
    five cycle counts must be equal.

The data-independence gate is a SAMPLING gate, not a proof: five inputs that
happen to take the same path through a data-dependent branch would pass it.
What it reliably catches is a branch whose outcome varies across these
inputs at the lengths measured; the constant-time argument itself is the
source review (every branch tests a length, an index or a ROM constant). At
L=0 no message byte is read, so L=0 makes no independence claim and is timed
once.

Reported per-block cost is the steady-state difference
(cycles(L=4096) - cycles(L=1024)) / 24 blocks, which includes the per-byte
update cost of 128 bytes and excludes init/final.
"""

import argparse
import hashlib
import random
import secrets
import sys

from c64_test_harness import read_bytes, write_bytes, jsr

import sha2_vice as sv

TRAMPOLINE = 0xC000
LENGTHS = [0, 111, 112, 128, 1024, 1536, 4096]
UPDATE_LENGTHS = [0, 1, 2, 127]     # all below one 128-byte block
ALGS = ("sha512", "sha384")


def blocks_for(n):
    return (n + 1 + 16 + 127) // 128


def chunk_lengths(n):
    out = [sv.MSG_BUF_SIZE] * (n // sv.MSG_BUF_SIZE)
    if n % sv.MSG_BUF_SIZE:
        out.append(n % sv.MSG_BUF_SIZE)
    return out


def data_sets(rng):
    """Five 1 KB staging buffers for the data-independence gate."""
    n = sv.MSG_BUF_SIZE
    return [("zero", bytes(n)),
            ("ff", b"\xff" * n),
            ("55aa", b"\x55\xaa" * (n // 2)),
            ("rand-1", bytes(rng.getrandbits(8) for _ in range(n))),
            ("rand-2", bytes(rng.getrandbits(8) for _ in range(n)))]


def trampoline(labels, alg, n):
    buf, src, ln = labels["sha2_test_msg"], labels["sha2_src"], labels["sha2_len"]
    assert src < 0x100 and ln < 0x100

    def jsr_(a):
        return [0x20, a & 0xFF, a >> 8]

    code = jsr_(labels[f"{alg}_init"])
    for c in chunk_lengths(n):
        code += [0xA9, buf & 0xFF, 0x85, src, 0xA9, buf >> 8, 0x85, src + 1,
                 0xA9, c & 0xFF, 0x85, ln, 0xA9, c >> 8, 0x85, ln + 1]
        code += jsr_(labels[f"{alg}_update"])
    code += jsr_(labels[f"{alg}_final"]) + [0x60]
    return bytes(code)


def raw_to_cycles(raw):
    ta = raw[0] | (raw[1] << 8)
    tb = raw[2] | (raw[3] << 8)
    return (0xFFFF - ta) + 65536 * (0xFFFF - tb)


def timed_call(t, labels, target, timeout):
    write_bytes(t, labels["bench_vec"], sv.le16(target))
    jsr(t, labels["bench_run"], timeout=timeout)
    return raw_to_cycles(read_bytes(t, labels["bench_cycles"], 4))


def calibrate(t, labels):
    cal = [timed_call(t, labels, labels["bench_rts"], 10.0) for _ in range(3)]
    if len(set(cal)) != 1:
        sys.exit(f"FATAL: calibration not stable: {cal}")
    print(f"Calibration (JSR to RTS through bench_run): {cal[0]} cycles")
    return cal[0]


def gated_message(t, labels, alg, n, sets, overhead, digest_len, oracle):
    """Time init/update.../final over n bytes on every data set.

    Returns (cycles, None) or (None, reason)."""
    runs = []
    for name, buf in (sets[:1] if n == 0 else sets):
        write_bytes(t, labels["sha2_test_msg"], buf)
        write_bytes(t, TRAMPOLINE, trampoline(labels, alg, n))
        cyc = timed_call(t, labels, TRAMPOLINE, 600.0) - overhead
        got = read_bytes(t, labels[f"{alg}_digest"], digest_len)
        msg = b"".join(buf[:c] for c in chunk_lengths(n))
        if got != oracle(msg):
            return None, f"oracle mismatch on data set {name}"
        runs.append((name, cyc))
    if len({c for _, c in runs}) != 1:
        return None, "data-dependent cycles " + ", ".join(
            f"{nm}={c}" for nm, c in runs)
    return runs[0][1], None


def gated_update(t, labels, alg, n, buf, overhead, digest_len, oracle):
    """Time ONE <alg>_update of n bytes (init and final untimed).

    Returns (cycles, None) or (None, reason)."""
    write_bytes(t, labels["sha2_test_msg"], buf)
    jsr(t, labels[f"{alg}_init"], timeout=10.0)
    write_bytes(t, labels["sha2_src"], sv.le16(labels["sha2_test_msg"]))
    write_bytes(t, labels["sha2_len"], sv.le16(n))
    cyc = timed_call(t, labels, labels[f"{alg}_update"], 60.0) - overhead
    zp = read_bytes(t, labels["sha2_len"], 2)
    if zp != b"\x00\x00":
        return None, f"sha2_len not consumed ({zp.hex()})"
    jsr(t, labels[f"{alg}_final"], timeout=60.0)
    got = read_bytes(t, labels[f"{alg}_digest"], digest_len)
    if got != oracle(buf[:n]):
        return None, "oracle mismatch"
    return cyc, None


def report_update_cost(tag, costs, lengths):
    """Print the fixed (L=0) and per-byte (slope) cost of one update call."""
    lo, hi = lengths[1], lengths[-1]
    if 0 in costs:
        print(f"{tag}: update fixed cost (L=0) {costs[0]:,} cycles")
    if lo in costs and hi in costs:
        slope = (costs[hi] - costs[lo]) / (hi - lo)
        print(f"{tag}: update per-byte cost {slope:.1f} cycles "
              f"(slope L={lo}..{hi}; " + ", ".join(
                  f"L={n} {costs[n]:,}" for n in lengths if n in costs) + ")")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--profile", choices=sv.PROFILES, required=True)
    ap.add_argument("--seed", type=int, default=None)
    sv.add_build_dir_arg(ap)
    args = ap.parse_args()
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    rng = random.Random(seed)
    print(f"Profile: {args.profile}   seed: {seed}")

    prg, labels_path = sv.build_if_needed(args.profile, args.build_dir)
    labels = sv.load_labels(labels_path, args.profile)
    sets = data_sets(rng)

    results, upd, unverified = {}, {}, []
    with sv.start_manager(prg) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        sv.wait_ready(t)
        overhead = calibrate(t, labels)

        for alg in ALGS:
            dl = sv.DIGEST_LEN[alg]

            def oracle(m, alg=alg):
                return hashlib.new(alg, m).digest()

            for n in UPDATE_LENGTHS:
                cyc, why = gated_update(t, labels, alg, n, sets[3][1],
                                        overhead, dl, oracle)
                if why:
                    unverified.append((alg, f"update L={n}", why))
                else:
                    upd[(alg, n)] = cyc
                    print(f"  {alg} update L={n:3d}: {cyc:>8,} cycles", flush=True)

            for n in LENGTHS:
                cyc, why = gated_message(t, labels, alg, n, sets, overhead,
                                         dl, oracle)
                if why:
                    unverified.append((alg, f"L={n}", why))
                    continue
                results[(alg, n)] = cyc
                note = ("no message bytes: no independence claim" if n == 0
                        else f"{len(sets)} data sets, equal")
                print(f"  {alg} L={n:5d} ({blocks_for(n):2d} blocks): "
                      f"{cyc:>10,} cycles ({note})", flush=True)
        mgr.release(inst)

    print()
    for alg in ALGS:
        a, b = results.get((alg, 1024)), results.get((alg, 4096))
        if a and b:
            d = blocks_for(4096) - blocks_for(1024)
            print(f"{args.profile} {alg}: steady-state {(b - a) / d:,.0f} "
                  f"cycles per 128-byte block (L=4096 vs L=1024, {d} blocks)")
        e = results.get((alg, 0))
        if e:
            print(f"{args.profile} {alg}: init+final on an empty message "
                  f"(1 block) {e:,} cycles")
        c = results.get((alg, 1536))
        if c:
            print(f"{args.profile} {alg}: 1536-byte message end to end "
                  f"{c:,} cycles ({c / 1022727:.1f} s at NTSC 1.02 MHz)")
        report_update_cost(f"{args.profile} {alg}",
                           {n: upd[(alg, n)] for n in UPDATE_LENGTHS
                            if (alg, n) in upd}, UPDATE_LENGTHS)
    if unverified:
        print("\nUNVERIFIED (cycles dropped):")
        for alg, what, why in unverified:
            print(f"  {alg} {what}: {why}")
        sys.exit(1)


if __name__ == "__main__":
    main()
