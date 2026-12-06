#!/usr/bin/env python3
"""bench_sha256.py - exact cycle counts for c64-sha2 SHA-256 under VICE.

    <harness python> tools/bench_sha256.py [--seed N] [--build-dir DIR]

Same method and gates as tools/bench_sha512.py (CIA2 32-bit cycle counter,
IRQs masked, display off, calibration subtracted; every timed run's digest
checked against hashlib; every L > 0 timed on five buffers, all-zero,
all-$FF, alternating $55/$AA and two random, which must take identical
cycles; the update fixed and per-byte cost timed on their own). As there,
the data-independence gate is a SAMPLING gate, not a proof, and L=0 makes no
independence claim. Adds:

  * sha256_compress timed on its own (one block through the block-level
    entry, length accounting included) on the first 64 bytes of each of the
    five buffers, gated against the host compression oracle in
    tools/test_sha256.py; the five counts must be equal.

Reported per-block cost is (cycles(L=4096) - cycles(L=1024)) / 48 blocks
through update, which includes update's per-byte copy.
"""

import argparse
import hashlib
import random
import secrets
import sys

from c64_test_harness import read_bytes, write_bytes, jsr

import sha2_vice as sv
from bench_sha512 import (calibrate, data_sets, gated_message, gated_update,
                          report_update_cost, timed_call)
from test_sha256 import IV, host_compress

LENGTHS = [0, 55, 56, 64, 1024, 1536, 4096]
UPDATE_LENGTHS = [0, 1, 2, 63]      # all below one 64-byte block


def blocks_for(n):
    return (n + 1 + 8 + 63) // 64


def oracle(m):
    return hashlib.sha256(m).digest()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seed", type=int, default=None)
    sv.add_build_dir_arg(ap)
    args = ap.parse_args()
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    rng = random.Random(seed)
    print(f"Profile: sha256   seed: {seed}")

    prg, labels_path = sv.build_if_needed("sha256", args.build_dir)
    labels = sv.load_labels(labels_path, "sha256")
    sets = data_sets(rng)

    results, upd, unverified = {}, {}, []
    with sv.start_manager(prg) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        sv.wait_ready(t)
        overhead = calibrate(t, labels)

        # --- sha256_compress alone, on every data set --------------------
        runs = []
        for name, buf in sets:
            blk = buf[:64]
            jsr(t, labels["sha256_init"], timeout=10.0)
            write_bytes(t, labels["sha256_block"], blk)
            cyc = timed_call(t, labels, labels["sha256_compress"], 60.0) - overhead
            raw = read_bytes(t, labels["sha256_h"], 32)
            got = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 32, 4)]
            if got != host_compress(list(IV), blk):
                unverified.append(("sha256_compress", "1 block",
                                   f"oracle mismatch on data set {name}"))
                break
            runs.append((name, cyc))
        else:
            if len({c for _, c in runs}) != 1:
                unverified.append(("sha256_compress", "1 block",
                                   "data-dependent cycles " + ", ".join(
                                       f"{nm}={c}" for nm, c in runs)))
            else:
                results[("compress", 64)] = runs[0][1]
                print(f"  sha256_compress (1 block): {runs[0][1]:>10,} cycles "
                      f"({len(sets)} data sets, equal)", flush=True)

        # --- one update call on its own ----------------------------------
        for n in UPDATE_LENGTHS:
            cyc, why = gated_update(t, labels, "sha256", n, sets[3][1],
                                    overhead, 32, oracle)
            if why:
                unverified.append(("sha256", f"update L={n}", why))
            else:
                upd[n] = cyc
                print(f"  sha256 update L={n:3d}: {cyc:>8,} cycles", flush=True)

        # --- whole messages through init/update/final --------------------
        for n in LENGTHS:
            cyc, why = gated_message(t, labels, "sha256", n, sets, overhead,
                                     32, oracle)
            if why:
                unverified.append(("sha256", f"L={n}", why))
                continue
            results[("sha256", n)] = cyc
            note = ("no message bytes: no independence claim" if n == 0
                    else f"{len(sets)} data sets, equal")
            print(f"  sha256 L={n:5d} ({blocks_for(n):2d} blocks): "
                  f"{cyc:>10,} cycles ({note})", flush=True)
        mgr.release(inst)

    print()
    a, b = results.get(("sha256", 1024)), results.get(("sha256", 4096))
    if a and b:
        d = blocks_for(4096) - blocks_for(1024)
        print(f"sha256: steady-state {(b - a) / d:,.0f} cycles per 64-byte block "
              f"via update (L=4096 vs L=1024, {d} blocks)")
    c = results.get(("compress", 64))
    if c:
        print(f"sha256: sha256_compress {c:,} cycles per block")
    e = results.get(("sha256", 0))
    if e:
        print(f"sha256: empty message (init + 1 block + final) {e:,} cycles")
    m = results.get(("sha256", 1536))
    if m:
        print(f"sha256: 1536-byte message end to end {m:,} cycles "
              f"({m / 1022727:.2f} s at NTSC 1.02 MHz)")
    report_update_cost("sha256", upd, UPDATE_LENGTHS)
    if unverified:
        print("\nUNVERIFIED (cycles dropped):")
        for alg, what, why in unverified:
            print(f"  {alg} {what}: {why}")
        sys.exit(1)


if __name__ == "__main__":
    main()
