#!/usr/bin/env python3
"""bench_sha512.py - exact cycle counts for c64-sha2 SHA-384/512 under VICE.

    <harness python> tools/bench_sha512.py --profile fast|compact [--seed N]

Method
------
The test PRG's bench_run (test/test_main.s) times one call of (bench_vec)
with IRQs masked, the VIC display off (no badline DMA) and CIA2 timers A+B
chained into a 32-bit phi2 counter, so a result is an exact cycle count at
the emulated 1 MHz clock, not a jiffy estimate. A calibration run against a
bare RTS is subtracted.

For each message length L the host writes a trampoline at $C000:
    JSR <alg>_init ; per 1 KB chunk: set sha2_src/sha2_len, JSR <alg>_update ;
    JSR <alg>_final ; RTS
and points bench_vec at it. Chunks above 1 KB re-read the same 1 KB staging
buffer, so the bytes hashed are the buffer repeated.

Gates (a length that fails either is reported UNVERIFIED and its cycles are
dropped):
  * oracle: the digest the TIMED run left in <alg>_digest must equal hashlib
    over exactly the bytes that run hashed;
  * data independence: each length is run twice with different random
    buffers; the two cycle counts must be identical.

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
ALGS = ("sha512", "sha384")


def blocks_for(n):
    return (n + 1 + 16 + 127) // 128


def chunk_lengths(n):
    out = [sv.MSG_BUF_SIZE] * (n // sv.MSG_BUF_SIZE)
    if n % sv.MSG_BUF_SIZE:
        out.append(n % sv.MSG_BUF_SIZE)
    return out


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


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--profile", choices=sv.PROFILES, required=True)
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    rng = random.Random(seed)
    print(f"Profile: {args.profile}   seed: {seed}")

    prg, labels_path = sv.build_if_needed(args.profile)
    labels = sv.load_labels(labels_path)

    results, unverified = {}, []
    with sv.start_manager(prg) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        sv.wait_ready(t)

        cal = [timed_call(t, labels, labels["bench_rts"], 10.0) for _ in range(3)]
        if len(set(cal)) != 1:
            print(f"FATAL: calibration not stable: {cal}")
            sys.exit(1)
        overhead = cal[0]
        print(f"Calibration (JSR to RTS through bench_run): {overhead} cycles")

        for alg in ALGS:
            for n in LENGTHS:
                runs = []
                for _ in range(2):
                    buf = bytes(rng.getrandbits(8) for _ in range(sv.MSG_BUF_SIZE))
                    write_bytes(t, labels["sha2_test_msg"], buf)
                    write_bytes(t, TRAMPOLINE, trampoline(labels, alg, n))
                    cyc = timed_call(t, labels, TRAMPOLINE, 600.0) - overhead
                    got = read_bytes(t, labels[f"{alg}_digest"],
                                     sv.DIGEST_LEN[alg])
                    msg = b"".join(buf[:c] for c in chunk_lengths(n))
                    if got != hashlib.new(alg, msg).digest():
                        unverified.append((alg, n, "oracle mismatch"))
                        break
                    runs.append(cyc)
                else:
                    if runs[0] != runs[1]:
                        unverified.append(
                            (alg, n, f"data-dependent cycles {runs}"))
                    else:
                        results[(alg, n)] = runs[0]
                        print(f"  {alg} L={n:5d} ({blocks_for(n):2d} blocks): "
                              f"{runs[0]:>10,} cycles (2 data sets, equal)",
                              flush=True)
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
    if unverified:
        print("\nUNVERIFIED (cycles dropped):")
        for alg, n, why in unverified:
            print(f"  {alg} L={n}: {why}")
        sys.exit(1)


if __name__ == "__main__":
    main()
