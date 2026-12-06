#!/usr/bin/env python3
"""test_sha256.py - oracle-gated SHA-256 suite for c64-sha2.

    <harness python> tools/test_sha256.py [--seed N] [--verbose]

Oracles: hashlib / hmac for whole messages, and a host-side FIPS 180-4 §6.2.2
compression function for the block-level entry (hashlib does not expose
compression). Before the C64 is touched:
  * the FIPS 180-4 example digests are checked against hashlib;
  * the host compression function, driven over the FIPS §5.1.1 padding, is
    checked against hashlib for messages of 0..300 bytes and a few long ones,
    so the compression oracle is itself validated against hashlib.

Randomness: unseeded by default. A 64-bit seed is drawn from `secrets` and
printed, so any failure can be reproduced with --seed N.

Groups:
  kat        FIPS 180-4 examples (empty, abc, the 448-bit two-block message)
  boundary   random data, lengths {0,1,55,56,57,63,64,65,119,120,127,128,129,
             255,256}, one update call (none for length 0: final after init)
  multi      random data, {1023,1024,1025,4096,8200} in 1 KB update calls.
             8200 B = 65,600 bits: the only case whose bit length carries
             into byte 2 of the 64-bit length counter.
  chain      random lengths split at random points (incl. zero-length updates)
  empty-upd  init, update(len=0), final
  compress   sha256_compress, the block-level entry:
               oracle   random chaining value + random block -> host oracle
                        (plus all-zero and all-$FF blocks), carry must be 0
               counted  init, compress x2, final == hashlib(B1 || B2): the
                        entry advances the length counter by 512 bits
               hmac     HMAC-SHA256 built as c64-https would build it on this
                        API (compress K^ipad / update / final, then the
                        same for K^opad) == hmac.new(key, data, sha256)
               misuse   compress with a partial block buffered must return
                        C=1 and leave the chaining value and length alone
  decimal    the same calls made with D=1 (the library must clear D itself)
Every update call also checks its post-condition (sha2_len = 0, sha2_src
advanced by the length).
"""

import argparse
import hashlib
import hmac
import random
import secrets
import sys
import traceback

from c64_test_harness import read_bytes

import sha2_vice as sv

ALG = "sha256"
PROFILE = "sha256"

FIPS_EXPECTED = {
    b"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq":
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
}

BOUNDARY = [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255, 256]
MULTI = [1023, 1024, 1025, 4096, 8200]

# ---------------------------------------------------------------------------
# Host-side SHA-256 (FIPS 180-4 §4.1.2, §4.2.2, §5.1.1, §5.3.3, §6.2.2).
# Constants derived exactly as tools/gen_sha256_consts.py derives the C64's.
# ---------------------------------------------------------------------------
M32 = 0xFFFFFFFF


def _primes(n):
    out, c = [], 2
    while len(out) < n:
        if all(c % p for p in out if p * p <= c):
            out.append(c)
        c += 1
    return out


def _iroot(x, k):
    lo, hi = 0, 1 << (x.bit_length() // k + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


_P = _primes(64)
IV = [_iroot(p << 64, 2) & M32 for p in _P[:8]]
K = [_iroot(p << 96, 3) & M32 for p in _P]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def host_compress(h, block):
    """FIPS 180-4 §6.2.2 step 1-4 for one 64-byte block; returns new H."""
    w = [int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4)]
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
    a, b, c, d, e, f, g, hh = h
    for t in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (hh + S1 + ch + K[t] + w[t]) & M32
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M32
        a, b, c, d, e, f, g, hh = (t1 + t2) & M32, a, b, c, (d + t1) & M32, e, f, g
    return [(x + y) & M32 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]


def host_sha256(msg):
    padded = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) \
        + (8 * len(msg)).to_bytes(8, "big")
    h = list(IV)
    for i in range(0, len(padded), 64):
        h = host_compress(h, padded[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in h)


def check_oracles(rng):
    for msg, hexd in FIPS_EXPECTED.items():
        if hashlib.sha256(msg).hexdigest() != hexd:
            sys.exit(f"FATAL: hashlib sha256({msg[:8]!r}) disagrees with FIPS 180-4")
    n = 0
    for length in list(range(0, 301)) + [1000, 4096, 8200]:
        msg = bytes(rng.getrandbits(8) for _ in range(length))
        if host_sha256(msg) != hashlib.sha256(msg).digest():
            sys.exit(f"FATAL: host compression oracle disagrees with hashlib "
                     f"at length {length}")
        n += 1
    print(f"Oracle sanity: FIPS digests match hashlib; host compression "
          f"oracle matches hashlib on {n} messages")


# ---------------------------------------------------------------------------
def random_splits(rng, msg):
    out, i = [], 0
    while i < len(msg):
        r = rng.random()
        if r < 0.15:
            n = 0
        elif r < 0.6:
            n = rng.randint(1, 80)
        else:
            n = rng.randint(1, sv.MSG_BUF_SIZE)
        out.append(msg[i:i + n])
        i += n
    if rng.random() < 0.5:
        out.append(b"")
    return out


class Suite:
    def __init__(self, drv, rng, verbose):
        self.drv, self.rng, self.verbose = drv, rng, verbose
        self.passed = self.failed = 0

    def rand(self, n):
        return bytes(self.rng.getrandbits(8) for _ in range(n))

    def ok(self, name):
        self.passed += 1
        if self.verbose:
            print(f"  PASS {name}")

    def bad(self, name, msg):
        self.failed += 1
        print(f"  FAIL {name}: {msg}")

    def compare(self, name, expected, got):
        if got == expected:
            self.ok(name)
        else:
            self.bad(name, f"\n    expected {expected.hex()}\n    got      {got.hex()}")

    def run_case(self, name, msg, chunks=None):
        try:
            got = (self.drv.hash(ALG, msg) if chunks is None
                   else self.drv.hash_chunks(ALG, chunks))
        except AssertionError as e:
            self.bad(name, str(e))
            return
        if chunks is not None:
            name += f" (splits {[len(c) for c in chunks]})"
        self.compare(name, hashlib.sha256(msg).digest(), got)

    # --- groups -------------------------------------------------------------
    def kat(self):
        for msg in FIPS_EXPECTED:
            self.run_case(f"FIPS {msg[:6]!r} ({len(msg)} B)", msg)

    def boundary(self):
        for n in BOUNDARY:
            self.run_case(f"len={n}", self.rand(n))

    def multi(self):
        for n in MULTI:
            self.run_case(f"len={n}", self.rand(n))

    def chain(self):
        for n in (self.rng.randint(1, 200), self.rng.randint(65, 900),
                  self.rng.randint(1000, 3000)):
            msg = self.rand(n)
            self.run_case(f"chain len={n}", msg, chunks=random_splits(self.rng, msg))

    def empty_update(self):
        self.run_case("init/update(0)/final", b"", chunks=[b""])

    def decimal(self):
        """Every call made with the D flag SET (API.md: the library clears D
        itself): a 300 B message in three updates, and a counted
        compress x2 + final, whose carry must still come back 0."""
        d = self.drv
        msg = self.rand(300)
        d.decimal = True
        try:
            self.run_case("D=1 caller (300 B, 3 updates)", msg,
                          chunks=[msg[:100], msg[100:250], msg[250:]])
            b1, b2 = self.rand(64), self.rand(64)
            d.init(ALG)
            c1, c2 = d.compress256(b1), d.compress256(b2)
            got = d.final(ALG)
        finally:
            d.decimal = False
        if c1 or c2:
            self.bad("D=1 compress counted", f"carry {c1},{c2} (want 0,0)")
        else:
            self.compare("D=1 compress counted (init, compress x2, final)",
                         hashlib.sha256(b1 + b2).digest(), got)

    def compress(self):
        d = self.drv
        # oracle: arbitrary chaining values
        blocks = [self.rand(64) for _ in range(4)] + [bytes(64), b"\xff" * 64]
        for i, blk in enumerate(blocks):
            name = f"compress oracle #{i}"
            h = [self.rng.getrandbits(32) for _ in range(8)]
            d.init(ALG)
            d.write_h256(h)
            c = d.compress256(blk)
            got = d.read_h256()
            want = host_compress(h, blk)
            if c != 0:
                self.bad(name, f"carry {c} on a legal call (want 0)")
            elif got != want:
                self.bad(name, "\n    expected " + " ".join(f"{x:08x}" for x in want)
                         + "\n    got      " + " ".join(f"{x:08x}" for x in got))
            else:
                self.ok(name)
        # counted: the entry advances the length counter by 512 bits
        b1, b2 = self.rand(64), self.rand(64)
        d.init(ALG)
        c1, c2 = d.compress256(b1), d.compress256(b2)
        got = d.final(ALG)
        if c1 or c2:
            self.bad("compress counted", f"carry {c1},{c2} (want 0,0)")
        else:
            self.compare("compress counted (init, compress x2, final)",
                         hashlib.sha256(b1 + b2).digest(), got)
        # hmac, the way c64-https would build it on this API
        for dlen in (0, 32, 55, 97):
            key, data = self.rand(32), self.rand(dlen)
            name = f"hmac key=32 data={dlen}"
            try:
                d.init(ALG)
                c1 = d.compress256(bytes(k ^ 0x36 for k in key) + b"\x36" * 32)
                if data:
                    d.update(ALG, data)
                inner = d.final(ALG)
                d.init(ALG)
                c2 = d.compress256(bytes(k ^ 0x5C for k in key) + b"\x5c" * 32)
                d.update(ALG, inner)
                got = d.final(ALG)
            except AssertionError as e:
                self.bad(name, str(e))
                continue
            if c1 or c2:
                self.bad(name, f"carry {c1},{c2} (want 0,0)")
            else:
                self.compare(name, hmac.new(key, data, hashlib.sha256).digest(), got)
        # misuse: a partial block is buffered
        name = "compress misuse (partial block buffered)"
        d.init(ALG)
        try:
            d.update(ALG, self.rand(5))
        except AssertionError as e:
            self.bad(name, str(e))
            return
        h_before = d.read_h256()
        tb = self.drv.l["total_bits"]
        tb_before = read_bytes(d.t, tb, 8)
        c = d.compress256(self.rand(64))
        h_after, tb_after = d.read_h256(), read_bytes(d.t, tb, 8)
        if c != 1:
            self.bad(name, f"carry {c} (want 1)")
        elif h_after != h_before or tb_after != tb_before:
            self.bad(name, "chaining value or length counter changed")
        else:
            self.ok(name)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--verbose", action="store_true")
    sv.add_build_dir_arg(ap)
    args = ap.parse_args()

    seed = args.seed if args.seed is not None else secrets.randbits(64)
    print(f"Profile: {PROFILE}")
    print(f"Seed: {seed} ({'given' if args.seed is not None else 'drawn from secrets'};"
          f" reproduce with --seed {seed})")
    rng = random.Random(seed)
    check_oracles(random.Random(seed ^ 0x5A5A))

    prg, labels_path = sv.build_if_needed(PROFILE, args.build_dir)
    labels = sv.load_labels(labels_path, PROFILE)
    if labels.address("total_bits") is None:
        sys.exit("FATAL: total_bits missing from labels (misuse test needs it)")

    groups = [("kat", Suite.kat), ("boundary", Suite.boundary),
              ("multi", Suite.multi), ("chain", Suite.chain),
              ("empty-update", Suite.empty_update), ("compress", Suite.compress),
              ("decimal", Suite.decimal)]

    aborted = False
    with sv.start_manager(prg) as mgr:
        inst = mgr.acquire()
        print(f"VICE PID={inst.pid} port={inst.port}")
        sv.wait_ready(inst.transport)
        suite = Suite(sv.Sha2Driver(inst.transport, labels), rng, args.verbose)
        for gname, fn in groups:
            before = (suite.passed, suite.failed)
            try:
                fn(suite)
            except Exception as e:  # transport / timeout: stop, report
                suite.failed += 1
                print(f"  ERROR {gname}: {e!r}")
                traceback.print_exc()
                aborted = True
            p = suite.passed - before[0]
            f = suite.failed - before[1]
            print(f"[{ALG}] {gname:13s} {p}/{p + f} passed")
            if aborted:
                break
        mgr.release(inst)

    total = suite.passed + suite.failed
    print("=" * 60)
    print(f"Profile {PROFILE}: {suite.passed}/{total} passed, "
          f"{suite.failed} failed (seed {seed})")
    print("=" * 60)
    sys.exit(0 if suite.failed == 0 and not aborted else 1)


if __name__ == "__main__":
    main()
