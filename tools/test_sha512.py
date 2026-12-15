#!/usr/bin/env python3
"""test_sha512.py - oracle-gated SHA-384 / SHA-512 suite for c64-sha2.

One entry point, both profiles:

    <harness python> tools/test_sha512.py --profile fast    [--seed N] [--verbose]
    <harness python> tools/test_sha512.py --profile compact [--seed N] [--verbose]

Oracle: hashlib only. The only hard-coded digests are the FIPS 180-4 example
results (abc, and the 896-bit two-block message), and those are checked
against hashlib before the C64 is touched; every other expected value comes
from hashlib at run time.

Randomness: unseeded by default. A 64-bit seed is drawn from `secrets` and
printed, so any failure can be reproduced with --seed N.

Groups (each run for SHA-384 and SHA-512):
  kat        FIPS 180-4 examples (abc, two-block 112 B) plus the empty message
  boundary   random data, lengths {0,1,55,56,57,63,64,111,112,113,127,128,129,
             200,255,256}, one update call (none for length 0: final straight
             after init)
  multi      random data, lengths {1023,1024,1025,4096,8200} in 1 KB update
             calls. 8200 B crosses 65536 message BITS, so the 128-bit length
             counter must carry from its second byte into its third.
  chain      random lengths split at random points into several update calls,
             including zero-length updates, compared with the one-shot oracle
  empty-upd  init, update(len=0), final
  decimal    300 B in three updates with EVERY call made with D=1 (the
             library must clear D itself; see API.md)
Every update call also checks the documented post-condition (sha2_len = 0,
sha2_src advanced by the length).
"""

import argparse
import hashlib
import random
import secrets
import sys
import traceback

import sha2_vice as sv

FIPS_ABC = b"abc"
FIPS_2BLOCK = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
               b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")

# FIPS 180-4 example results (csrc.nist.gov SHA-2 examples).
FIPS_EXPECTED = {
    ("sha384", FIPS_ABC): (
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7"),
    ("sha384", FIPS_2BLOCK): (
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712"
        "fcc7c71a557e2db966c3e9fa91746039"),
    ("sha512", FIPS_ABC): (
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    ("sha512", FIPS_2BLOCK): (
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"),
}

BOUNDARY = [0, 1, 55, 56, 57, 63, 64, 111, 112, 113, 127, 128, 129,
            200, 255, 256]
MULTI = [1023, 1024, 1025, 4096, 8200]
ALGS = ("sha384", "sha512")


def oracle(alg, msg):
    return hashlib.new(alg, msg).digest()


def check_fips_oracle():
    for (alg, msg), hexd in FIPS_EXPECTED.items():
        if oracle(alg, msg).hex() != hexd:
            print(f"FATAL: hashlib {alg}({msg[:8]!r}...) disagrees with the "
                  "FIPS 180-4 example value")
            sys.exit(2)
    print("Oracle sanity: FIPS 180-4 example digests match hashlib")


def random_splits(rng, msg):
    """Split msg into pieces of 0..MSG_BUF_SIZE bytes at random points."""
    out, i = [], 0
    while i < len(msg):
        r = rng.random()
        if r < 0.15:
            n = 0                                   # zero-length update
        elif r < 0.6:
            n = rng.randint(1, 140)                 # around one block
        else:
            n = rng.randint(1, sv.MSG_BUF_SIZE)
        out.append(msg[i:i + n])
        i += n
    if rng.random() < 0.5:
        out.append(b"")                             # trailing empty update
    return out


class Suite:
    def __init__(self, drv, rng, verbose):
        self.drv, self.rng, self.verbose = drv, rng, verbose
        self.passed = self.failed = 0

    def record(self, name, alg, expected, got, detail=""):
        if got == expected:
            self.passed += 1
            if self.verbose:
                print(f"  PASS {alg} {name}")
        else:
            self.failed += 1
            print(f"  FAIL {alg} {name} {detail}")
            print(f"    expected {expected.hex()}")
            print(f"    got      {got.hex()}")

    def run_case(self, name, alg, msg, chunks=None):
        expected = oracle(alg, msg)
        try:
            got = (self.drv.hash(alg, msg) if chunks is None
                   else self.drv.hash_chunks(alg, chunks))
        except AssertionError as e:
            self.failed += 1
            print(f"  FAIL {alg} {name}: {e}")
            return
        detail = ""
        if chunks is not None:
            detail = f"(splits {[len(c) for c in chunks]})"
        self.record(name, alg, expected, got, detail)

    def kat(self, alg):
        self.run_case("empty", alg, b"")
        self.run_case("FIPS abc", alg, FIPS_ABC)
        self.run_case("FIPS two-block (112 B)", alg, FIPS_2BLOCK)

    def boundary(self, alg):
        for n in BOUNDARY:
            self.run_case(f"len={n}", alg, self.rand(n))

    def multi(self, alg):
        for n in MULTI:
            self.run_case(f"len={n}", alg, self.rand(n))

    def chain(self, alg):
        for n in (self.rng.randint(1, 400), self.rng.randint(129, 1500),
                  self.rng.randint(1000, 3000)):
            msg = self.rand(n)
            self.run_case(f"chain len={n}", alg, msg,
                          chunks=random_splits(self.rng, msg))

    def empty_update(self, alg):
        self.run_case("init/update(0)/final", alg, b"", chunks=[b""])

    def decimal(self, alg):
        """Every call made with the D flag SET (API.md: the library clears D
        itself). 300 B in three updates: the counter add carries between
        bytes and the message spans three blocks."""
        msg = self.rand(300)
        self.drv.decimal = True
        try:
            self.run_case("D=1 caller (300 B, 3 updates)", alg, msg,
                          chunks=[msg[:100], msg[100:250], msg[250:]])
        finally:
            self.drv.decimal = False

    def rand(self, n):
        return bytes(self.rng.getrandbits(8) for _ in range(n))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--profile", choices=sv.PROFILES, required=True)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--verbose", action="store_true")
    sv.add_build_dir_arg(ap)
    sv.add_target_args(ap)
    args = ap.parse_args()

    seed = args.seed if args.seed is not None else secrets.randbits(64)
    print(f"Profile: {args.profile}  Target: {args.target}")
    print(f"Seed: {seed} ({'given' if args.seed is not None else 'drawn from secrets'};"
          f" reproduce with --seed {seed}{sv.groups_hint(args.groups)})")
    rng = random.Random(seed)
    check_fips_oracle()

    prg, labels_path = sv.build_if_needed(args.profile, args.build_dir)
    labels = sv.load_labels(labels_path, args.profile)

    groups = [("kat", Suite.kat), ("boundary", Suite.boundary),
              ("multi", Suite.multi), ("chain", Suite.chain),
              ("empty-update", Suite.empty_update), ("decimal", Suite.decimal)]

    groups = sv.select_groups(groups, args.groups)

    with sv.open_target(args.target, prg) as tgt:
        suite = Suite(sv.Sha2Driver(tgt.transport, labels, caller=tgt.caller),
                      rng, args.verbose)
        aborted = False
        for alg in ALGS:
            for gname, fn in groups:
                before = (suite.passed, suite.failed)
                try:
                    fn(suite, alg)
                except Exception as e:  # transport / timeout: stop, report
                    suite.failed += 1
                    print(f"  ERROR {alg} {gname}: {e!r}")
                    traceback.print_exc()
                    aborted = True
                p = suite.passed - before[0]
                f = suite.failed - before[1]
                print(f"[{alg}] {gname:13s} {p}/{p + f} passed")
                if aborted:
                    break
            if aborted:
                break

    total = suite.passed + suite.failed
    print("=" * 60)
    print(f"Profile {args.profile}: {suite.passed}/{total} passed, "
          f"{suite.failed} failed (seed {seed})")
    print("=" * 60)
    sys.exit(0 if suite.failed == 0 and not aborted else 1)


if __name__ == "__main__":
    main()
