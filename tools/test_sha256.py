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
  ctx        save / restore of a stream in progress (API.md §2.1). The state
             is copied out of and back into sha256_ctx, SHA256_CTX_SIZE bytes,
             address and size taken from the build's labels. The ctx and every
             byte of LIB_SHA2_SHA256_BSS outside it are poisoned before each
             restore, every poisoning case under each of $00, $FF and $A5;
             the oracle is hashlib / hmac:
               layout   the block tiles exactly h, total_bits, blen, block
               digest   update(prefix), save, final == sha(prefix), restore,
                        update(rest), final == sha(prefix+rest); prefix
                        lengths put blen at 0,1,55,56,63 (and 64..128)
               interleave   save, a complete unrelated hash, restore
               hmac     save, HMAC-SHA256 (compress ipad/opad), restore
               refusal  sha256_compress's partial-block refusal follows the
                        restored state, in both directions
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

    # --- ctx: save / restore of a stream in progress (API.md §2.1) -----------
    def ctx_sha(self, data):
        return hashlib.sha256(data).digest()

    def ctx_layout(self):
        """The exported block tiles exactly the four stream fields. Order is
        private, so only extent is checked: every field inside, none
        overlapping, widths summing to SHA256_CTX_SIZE. Addresses are from
        the link (independent of the equate's own arithmetic)."""
        L = self.drv.l
        base, size = L["sha256_ctx"], L["SHA256_CTX_SIZE"]
        fields = [("sha256_h", 32), ("total_bits", 8), ("blen", 1),
                  ("sha256_block", 64)]
        spans = sorted((L[n], L[n] + w, n) for n, w in fields)
        name = "ctx layout"
        problems = []
        if size != sum(w for _, w in fields):
            problems.append(f"SHA256_CTX_SIZE={size}, fields total "
                            f"{sum(w for _, w in fields)}")
        for lo, hi, n in spans:
            if lo < base or hi > base + size:
                problems.append(f"{n} ${lo:04X}-${hi - 1:04X} outside "
                                f"ctx ${base:04X}-${base + size - 1:04X}")
        for (lo1, hi1, n1), (lo2, hi2, n2) in zip(spans, spans[1:]):
            if lo2 < hi1:
                problems.append(f"{n1} and {n2} overlap")
            elif lo2 > hi1:
                problems.append(f"gap of {lo2 - hi1} B between {n1} and {n2}")
        if spans[0][0] != base or spans[-1][1] != base + size:
            problems.append("ctx block does not start/end on a field")
        if problems:
            self.bad(name, "; ".join(problems))
        else:
            self.ok(name)

    def ctx_digest_so_far(self, n):
        """update(prefix); save; final -> digest(prefix); the ctx AND every
        byte outside it are then poisoned; restore; update(rest); final ->
        digest(prefix + rest). Bytes outside the ctx are also poisoned
        between the save and the first final, and again before the second
        stream continues: they are dead between calls."""
        d = self.drv
        name = (f"ctx digest-so-far prefix={n} (blen={n % 64}) "
                f"poison=${self.drv.POISON:02X}")
        prefix = self.rand(n)
        rest = self.rand(self.rng.choice([0, 1, 9, 63, 64, 100, 200]))
        try:
            d.init(ALG)
            if prefix:
                d.update(ALG, prefix)
            saved = d.ctx_save()
            d.poison_outside()
            part = d.final(ALG)
            d.poison_ctx()
            d.poison_outside()
            d.ctx_restore(saved)
            d.poison_outside()
            if rest:
                d.update(ALG, rest)
            d.poison_outside()
            whole = d.final(ALG)
        except AssertionError as e:
            self.bad(name, str(e))
            return
        if part != self.ctx_sha(prefix):
            self.bad(name, "digest so far\n    expected "
                     f"{self.ctx_sha(prefix).hex()}\n    got      {part.hex()}")
        elif whole != self.ctx_sha(prefix + rest):
            self.bad(name, f"after restore, +{len(rest)} B\n    expected "
                     f"{self.ctx_sha(prefix + rest).hex()}\n    got      "
                     f"{whole.hex()}")
        else:
            self.ok(name)

    def ctx_interleave(self, n):
        """update(prefix); save; a complete unrelated hash (different length
        and different blen); poison the ctx and everything outside it;
        restore; update(rest); final. The ctx poison before the restore, not
        the unrelated hash, is what guarantees every ctx field is overwritten."""
        d = self.drv
        name = f"ctx interleave prefix={n} poison=${self.drv.POISON:02X}"
        prefix = self.rand(n)
        rest = self.rand(self.rng.choice([0, 1, 9, 63, 64, 100, 200]))
        olen = n
        while olen == n or olen % 64 == n % 64:
            olen = self.rng.choice([0, 1, 5, 40, 63, 64, 100, 190, 300])
        other = self.rand(olen)
        try:
            d.init(ALG)
            if prefix:
                d.update(ALG, prefix)
            saved = d.ctx_save()
            got_other = d.hash(ALG, other)
            d.poison_ctx()
            d.poison_outside()
            d.ctx_restore(saved)
            if rest:
                d.update(ALG, rest)
            whole = d.final(ALG)
        except AssertionError as e:
            self.bad(name, str(e))
            return
        if got_other != self.ctx_sha(other):
            self.bad(name, f"the unrelated {olen} B hash itself is wrong")
        elif whole != self.ctx_sha(prefix + rest):
            self.bad(name, f"(unrelated hash {olen} B)\n    expected "
                     f"{self.ctx_sha(prefix + rest).hex()}\n    got      "
                     f"{whole.hex()}")
        else:
            self.ok(name)

    def ctx_hmac(self, n, dlen):
        """update(prefix); save; HMAC-SHA256 built on this API (compress of
        K^ipad / K^opad); restore; update(rest); final. Both the MAC and the
        resumed stream are checked."""
        d = self.drv
        name = (f"ctx hmac-interleave prefix={n} data={dlen} "
                f"poison=${self.drv.POISON:02X}")
        prefix, data = self.rand(n), self.rand(dlen)
        rest = self.rand(self.rng.choice([0, 1, 63, 100]))
        key = self.rand(32)
        try:
            d.init(ALG)
            if prefix:
                d.update(ALG, prefix)
            saved = d.ctx_save()
            d.init(ALG)
            c1 = d.compress256(bytes(k ^ 0x36 for k in key) + b"\x36" * 32)
            if data:
                d.update(ALG, data)
            inner = d.final(ALG)
            d.init(ALG)
            c2 = d.compress256(bytes(k ^ 0x5C for k in key) + b"\x5c" * 32)
            d.update(ALG, inner)
            mac = d.final(ALG)
            d.poison_ctx()
            d.poison_outside()
            d.ctx_restore(saved)
            if rest:
                d.update(ALG, rest)
            whole = d.final(ALG)
        except AssertionError as e:
            self.bad(name, str(e))
            return
        if c1 or c2:
            self.bad(name, f"carry {c1},{c2} (want 0,0)")
        elif mac != hmac.new(key, data, hashlib.sha256).digest():
            self.bad(name, "the HMAC itself is wrong")
        elif whole != self.ctx_sha(prefix + rest):
            self.bad(name, "transcript after the HMAC\n    expected "
                     f"{self.ctx_sha(prefix + rest).hex()}\n    got      "
                     f"{whole.hex()}")
        else:
            self.ok(name)

    def ctx_compress_follows_restore(self):
        """sha256_compress's partial-block refusal follows the restored state:
        (a) saved with a partial block buffered -> compress refuses after the
        restore even though the stream in between was block-aligned;
        (b) saved block-aligned -> compress runs after the restore even though
        the stream in between had a partial block, and the digest is right."""
        d = self.drv
        tb = d.l["total_bits"]
        name = "ctx compress refusal follows the restored state (a)"
        try:
            d.init(ALG)
            d.update(ALG, self.rand(5))
            saved = d.ctx_save()
            d.init(ALG)
            c_aligned = d.compress256(self.rand(64))
            d.ctx_restore(saved)
            h_before = d.read_h256()
            tb_before = read_bytes(d.t, tb, 8)
            c = d.compress256(self.rand(64))
            h_after, tb_after = d.read_h256(), read_bytes(d.t, tb, 8)
        except AssertionError as e:
            self.bad(name, str(e))
        else:
            if c_aligned != 0:
                self.bad(name, f"fresh stream refused (carry {c_aligned})")
            elif c != 1:
                self.bad(name, f"carry {c} after restoring a partial block "
                               f"(want 1)")
            elif h_after != h_before or tb_after != tb_before:
                self.bad(name, "refusal changed the chaining value or length")
            else:
                self.ok(name)
        name = "ctx compress refusal follows the restored state (b)"
        b1, b2 = self.rand(64), self.rand(64)
        try:
            d.init(ALG)
            c0 = d.compress256(b1)
            saved = d.ctx_save()
            d.update(ALG, self.rand(5))
            d.ctx_restore(saved)
            c1 = d.compress256(b2)
            got = d.final(ALG)
        except AssertionError as e:
            self.bad(name, str(e))
            return
        if c0 or c1:
            self.bad(name, f"carry {c0},{c1} (want 0,0)")
        else:
            self.compare(name, hashlib.sha256(b1 + b2).digest(), got)

    def ctx(self):
        self.ctx_layout()
        lens = [0, 1, 55, 56, 63, 64, 65, 119, 120, 128]
        lens += [self.rng.randint(2, 1000) for _ in range(3)]
        hmacs = ((0, 0), (1, 32), (55, 55), (64, 97), (100, 32),
                 (self.rng.randint(1, 300), self.rng.choice([0, 32])))
        # Every poisoning case runs under each value in POISON_VALUES ($00,
        # $FF, $A5): a stale state byte that equals one value survives a fill
        # with it, so one value proves "dead" for that value only.
        try:
            for pv in self.drv.POISON_VALUES:
                self.drv.POISON = pv
                for n in lens:
                    self.ctx_digest_so_far(n)
                for n in lens:
                    self.ctx_interleave(n)
                for n, dlen in hmacs:
                    self.ctx_hmac(n, dlen)
        finally:
            self.drv.POISON = type(self.drv).POISON
        self.ctx_compress_follows_restore()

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
    sv.add_target_args(ap)
    args = ap.parse_args()

    seed = args.seed if args.seed is not None else secrets.randbits(64)
    print(f"Profile: {PROFILE}  Target: {args.target}")
    print(f"Seed: {seed} ({'given' if args.seed is not None else 'drawn from secrets'};"
          f" reproduce with --seed {seed}{sv.groups_hint(args.groups)})")
    rng = random.Random(seed)
    check_oracles(random.Random(seed ^ 0x5A5A))

    prg, labels_path = sv.build_if_needed(PROFILE, args.build_dir)
    labels = sv.load_labels(labels_path, PROFILE)
    if labels.address("total_bits") is None:
        sys.exit("FATAL: total_bits missing from labels (misuse test needs it)")

    groups = [("kat", Suite.kat), ("boundary", Suite.boundary),
              ("multi", Suite.multi), ("chain", Suite.chain),
              ("empty-update", Suite.empty_update), ("compress", Suite.compress),
              ("ctx", Suite.ctx), ("decimal", Suite.decimal)]

    groups = sv.select_groups(groups, args.groups)

    aborted = False
    with sv.open_target(args.target, prg) as tgt:
        drv = sv.Sha2Driver(tgt.transport, labels, caller=tgt.caller)
        drv.sha256_bss = sv.segment_range(PROFILE, args.build_dir,
                                          "LIB_SHA2_SHA256_BSS")
        suite = Suite(drv, rng, args.verbose)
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

    total = suite.passed + suite.failed
    print("=" * 60)
    print(f"Profile {PROFILE}: {suite.passed}/{total} passed, "
          f"{suite.failed} failed (seed {seed})")
    print("=" * 60)
    sys.exit(0 if suite.failed == 0 and not aborted else 1)


if __name__ == "__main__":
    main()
