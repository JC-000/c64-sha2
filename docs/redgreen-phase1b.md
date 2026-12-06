# Phase 1b red/green record (SHA-256)

The runs used the same setup as phase 1a: VICE (x64sc) through
c64-test-harness `ViceInstanceManager`, a Python 3.15 venv with the harness
installed, and `hashlib` as the oracle. Every mutated file was copied into
`scratch/` before the edit and restored with `cp`. `cmp` against the copy
showed no difference after each restore, and no `git checkout` was used.

`tools/test_sha256.py` runs 39 cases on the `sha256` test PRG (which links
`sha2-sha256.a`):

| Group | Cases | Contents |
|---|---:|---|
| `kat` | 3 | FIPS 180-4 examples: empty, `abc`, the 448-bit two-block message |
| `boundary` | 15 | random data at {0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255, 256} B |
| `multi` | 5 | {1023, 1024, 1025, 4096, 8200} B. 8200 B is the only case whose bit length carries into byte 2 of the counter |
| `chain` | 3 | random-split update chains, including zero-length updates |
| `empty-update` | 1 | `final` directly after `init` |
| `compress` | 12 | see below |

The `compress` group tests the block-level entry:

* **oracle #0-#5.** Random chaining value H and a 64-byte block. Four blocks
  are random, one is all `$00` and one is all `$FF`. The case writes H and the
  block, calls `sha256_compress`, and requires C=0 and an H equal to the host
  FIPS compression function. Before VICE starts, that host function is checked
  against `hashlib` on 304 messages (0..300 B plus 1000, 4096 and 8200).
* **counted.** `init`, two `compress` calls, then `final`, compared with
  `hashlib` of the 128 bytes. This fails if compress does not count its 64
  bytes in the length.
* **hmac.** HMAC-SHA256 for a 32-byte key and data lengths 0, 32, 55 and 97,
  built exactly as the API documents (`init`; block = K^ipad; `compress`;
  `update`; `final`; then the same with K^opad). The oracle is `hmac.new`.
* **misuse.** `update` 5 bytes, then `compress`. The call must return C=1
  and leave H and the bit counter unchanged.

After every `update`, the driver also checks the post-condition: `sha2_len` = 0
and `sha2_src` advanced by exactly the length.

## 1. Red before green

The suite ran first against a stub `src/sha256.s` that exports the real ABI.
In the stub, `update` returns without consuming its input and `compress`
does nothing.

| Seed | Result |
|---|---|
| 1 | `Profile sha256: 0/39 passed, 39 failed (seed 1)` |

Verbatim failures:

```
Oracle sanity: FIPS digests match hashlib; host compression oracle matches hashlib on 304 messages
  FAIL FIPS b'' (0 B):
    expected e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    got      ff00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffff
  FAIL FIPS b'abc' (3 B): update post-condition: sha2_src=$09AD (want $09B0), sha2_len=3 (want 0)
  FAIL compress oracle #0:
  FAIL compress counted (init, compress x2, final):
  FAIL hmac key=32 data=0: update post-condition: sha2_src=$09AD (want $09CD), sha2_len=32 (want 0)
  ERROR compress: AssertionError('update post-condition: sha2_src=$09AD (want $09B2), sha2_len=5 (want 0)')
```

* The zero-length and compress-only cases fail on the digest or H. Every case
  that calls `update` with data fails on the update post-condition.
* **The test itself was fixed after this run.** In the misuse case, the
  stub's `update` raised the post-condition `AssertionError` out of the case,
  so the case was reported as a group `ERROR` rather than its own `FAIL`. It
  was still counted as a failure (0/12). The case now catches that assertion
  and records a `FAIL`.
* **Not re-run:** the stub was not run again after that fix. S-M3 below is
  where the misuse case is observed red as its own `FAIL`.

## 2. Green

| Code | Seed | Result |
|---|---|---|
| v1 (first implementation) | 3089115391424626598 | 39/39 |
| v2 (sigma first term copied, SHR split out of the ROTR loop; 899 → 909 B code, 333,905 → 325,819 cycles/compress) | 16973355847312625847 | 39/39 |
| v2 | 42 | 39/39 (an S-M3 attempt whose edit was rejected, so it ran unmutated v2) |
| v2, **final code**: `make clean`, `make`, `make check-consts check-footprint`, `make test` (run in sequence) | 16530014295588624205 | 39/39 |
| after the phase 1a review fixes (`CLD` at the arithmetic entries, the `decimal` group added; see `docs/redgreen-1a-review-fixes.md`) | 2189151660559975031 | 41/41 |

The same `make test` run re-ran the SHA-512 suites, after phase 1b changed
`tools/sha2_vice.py`, `src/zp_config.s`, `test/test_main.s` and the cfgs:

| Profile | Seed | Result |
|---|---|---|
| fast | 10487788656250605448 | `Profile fast: 56/56 passed, 0 failed` |
| compact | 18181484232992292824 | `Profile compact: 56/56 passed, 0 failed` |

`src/sha256.s` was byte-compared (`cmp`) against `scratch/sha256.s.v2` after
the last mutation's restore and before that run. After the run, one header
comment in `src/sha256.s` was reworded (the sigma first-term copy). The
rebuilt `build/sha2-test-sha256.prg` is byte-identical (`cmp`) to the one the
run tested, and `make check-footprint check-consts` passed again.

## 3. Mutations (all with `--seed 42`, against v2)

### S-M1: CPX between the ADCs of the bit-counter add

* **Mutation:** the `add_bits` loop changed from `ldx #$F8 … inx / bne` to
  `ldx #0 … inx / cpx #8 / bne`. CPX overwrites the carry between bytes.
* **Result:** `Profile sha256: 35/39 passed, 4 failed (seed 42)`.
  * `FAIL len=8200`.
  * `FAIL chain len=74 (splits [15, 32, 27, 0])`, `FAIL chain len=632 (…)` and
    `FAIL chain len=2903 (…)`. All three are digest mismatches.
* **Why it is red:**
  * After `cpx #8`, C is set only when X = 8. On the first seven iterations
    X is 1..7, so CPX clears C and the carry between bytes is lost.
  * The driver feeds messages in 1 KB updates (`MSG_BUF_SIZE` in
    `tools/sha2_vice.py`), so each full update adds `$2000` bits. That
    addend never carries out of byte 0, and adds of it reach byte 2 only
    after eight updates. So `multi` fails only at 8200 B.
  * The chain cases use odd split sizes. Their `len*8` addends do carry out
    of byte 0 (for example 15 + 32 B is `$178` bits, plus 27 B gives
    `$250`).
  * This is the phase 1a M2 lesson again: a carry-chain mutation needs a test
    that can produce a carry. Here two groups produce carries, out of
    different bytes.

### S-M1b: carry into counter byte 2 dropped, nothing else changed

* **Mutation:** before the ADC at counter byte 2 only (X = `$FA`), insert
  `txa / eor #$FA / bne @keep / clc`.
* **Result:** `Profile sha256: 38/39 passed, 1 failed (seed 42)`
  ```
  FAIL len=8200:
    expected 9fd9f0fe39fcf6f609266920758aed58193792d5ef2568663a08529c4f8c4616
    got      3a2f06faef2b1050eb686ba18f42fe696ddeb71f078d047a8998656cc96b49cb
  ```
* **Why it is red:** this is exactly the case that was predicted. 8200 B is
  fed as eight 1 KB updates (`$2000` bits each) and one 8-byte update. The
  eighth update takes the counter from `$E000` to `$10000`, which is the only
  carry into byte 2 any case produces. The chain cases stay below 65,536 bits
  in total, so they pass.

### S-M2: `sha256_compress` does not count its block

* **Mutation:** `jsr add_bits` in `sha256_compress` was replaced by three
  `nop`s.
* **Result:** `Profile sha256: 34/39 passed, 5 failed (seed 42)`.
  ```
  FAIL compress counted (init, compress x2, final):
    expected 96072ae22a6322408bc43d108c63694d7351db813220d2f12d40c6649e6c6c16
    got      40a561e5103e18d32b2db912a1245b77af6d1077dfd6a6da26faa76a616b8f0d
  FAIL hmac key=32 data=0:
  FAIL hmac key=32 data=32:
  FAIL hmac key=32 data=55:
  FAIL hmac key=32 data=97:
  ```
* **Why it is red:**
  * The six `compress oracle` cases still pass. They compare only H, and this
    mutation does not affect H. That is why the `counted` and `hmac` cases
    exist.
  * Every other group passes, as expected, because `update` and `final` do
    not go through `sha256_compress`.

### S-M3: the compress precondition is ignored

* **Mutation:** `lda blen` became `lda #0` at the top of `sha256_compress`.
  It now compresses even with a partial block buffered.
* **Result:** `Profile sha256: 38/39 passed, 1 failed (seed 42)`
  ```
  FAIL compress misuse (partial block buffered): carry 0 (want 1)
  ```
* **Why it is red:** this case is the only one that calls compress with a
  partial block buffered.

### S-M4: SHR shifts in the carry instead of a zero

* **Mutation:** in `rotR`, the first instruction of `@shr` changed from
  `lsr ws+R_OFF+3` to `ror ws+R_OFF+3`. This is the path v2 split out of the
  ROTR loop.
* **Result:** `Profile sha256: 2/39 passed, 37 failed (seed 42)`. Every group
  is at 0/N except `compress` at 2/12.
* **Why the 2 survivors pass:**
  * `compress oracle #4` is the all-zero block. Every σ input is zero there,
    so the bit rotated back in is always 0 and the mutation is unobservable.
  * `misuse` never compresses.
* **Is it red for the right reason?** Every failure is a digest or H mismatch,
  and no post-condition failed.

## 4. Gate negative tests (no VICE)

### FP-SURF and FP-ROW: `make check-footprint`

These two mutations were applied together. The two legs report on disjoint
archives, so each leg's firing can be attributed separately.

* **FP-SURF:** `.export rotR` added to `src/sha256.s`. It exports an internal
  helper.
* **FP-ROW:** in `src/precalc_manifest.s`, `.ifdef SHA2_WITH_SHA256` became
  `.if 1`. The `sha256_k` row is then emitted in every archive.
* **Result:** exit 2.
  ```
  sha2.a: sha256.o surface: extra ['rotR'], missing []
  sha2-sha512.a: precalc row sha256_k exported but sha256 is not shipped
  sha2-sha512-compact.a: precalc row sha256_k exported but sha256 is not shipped
  sha2-sha256.a: sha256.o surface: extra ['rotR'], missing []
  ```
  Each leg fired on exactly the archives it should, and nowhere else.
* **RESIDENT leg:** the 65535 placeholder for `sha2.a` and `sha2-sha256.a`
  was red before the measured values were written:
  ```
  sha2.a: RESIDENT_BYTES 65535 vs measured 10095 (want the next multiple of 256 at or above it: 10240)
  sha2-sha256.a: RESIDENT_BYTES 65535 vs measured 1209 (want the next multiple of 256 at or above it: 1280)
  ```

### CONSTS: `make check-consts`

* **Mutation:** in `src/sha256_consts.inc`, the first byte of K[1] changed from
  `$91` to `$90`.
* **Result:** exit 2.
  ```
  src/sha256_consts.inc differs from the derivation; regenerate it
  ```
  (The tool prints the absolute path.)
