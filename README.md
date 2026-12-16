# c64-sha2

SHA-256, SHA-384 and SHA-512 (FIPS 180-4) for the Commodore 64, in 6502
assembly (ca65/ld65). This is a c64-lib-contract adopter (SPEC v1.3.0) with
library shortname `sha2`.

**Status: v0.2.0.** Pin the tag. All
cycle counts are from VICE. The three test suites have also passed on one
device at stock 1 MHz (see Tests, "On a C64 Ultimate").
`sha2.a` is link-checked, but the test PRGs link the individual
implementations, not that combined archive. HMAC, HMAC-DRBG and HKDF are not
included; `sha256_compress` is the entry an HMAC builds on (API.md §2), and
a SHA-256 stream in progress can be saved and restored by copying a block of
bytes (`sha256_ctx`, API.md §2.1), for a digest of the data so far or to run
an HMAC between updates.

| Archive | Contents | Built with |
|---|---|---|
| `build/lib/sha2.a` | SHA-384/512 fast + SHA-256 ("everything") | `make lib` |
| `build/lib/sha2-sha512.a` | SHA-384/512 fast: unrolled rounds, 3 KB of page-aligned rotate LUTs | `make lib-sha512` |
| `build/lib/sha2-sha512-compact.a` | SHA-384/512 compact: rolled rounds, no LUTs, 16-word rolling schedule | `make lib-sha512-compact` (the only way to get this profile: `SHA2_COMPACT` passed as a consumer define fails the build) |
| `build/lib/sha2-sha256.a` | SHA-256, streaming, plus a block-level entry for HMAC | `make lib-sha256` |

The two SHA-512 profiles share one ABI. SHA-256 has one profile, which is
already smaller than the code it replaces (see below).

## Build

```sh
make                      # all archives + the three test PRGs
make lib                  # build/lib/sha2.a (+ shipped cfg)
make lib-sha512           # build/lib/sha2-sha512.a
make lib-sha512-compact   # build/lib/sha2-sha512-compact.a
make lib-sha256           # build/lib/sha2-sha256.a
make check-footprint      # measure each archive, check its §5/§8.4 manifest
make check-consts         # src/sha256_consts.inc still matches its derivation
make check-flags          # a changed CONTRACT_* set reaches every archive
```

Consumers link one archive with their own config. Start from
`build/lib/sha2-example.cfg` and keep its annotated `LIB_SHA2_*` lines. API
and integration details are in [API.md](API.md).

The default zero-page slots are `$80-$87`, in the tail of BASIC's CHRGET: a
census of the sibling libraries and the KERNAL left nothing else
free. Two consequences follow.

* BASIC must not run during a hash.
* **Returning to BASIC after a hash breaks BASIC.** The hash leaves a `BRK`
  inside CHRGET at `$82`. Measured in VICE: with it there, `?7*6` printed
  nothing and BASIC dropped back to `READY.` By CHRGET's code, every
  character below `:` reaches that `BRK`, including digits, spaces and the
  zero that ends each line. Restore `$80-$87` before returning to BASIC,
  either by saving and restoring it around your calls or by recopying it
  from ROM `$E3AF-$E3B6`.

API.md §3 has the census, the remedy code and how to relocate the slots.

## Size and speed

Sizes were measured from built objects. `tools/measure_footprint.py` links
each archive against `test/footprint_stub.s`, which imports the whole public
surface, using the shipped example cfg, and reads the ld65 map. Cycles were
measured by `tools/bench_sha512.py` and `tools/bench_sha256.py` under VICE
x64sc (NTSC, 1 MHz). Both use the CIA2 timer A+B chained as a 32-bit cycle
counter, with IRQs masked and the display off (no badline DMA), and subtract
a measured call overhead of 22 cycles. Every timed run's digest was checked
against `hashlib`. Every non-zero length was timed on five messages,
all-zero, all-`$FF`, alternating `$55`/`$AA` and two random, with identical
results (a sampling gate; see Timing behaviour).

### SHA-384 / SHA-512

| | fast | compact | c64-nist-curves `sha384.s` (reference) |
|---|---:|---:|---:|
| code | 5,048 B | 789 B | 5,225 B |
| rodata (IVs, K) | 768 B | 780 B | 704 B |
| page-aligned tables | 3,072 B | 0 | 3,072 B |
| **resident (code+rodata+tables)** | **8,888 B** | **1,569 B** | 9,001 B |
| BSS (state, digest) | 1,058 B | 360 B | 1,041 B |
| zero page | 8 B | 6 B | 8 B |
| **cycles per 128-byte block** (steady state) | **484,448** | **1,441,178** | ~517,000 |
| one `update` call: fixed cost (0 bytes) | 3,885 | 3,885 | |
| one `update` call: per byte, below a block boundary | 54 | 54 | |
| empty message (init + 1 block + final) | 481,474 | 1,438,204 | |
| 1,536-byte message end to end | 6,296,804 (6.2 s) | 18,734,294 (18.3 s) | |
| declared `LIB_SHA2_RESIDENT_BYTES` | 8,960 | 1,792 | |

* Per-block cost = (cycles for 4096 B − cycles for 1024 B) / 24 blocks, for
  SHA-512. SHA-384 is identical per block. Its end-to-end figures are 346
  cycles lower for fast and 299 lower for compact, a difference that comes
  from the shorter digest copy.
* **Update cost.** One call costs 3,885 cycles before it touches a byte.
  Almost all of that is the 128-bit length counter, which adds the 16-bit
  length eight times over all 16 bytes in one carry-safe loop (see
  `src/sha512_stream.inc`). Many small updates therefore cost more than one
  large one: ten 10-byte updates cost about 35,000 cycles more than one
  100-byte update. That is 7% of a block.
* The compact profile is 5.7× smaller resident (5.2× counting BSS: 9,946 B
  vs 1,929 B) and about 3.0× slower.
* rodata: both profiles carry both IVs (2 × 64 B). Compact adds a 12-byte
  sigma descriptor table.
* **The reference column was not co-measured.** Its sizes and the ~517
  kcy/block figure come from the c64-nist-curves documentation, and that
  measurement method differs from this one. Treat the fast-vs-nist cycle
  difference (~6%) as indicative only. The structural changes that plausibly
  account for it are listed in the `src/sha512.s` header: the bit counter
  moved from per-byte to per-update, and `bit_rotr1` became branch-free.

### SHA-256 vs the c64-https original

This SHA-256 replaces c64-https's `src/crypto/sha256.s` (taken from c64-https
at commit `edaab56`). The original was **co-measured**:
`tools/bench_https_sha256.py` builds it standalone from `git show edaab56:…`
and links it into the same bench PRG skeleton (`test/test_main.s`,
`-D TEST_HTTPS`). It runs under the same CIA method and the same VICE.

* **Inputs taken from c64-https:**
  * `sha256.s` is assembled unmodified;
  * the three ZP equates it uses are extracted from `src/constants.inc`;
  * its state block is copied verbatim from `src/data.s`.
* **Oracle gates:** every timed `sha256_process_block` result was checked
  against the FIPS compression function, and the one-shot hash against
  `hashlib`.

| | c64-sha2 `sha2-sha256.a` | c64-https `sha256.s` (edaab56) | difference |
|---|---:|---:|---:|
| code | 912 B | 1,321 B | −409 B |
| rodata (IV, K; here also 12 B of sigma descriptors) | 300 B | 288 B | +12 B |
| **resident (code + rodata)** | **1,212 B** | **1,609 B** | **−397 B (−24.7%)** |
| BSS: hash state | 183 B | 430 B | −247 B |
| BSS: input buffer the API needs | none (reads the caller's data in place) | 257 B (`input_buffer` + `input_length`) | −257 B |
| zero page | 4 B (`sha2_src`, `sha2_len`) | 9 B (`$0A-$12` scratch) | −5 B |
| **cycles per 64-byte block** (block entry) | **325,824** (`sha256_compress`) | **323,202 – 323,468**, mean 323,342 (`sha256_process_block`, 8 random blocks) | **+0.77%** vs mean |
| cycles per 64-byte block, streaming `update` (steady state) | 329,046 | (no streaming path) | |
| one `update` call: fixed cost (0 bytes) / per byte below a block boundary | 334 / 55 | | |
| 55-byte message, init + update + final | 330,358 | 326,005 (one-shot `input_buffer` path) | +1.3% |
| cycle count depends on the data | **no** (equal for 5 messages at every non-zero length; a sampling gate) | **yes** (266-cycle spread over 8 blocks: `bcc` in `sha256_rotr1` / `sha256_rotl1`) | |
| message length | any (chained 16-bit updates, 64-bit counter) | ≤ 255 B per hash via `update` | |
| declared `LIB_SHA2_RESIDENT_BYTES` | 1,280 | | |

* **Per-block method.** The per-block figure for `update` is (cycles for
  4096 B − cycles for 1024 B) / 48 blocks. It is about 3,200 cycles above
  `sha256_compress` alone, which is the byte-by-byte copy into the block
  buffer.
* **What it costs.** The structure follows the compact SHA-512 profile
  (`src/sha512_compact.s`): one 145-byte workspace window (40 B of scratch
  followed by the 105 B ctx block), and the a..h shift done as a pointer move. Each sigma is built from three chained rotations driven
  by a 12-byte descriptor table. The ~1% speed cost buys a smaller and
  branch-free implementation.

## Timing behaviour

No branch in any profile depends on message bytes or hash state. Branches
depend only on lengths, round indices and ROM constants (the SHA-256
rotate descriptors). The fast SHA-512 profile's rotate LUTs are indexed by
data, so each of them is asserted page-aligned at link (`lderror`): an
aligned `abs,x` read costs the same for every index. SHA-256 indexes no
table by data: K is indexed by the round number. A cycle count is still a
function of the message *length*, as for any SHA-2.

The benches check the consequence by timing each non-zero length on five
messages (all-zero, all-`$FF`, alternating `$55`/`$AA`, two random) and
requiring equal cycle counts. That is a **sampling gate, not a proof**: a
data-dependent branch that happened to take the same path for all five would
pass it. The constant-time argument is the source review above; the gate
catches a regression. It has been watched catching one: with
c64-nist-curves' data-dependent `bcc` put back into `bit_rotr1`, it failed
all 12 non-zero SHA-384/512 lengths. With a similar `bcc` in SHA-256's
rotate, it failed all 6 non-zero lengths and `sha256_compress`. Timing only
two messages could have missed some of these: at 111 bytes, the all-`$FF`
message and one random message took identical cycles under the mutation. A
zero-length message reads no message byte, so L=0 makes no independence
claim and is timed once.

## Tests

The tests need Python ≥ 3.10 with `c64-test-harness`. They use VICE through
the harness's `ViceInstanceManager` and must not launch VICE directly.

```sh
PY=python3   # any Python >= 3.10 with c64-test-harness installed
$PY tools/test_sha512.py --profile fast      # or --profile compact; --seed N to reproduce
$PY tools/test_sha256.py                     # --seed N to reproduce
$PY tools/bench_sha512.py --profile fast     # oracle-gated cycle counts
$PY tools/bench_sha256.py
$PY tools/bench_https_sha256.py --https-repo <c64-https checkout>   # the comparison above
make test HARNESS_PYTHON=$PY                 # all three suites (C64_SKIP_BUILD=1)
```

The oracle is `hashlib`. The FIPS 180-4 example digests are checked against
`hashlib` when each suite starts.

**On a C64 Ultimate.** Both suites take `--target ultimate` (device address in
`U64_HOST`) and `--groups a,b` to run a subset. The unmodified test PRG is
loaded through the harness under its device lock, and each library call is
made by redirecting the PRG's idle loop through a small trampoline
(`tools/sha2_hw.py`); VICE runs are unchanged. This path is experimental. It
has been run on one device, an Ultimate 64-II running a development build
based on firmware 3.15a, at stock 1 MHz. On 2026-12-14 (C64 core 1.50):
SHA-256 140/140, SHA-384/512 fast 58/58 and compact 58/58, twice each. On
2026-12-15 (C64 core 1.51): the same three results, once each. On both days
a build with one flipped bit in `K[0]` failed all three SHA-256 known-answer
cases with wrong digests. Turbo speeds and other devices or firmware have
not been run.

```sh
U64_HOST=<device address> $PY tools/test_sha256.py --target ultimate --groups kat
```

The start-up path (sentinel clear, build-identity check, lock release) is
exercised against a fake device, with no VICE and no hardware, by
`make check-hw-offline HARNESS_PYTHON=$PY`.

**SHA-256** has 140 cases:

* the first five groups of the SHA-384/512 list below (27 cases: 3 FIPS
  examples, 15 boundary, 5 multi-block, 3 chained, 1 empty update), with
  SHA-256's boundary lengths {0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127,
  128, 129, 255, 256}; the D-flag item of that list is not among them,
  `decimal` below replaces it;
* a `decimal` group (2 cases): a chained message and a counted
  compress ×2 + final, with every call made with the D flag set;
* a `compress` group (12 cases):
  * `sha256_compress` against a host FIPS compression function on random,
    all-zero and all-`$FF` blocks. That function is itself checked against
    `hashlib` on 304 messages first;
  * init + compress ×2 + final against `hashlib`;
  * HMAC-SHA256 built on `compress` against `hmac.new`;
  * the misuse case, which must return C=1 and change nothing;
* a `ctx` group (99 cases): the stream state is copied out of and back into
  `sha256_ctx` (`SHA256_CTX_SIZE` bytes, both taken from the build's labels).
  Each of three case kinds runs under each of three fill values (`$00`, `$FF`
  and `$A5`), 32 x 3 = 96 cases: digest-so-far at 13 prefix lengths
  (buffered-byte counts 0, 1, 55, 56, 63 and more), the same with a complete
  unrelated hash between save and restore (13), and HMAC-SHA256 between save
  and restore against `hmac.new` (6). Before each restore the ctx block is
  overwritten with the fill value, and so is every other byte of the
  `LIB_SHA2_SHA256_BSS` segment outside the block; state kept in any other
  segment is not covered. The remaining three cases fill nothing: one layout
  case (the block tiles the four stream fields exactly) and two cases that
  the `sha256_compress` refusal follows the restored state.

**SHA-384/512** coverage per algorithm and profile is 29 cases:

* the empty message, `abc`, and the two-block 112-byte FIPS example;
* random data at the boundary lengths {0, 1, 55, 56, 57, 63, 64, 111, 112,
  113, 127, 128, 129, 200, 255, 256};
* multi-block {1023, 1024, 1025, 4096, 8200}, where 8200 B is the only case
  whose bit length carries into byte 2 of the length counter;
* three random-split chained messages, including zero-length updates;
* `final` called directly after `init`;
* a 300-byte message in three updates with every call made with the D flag
  set (the library clears D itself).

Random data is unseeded (`secrets`) unless `--seed` is given, and the seed is
always printed. After each `update` the suite also checks that `sha2_len`
is 0 and that `sha2_src` advanced by exactly the length.

The red/green records (mutations and verbatim failure text) are
[docs/redgreen-phase1a.md](docs/redgreen-phase1a.md) (SHA-384/512),
[docs/redgreen-phase1b.md](docs/redgreen-phase1b.md) (SHA-256), and
[docs/redgreen-1a-review-fixes.md](docs/redgreen-1a-review-fixes.md) and
[docs/redgreen-final-review.md](docs/redgreen-final-review.md) (fixes from the
two adversarial reviews).

## License

See [LICENSE](LICENSE).
