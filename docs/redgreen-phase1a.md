# Phase 1a red/green record

All runs used VICE (x64sc) via c64-test-harness `ViceInstanceManager`, run with
a Python 3.15 venv with the harness installed, and the oracle was
`hashlib`.
Every mutated file was copied into `scratch/` before the edit and restored with
`cp`. `cmp` against the copy showed no difference after each restore. No
`git checkout` was used.

`tools/test_sha512.py` runs 28 cases per algorithm (SHA-384 and SHA-512), so
56 per profile. The groups are `kat` (3), `boundary` (16), `multi` (5),
`chain` (3) and `empty-update` (1).

## 1. Red before green (both profiles)

The suite was written and run first against a stub `compress`/`update` with
the real ABI. The stub's `update` returned without consuming its input.

| Profile | Seed | Result | First failures (verbatim) |
|---|---|---|---|
| fast    | 1 | `Profile fast: 0/56 passed, 56 failed (seed 1)` | `FAIL sha384 empty` (digest mismatch); `FAIL sha384 FIPS abc: update post-condition: sha2_src=$0901 (want $0904), sha2_len=3 (want 0)` |
| compact | 1 | `Profile compact: 0/56 passed, 56 failed (seed 1)` | `FAIL sha384 empty`; `FAIL sha384 FIPS abc: update post-condition: sha2_src=$0890 (want $0893), sha2_len=3 (want 0)` |

The empty-message cases fail on the digest, and the rest fail on the
`update` post-condition check (`sha2_len` must be 0 and `sha2_src` advanced
on return). That check is in `tools/sha2_vice.py`.

## 2. Green

| Profile | Seed | Result |
|---|---|---|
| fast    | 18434493937699381875 | 56/56 (first green) |
| fast    | 5405267800376501010  | 56/56 (after the round-helper refactor) |
| compact | 14504610486620331257 | 56/56 (first green) |
| fast    | 15853382968771295402 | 56/56, **final code** (after the counter rewrite, §3 M2) |
| compact | 10207390004450192469 | 56/56, **final code** |
| fast    | 11620653595687709973 | 56/56, final code, `make clean && make && make test` |
| compact | 11920173194483842889 | 56/56, final code, same run |

The last two rows are the tree as delivered: `src/` has been byte-compared
against the copies it was restored from.

## 3. Mutations

### F-M1 (fast): `bit_rotr1` drops the wrapped bit

* **Mutation:** in `src/sha512.s` `bit_rotr1`, delete the four lines that fold
  the carried-out bit into bit 7 of the top byte
  (`lda #0 / ror a / ora s_out + 7 / sta s_out + 7`). Every odd-remainder
  ROTR becomes a SHR.
* **Run:** `test_sha512.py --profile fast --seed 42`
* **Result:** `Profile fast: 0/56 passed, 56 failed (seed 42)`. All groups are
  at 0/N.
* **Failure text:**
  ```
  FAIL sha384 empty
    expected 38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b
    got      9955665990a5a99fee1ffb23ce7e39b2eba7ab8c8f47426c5dcb6882f69dfce0c91d86fcf475fae34b04436ac1e9d8a0
  ```
* **Right reason:** every failure is a digest mismatch and no post-condition
  failed, so the streaming layer was intact and compression was wrong.
* **Procedural note:** the first attempt's Edit was rejected because the file
  had changed since it was read. That run therefore tested the *unmutated*
  code, and it passed. It was discarded. The mutation was re-applied after a
  fresh read and the run above was made on the mutated build.

### M2 (shared streaming code): the CPX-clobbers-C carry chain

This mutation reproduces the bug c64-nist-curves shipped in its
`sha_total_len` counter: a `CPX` between ADCs clears C and drops the
inter-byte carry. **The first attempt found a gap in the suite, and the code
was changed because of it.**

* **M2 v1 (old counter structure) SURVIVED.** The counter then added bytes
  0..1 in straight-line code and looped over bytes 2..15. The loop was
  mutated to `ldx #2 / lda total_bits,x / adc #0 / sta total_bits,x / inx /
  cpx #16 / bne`, and
  `test_sha512.py --profile fast --seed 42` → `Profile fast: 56/56 passed, 0 failed (seed 42)`.
  This was not a weak test. The mutated loop could only drop a carry *between
  its own iterations*, from byte 2 into byte 3, which needs ≥ 2 MiB of
  message. No practical test reaches that, so the loop's carry path was
  untestable as structured.
* **Fix:** `sha512_stream.inc` now runs all 16 bytes through ONE loop. The
  addend is held in `sha2_kptr` and shifted down a byte per step, so the
  carries the suite *can* reach (into byte 1 from 32-byte messages, into byte
  2 at 8 KB) travel through the same loop control as every other carry. Both
  profiles were re-run green on the rewrite (the final-code rows in §2).
* **M2 v2 (CPX in the unified loop):** `ldx #0 ... inx / cpx #16 / bne @rip`.
  * fast, seed 42: `Profile fast: 18/56 passed, 38 failed (seed 42)`
  * compact, seed 42: `Profile compact: 18/56 passed, 38 failed (seed 42)`
  * The 9 cases per algorithm that pass are exactly those where no update
    call's addition carries out of byte 0: the empty and `abc` KATs, boundary
    lengths 0, 1 and 256, multi 1024, 1025 (hashed as 1024 + 1) and 4096,
    and empty-update. The failing list in `scratch/mut_M2v2_compact.txt`
    matches that set exactly. Every length that crosses a byte boundary fails, for example
    `FAIL sha384 FIPS two-block (112 B)` and `expected 09330c33f711…` /
    `got 8dd6ed7377ff…`. That pattern is the signature of a dropped carry.
* **M2b (targeted):** drop *only* the carry into byte 2 (insert
  `txa / eor #$F2 / bne @keepc / clc` before the ADC).
  * fast, seed 42: `Profile fast: 54/56 passed, 2 failed (seed 42)`, and the
    only failures are `FAIL sha384 len=8200` and `FAIL sha512 len=8200`.
  * ```
    FAIL sha384 len=8200
      expected c70e765f1528df829da6fff7224b691a66cf49feb461d05c159cd01847e03a3f882923287f179aa56c1cb367b81a7585
      got      4dab405b202c7bbb30141f0a8360e6f9c1f4bd8825e60c6f53737cbb7fb20bc1915c0f822e4ecf215f79fd6fdc833f78
    ```
  * This is the evidence that the 8200-byte case is load-bearing: it is the
    only case whose bit length (65,600) carries into byte 2.
  * Run under fast only. The counter is in `sha512_stream.inc`, which both
    profiles include unchanged, and M2 v2 showed the two profiles behave
    identically on this code.

### C-M1 (compact): one byte of K[68]

* **Mutation:** in `src/sha512_k.inc`, K[68]'s low byte `$1e` → `$1f`. This is
  the round constant c64-nist-curves once shipped with a typo. The include is
  shared, so the fast build carried the mutation too, but only compact was run.
* **Run:** `--profile compact --seed 42` → `Profile compact: 0/56 passed, 56 failed (seed 42)`
* **Failure text:**
  ```
  FAIL sha512 FIPS abc
    expected ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f
    got      b7cc6d650cc84667e574e61247921cfd66ad22e92faa24c83b402eee3808b8656877e0a18547211a44ab40b99ed15faaa3c47a1c1dc876e65f7e9bf90a4eb2d5
  ```

### C-M3 (compact): `rotR` SHR path stops zero-filling

* **Mutation:** in `src/sha512_compact.s` `rotR`, `clc` → `nop` on the SHR
  branch. The SHR terms of sigma0/sigma1 then rotate instead of shifting.
  This affects the message schedule from round 16 onward and leaves
  Sigma0/Sigma1 untouched.
* **Run:** `--profile compact --seed 42` → `Profile compact: 0/56 passed, 56 failed (seed 42)`.
  0 of the failures are post-condition failures, so all are digest
  mismatches.
* **Failure text:**
  ```
  FAIL sha384 FIPS abc
    expected cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7
    got      24d2a32a07d2ada2c4ae330c27f65776afcb6f2ea10529fb49c82980ae61fd3c66c6b8a53fa64e150caa7c4d0efc18eb
  ```

## 4. `tools/measure_footprint.py` (make check-footprint)

Each leg was seen red on built archives, not on source.

| Leg | Mutation | Failure text (verbatim) |
|---|---|---|
| RESIDENT | none: the first run, while `lib_manifest.s` still held the `65535` placeholder | `sha2.a: RESIDENT_BYTES 65535 vs measured 8886 (want the next multiple of 256 at or above it: 8960)` (same for the other two archives, with 1567 → 1792 for compact) |
| ZP | `LIB_SHA2_ZP_USAGE_BYTES = 8` → `6` in the fast arm, rebuilding only `sha2-sha512.a` | `sha2-sha512.a: ZP_USAGE_BYTES 6 != 2 x 4 slots ['sha2_kptr', 'sha2_len', 'sha2_src', 'sha2_wptr']` |
| §4 default segment | `.segment "RODATA" / .byte 0` appended to `lib_version.s`, same build | `sha2-sha512.a: member lib_version.o defines default segment(s) ['RODATA']` |

In the ZP and default-segment run, the two archives that were not rebuilt
(`sha2.a`, `sha2-sha512-compact.a`) reported no failure. Each line names the
mutated archive and its own leg. The first version of the default-segment leg
was a false positive: ca65 emits CODE/RODATA/BSS/DATA/ZEROPAGE/NULL in every
object at size 0, so every member failed. It was fixed to count only
segments with non-zero size *before* the mutation was run.

**No negative test was run** for: the REU_BANKS / COLD / UPDATE_MAX legs, the
`sha384_k` / `sha384_rotr_lut` §8.4 row legs, or the bare-export leg.

## 5. Bench gates (`tools/bench_sha512.py`)

The bench drops a length's cycles unless the timed run's digest matches
hashlib *and* two runs on different random data take identical cycles. Both
profiles passed both gates at every length. **Neither gate has been seen to
fail** (no mutation was run against the bench).
