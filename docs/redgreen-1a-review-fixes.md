# Red/green record: phase 1a review fixes

The phase 1a adversarial review raised seven defects. Each fix below was
shown red first and green after, unless the entry says otherwise. Every
mutation was made on a copy kept in `scratch/` and restored with `cp`, then
verified with `cmp`. Failure text is verbatim. Long lists are trimmed to
their distinct lines, and the trims are marked.

## Item 1: ZP defaults collided with sibling claims (MED)

**Census.** It covers the default zero-page claims at each sibling's
committed HEAD: c64-https edaab56, c64-wireguard 4d10903, c64-x25519 1fbf967,
c64-ChaCha20-Poly1305 d99f832, c64-polyval 8815ecd, c64-mlkem 2948f0f,
c64-nist-curves 3583788 and c64-aes256-ecdsa 820afdd. The KERNAL is
included too. The ranges are in `src/zp_config.s` and in
`tools/measure_footprint.py` `SIBLING_ZP`.
- The siblings cover `$02-$7F` and `$FB-$FF`, and the KERNAL covers
  `$90-$FA`. That leaves `$80-$8F` free; it is BASIC's CHRGET tail and RND
  seed.
- A raw scan of every sibling's committed sources found no reference to
  `$80-$8F` other than comments. Its positive control was a pattern for
  `$A0-$A2`, which also hit only comments; that showed the scan itself
  matched.

**New leg.** `make check-footprint` assembles `zp_config.s` with no consumer
`-D` and fails any default slot that overlaps a census claim.

**Red** (the leg run against the old `$50-$57` defaults, 16 lines, trimmed to
one slot):

```
  zp census: default sha2_src $50-$51 overlaps c64-https edaab56 (constants.inc, zp_canon.inc; ip65 ZP $02-$1B; ZP_CRYPTO/ZP_WIDE $22-$7F, ML-KEM at $40-$4F) claim $40-$7F
  zp census: default sha2_src $50-$51 overlaps c64-wireguard 4d10903 (zp_config.inc, cc20_work $40-$7F) claim $40-$7F
  zp census: default sha2_src $50-$51 overlaps c64-x25519 1fbf967 (zp_config.s, fe_wide $40-$7F) claim $40-$7F
  zp census: default sha2_src $50-$51 overlaps c64-ChaCha20-Poly1305 d99f832 (zp_config.s, cc20_work $40-$7F) claim $40-$7F
  [... the same four lines for sha2_len, sha2_kptr, sha2_wptr]
```

**Fix.** The defaults moved to `$80/$82/$84/$86`, and the census and the
BASIC condition are now written into `src/zp_config.s`.

**Green:**

```
ZP defaults: sha2_src=$80, sha2_len=$82, sha2_kptr=$84, sha2_wptr=$86

OK: 4 archives checked, ZP census clear
```

**Found while fixing.** The shipped `cfg/sha2-example.cfg` handed the
consumer a ZP area of `$58-$FF`. That area now contained the new defaults,
and ld65 cannot see equates. The area became `$02-$7F`, and a second leg
checks the defaults against whatever area the shipped cfg declares.

**Red** (the old cfg restored into `cfg/`):

```
  zp census: default sha2_kptr $84-$85 lies in the example cfg's consumer ZP area $58-$FF
  zp census: default sha2_len $82-$83 lies in the example cfg's consumer ZP area $58-$FF
  zp census: default sha2_src $80-$81 lies in the example cfg's consumer ZP area $58-$FF
  zp census: default sha2_wptr $86-$87 lies in the example cfg's consumer ZP area $58-$FF
```

**Green:** `OK: 4 archives checked, ZP census clear`.

**Limit.** The legs pin our defaults against a census recorded by hand. They
cannot notice a sibling that has moved, and say so in their docstring.

## Item 2: `SHA2_COMPACT` leaked through `CONTRACT_DEFINES` (MED)

**Red** (reproduction, before the fix):
`make lib-sha512 BUILD_DIR=build/leak CONTRACT_DEFINES='-D SHA2_COMPACT=1'`
exits 0 and ships a mislabelled archive:
- `ar65 t` lists the fast member `sha512.o`;
- `lib_manifest.o` reports RESIDENT 1792 and ZP 6, which are the compact
  figures;
- `zp_config.o` exports only `sha2_src` / `sha2_len` / `sha2_kptr`, with no
  `sha2_wptr` although `sha512.o` imports it;
- `precalc_manifest.o` lacks the `sha384_rotr_lut` row.

`make lib` with the same define gave manifest 10240/8, also without
`sha2_wptr` and the LUT row.

**Fix.** `VDEFS_sha512-compact` also defines `SHA2_COMPACT_TARGET`.
`zp_config.s`, `lib_manifest.s` and `precalc_manifest.s` each `.error` on
`SHA2_COMPACT` without it.

**Green** (same commands, fresh build dirs; `make -k` to see every guard):

```
src/zp_config.s(80): Error: User error: SHA2_COMPACT is not a consumer define: build the compact profile with `make lib-sha512-compact`
src/lib_manifest.s(42): Error: User error: SHA2_COMPACT is not a consumer define: build the compact profile with `make lib-sha512-compact`
src/precalc_manifest.s(43): Error: User error: SHA2_COMPACT is not a consumer define: build the compact profile with `make lib-sha512-compact`
make: Target `lib-sha512' not remade because of errors.
```

`make lib` fails the same way (`make: *** [build/leak3/obj/full/zp_config.o]
Error 1`). `make lib-sha512-compact` still builds, and the compact suite
passes, 58/58.

**Not shown red.** A first attempt at the guard used `.if .defined(A) .and
.not .defined(B)`, which ca65 rejects as a syntax error ("Unexpected trailing
garbage characters"). That was seen as a build failure of every archive, not
as a red. The nested `.ifdef` / `.ifndef` form is the one shipped.

## Item 3: checks ignored `BUILD_DIR` (MED)

**Mutation BD-1** (`src/sha256.s`):
- `.export rotR` adds an internal helper to the surface;
- `sha256_compress` begins `lda #0` instead of `lda blen`, so the
  misuse precondition is ignored.

Built only into `BUILD_DIR=build/alt`.

**Red** (old tools, which read `./build` whatever `BUILD_DIR` said):

```
make check-footprint BUILD_DIR=build/alt  ->  OK: 4 archives checked
make test-sha256 BUILD_DIR=build/alt      ->  Profile sha256: 39/39 passed, 0 failed (seed 690388921075417489)
```

**Fix.**
- `tools/sha2_vice.py` (`add_build_dir_arg`, `build_if_needed(profile,
  build_dir)`), both test tools, both benches and `measure_footprint.py`
  take `--build-dir`.
- Every Makefile recipe that runs a tool passes `$(BUILD_DIR)`.
- Each tool prints `Build dir: ...`.

**Green** (same mutation, same commands):

```
Build dir: /…/c64-sha2/build/alt
FOOTPRINT CHECK FAILURES:
  sha2.a: sha256.o surface: extra ['rotR'], missing []
  sha2-sha256.a: sha256.o surface: extra ['rotR'], missing []

Build dir: /…/c64-sha2/build/alt
  FAIL compress misuse (partial block buffered): carry 0 (want 1)
Profile sha256: 38/39 passed, 1 failed (seed 11078619778453747862)
```

`tools/bench_https_sha256.py` was left unchanged. It builds c64-https's code
under `build/https` from the checkout it is given, and never reads the
library build.

## Item 4: §8.4 `sha384_k` compared to a literal 640 (LOW-MED)

**Mutation K8.** One extra 8-byte `.byte` row is appended to
`src/sha512_k.inc`, making the table 648 B.

**Red** (old tool): `OK: 4 archives checked`.

**Fix.**
- `k_table_end` / `sha256_k_table_end` labels follow each K table.
- `measure_footprint.py` links each archive with `-Ln`, and requires each
  row's SIZE to equal end minus start, its REGION to equal the region of
  the segment the table landed in, and SHARED to be NO. The `rotr_lut` row
  is measured against the TABLES segment.

**Green** (same mutation, new tool):

```
  sha2.a: precalc sha384_k SIZE 640 != measured 648
  sha2-sha512.a: precalc sha384_k SIZE 640 != measured 648
  sha2-sha512-compact.a: precalc sha384_k SIZE 640 != measured 648
```

`sha2-sha256.a` did not fire, which is correct: it has no SHA-512 K table.
REGION and SHARED are shown red under "Never-red legs" below.

## Item 5: the data-independence gate (LOW-MED)

**Change.**
- Every non-zero length is timed on five buffers: all-zero, all-`$FF`,
  `$55`/`$AA`, and two random. All five counts must be equal.
- L=0 is timed once and makes no claim.
- `sha256_compress` is gated on the same five.
- README, the bench docstrings and CLAUDE.md call it a sampling gate, not
  a proof.

**Mutation BCC-512.** c64-nist-curves' `bcc` goes back into `bit_rotr1` in
`src/sha512.s` (fast profile):

```
        ror s_out + 0
        bcc :+
        lda s_out + 7
        ora #$80
        sta s_out + 7
:       rts
```

**Red** (`bench_sha512.py --profile fast --build-dir build/bcc`). All 12
non-zero SHA-512/384 lengths fail:

```
  sha512 L=111: data-dependent cycles zero=489264, ff=489453, 55aa=489345, rand-1=489453, rand-2=489390
  sha512 L=112: data-dependent cycles zero=966753, ff=966870, 55aa=966825, rand-1=966879, rand-2=966699
  sha512 L=128: data-dependent cycles zero=967668, ff=968082, 55aa=967830, rand-1=967938, rand-2=968001
  sha512 L=1024: data-dependent cycles zero=4348577, ff=4351709, 55aa=4350512, rand-1=4351070, rand-2=4351178
  sha512 L=1536: data-dependent cycles zero=6284729, ff=6289355, 55aa=6287582, rand-1=6288248, rand-2=6288491
  sha512 L=4096: data-dependent cycles zero=15953036, ff=15965051, 55aa=15959858, rand-1=15962720, rand-2=15963107
  sha384 L=111: data-dependent cycles zero=488990, ff=489125, 55aa=489008, rand-1=489044, rand-2=489125
  [... sha384 L=112, 128, 1024, 1536, 4096 likewise]
```

At L=111, `ff` and `rand-1` tie (sha512), and so do `ff` and `rand-2`
(sha384). Two data sets can miss the mutation, which is why the gate now
takes five. L=0 printed "no message bytes: no independence claim".

**Mutation BCC-256.** A nist-style `bcc` goes into the ROTR wrap of
`rotR` in `src/sha256.s`.

**Red** (`bench_sha256.py --build-dir build/bcc`). The compress row and all
6 non-zero lengths fail:

```
  sha256_compress 1 block: data-dependent cycles zero=325425, ff=327288, 55aa=326604, rand-1=327045, rand-2=326685
  sha256 L=55: data-dependent cycles zero=330895, ff=331417, 55aa=331237, rand-1=331156, rand-2=331363
  [... L=56, 64, 1024, 1536, 4096 likewise]
```

**Green** (`make bench`, unmutated). Every non-zero row reads "5 data
sets, equal", and so does `sha256_compress`.

## Item 6: fixed per-update cost (LOW)

**What it costs.** A new bench section times one update on its own, with
init and final untimed and the digest oracle-checked:

| | update(0) | per byte | |
|---|---:|---:|---|
| SHA-384/512, both profiles | 3,885 | 54 | L = 0, 1, 2, 127: 3,885 / 3,939 / 3,993 / 10,743 (compact 10,747) |
| SHA-256 | 334 | 55 | L = 0, 1, 2, 63: 334 / 389 / 444 / 3,799 |

**What causes it.** The SHA-512 fixed cost is the 128-bit counter add in
`sha512_stream.inc`. The 16-bit length is added eight times (`@rep`) over
all 16 counter bytes, about 28 cycles per byte, so 8 × 16 × 28 ≈ 3,600. That
design keeps every carry on one loop path the tests reach (phase 1a M2).
SHA-256 does not copy it. Its `add_bits` builds 8·len once (three shifts)
and adds over the 8 counter bytes in one pass.

**Decision.** SHA-384/512 is documented, not changed (API.md §0, README).
Rewriting its counter add in the single-pass shape would cut about 3.4 kcy
per call, but it changes phase-1a-reviewed code and owes a re-run of M2.
That is left to the lead.

## Item 7: check-footprint did not depend on the shipped cfg (LOW)

**Mutation CFG-1.** The `LIB_SHA2_SHA256_RODATA` line is removed from
`cfg/sha2-example.cfg`.

**Red** (old Makefile):

```
OK: 4 archives checked, ZP census clear
```

`build/lib/sha2-example.cfg` still held the line, so the stale copy was
measured.

**Fix.** `check-footprint: $(ARCHIVES) $(SHIPPED)`.

**Green** (same mutation):

```
cp cfg/sha2-example.cfg build/lib/sha2-example.cfg
...
ld65: Error: Missing memory area assignment for segment 'LIB_SHA2_SHA256_RODATA'
make: *** [check-footprint] Error 1
```

## INFO items

- **D flag.** CLD was added rather than only documented.
  - It sits at `sha384/512_update`, `pad_and_compress` (both finals enter
    there), `sha256_update`, `sha256_final` and `sha256_compress`.
  - Cost: +2 B per SHA-512 archive, +3 B SHA-256, and 2 cycles per call.
  - Red came first, from a `decimal` group in both suites, where every
    call goes through a `SED; JSR; CLD; RTS` trampoline:

    ```
      FAIL D=1 caller (300 B, 3 updates) (splits [100, 150, 50]):
      FAIL D=1 compress counted (init, compress x2, final):
    [sha256] decimal       0/2 passed
      FAIL sha384 D=1 caller (300 B, 3 updates) (splits [100, 150, 50])
      FAIL sha512 D=1 caller (300 B, 3 updates) (splits [100, 150, 50])
    ```

  - Every other group was green in those runs. Green afterwards: fast
    58/58, compact 58/58, sha256 41/41.
- **Final twice is undefined**, **`sha2_src` wraps at `$FFFF`**, and
  **`make -q` never reports up to date** are documented in API.md §0 and §6.
  The last was checked: `make -q lib` on a just-built tree exits 1.

## Never-red legs

All of these were mutated in one run (`BUILD_DIR=build/neg`), each with a
disjoint message:
- `LIB_SHA2_REU_BANKS_USED = 1`;
- `LIB_SHA2_COLD_BYTES = 1`;
- `LIB_SHA2_UPDATE_MAX = 255`;
- a bare `LIB_ABI_VERSION` export;
- `sha384_k` SHARED = YES;
- `sha256_k` REGION = RAM.

Output, trimmed to one archive per row type:

```
  sha2.a: LIB_SHA2_REU_BANKS_USED = 1, expected 0
  sha2.a: LIB_SHA2_COLD_BYTES = 1, expected 0
  sha2.a: UPDATE_MAX is not 65535 (sha2_len is 16-bit)
  sha2.a: precalc sha384_k SHARED 1 != NO (no §8 shared primitive here)
  sha2.a: precalc sha256_k REGION 1 != measured 3 (placed segment)
  sha2.a: bare exports present: ['LIB_ABI_VERSION']
  [... the same for each archive that carries the row: 21 lines in all]
```

**Bench oracle gate.** The mutation ORC-256 is `eor #0` for `eor #3` in
`sha256_final`'s digest loop, so the digest bytes come out in the wrong
order. Under `bench_sha256.py --build-dir build/orc`:
- every update and message row failed with `oracle mismatch` (`on data set
  zero` for messages);
- `sha256_compress`, which is checked on H and not on the digest, stayed
  verified at 325,824.

The SHA-512 bench uses the same `gated_message` / `gated_update` helpers,
but was not separately shown red.
