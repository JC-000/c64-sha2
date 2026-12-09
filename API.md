# c64-sha2 API (v0.1.1, ABI 2)

Every routine clobbers A, X, Y and the flags, and none of them is re-entrant:
do not call into the library from an IRQ while another call is running.

| Archive | Algorithms | Built with |
|---|---|---|
| `sha2.a` | SHA-384/512 (fast) + SHA-256 | `make lib` |
| `sha2-sha512.a` | SHA-384/512 (fast) | `make lib-sha512` |
| `sha2-sha512-compact.a` | SHA-384/512 (compact) | `make lib-sha512-compact` |
| `sha2-sha256.a` | SHA-256 | `make lib-sha256` |

Both SHA-512 profiles export the identical surface. The SHA-256 code is the
same in `sha2.a` and `sha2-sha256.a`; it has one profile.

## 0. Calling conditions (every entry point)

* **Decimal mode.** Every entry that does arithmetic clears D itself with
  `CLD`: the updates, the finals and `sha256_compress` (1 B and 2 cycles
  each). D is clear when they return. The inits do no arithmetic and leave
  D alone. Every call in the `decimal` test groups is made with D set.
* **Final once.** Calling a final twice without an init in between is
  undefined. The second call re-pads a state the first already padded, and
  the profiles are not required to agree on what that yields.
* **The input pointer wraps.** `sha2_src` is advanced as a 16-bit pointer,
  so input that runs past `$FFFF` continues at `$0000`. Keep
  `sha2_src + sha2_len` at or below `$10000`.
* **Compress after final.** A final does not reset the block-buffer count,
  so `sha256_compress` (or an update) after a final is undefined until the
  stream is defined again by an init, or by restoring a `sha256_ctx` copy
  saved before that final (§2.1). A copy saved after a final does not do it.
* **The default ZP slots are BASIC's** (§3). BASIC must not run during a
  hash, and **returning to BASIC after a hash breaks it** unless you
  restore `$80-$87` first (§3).
* **Per-call cost** (exact cycles under VICE at 1 MHz, call overhead
  subtracted, measured by the benches):

  | | fixed cost of one update (0 bytes) | per byte, below a block boundary | one block (steady state) |
  |---|---:|---:|---:|
  | SHA-384/512 fast | 3,885 | 54 | 484,448 |
  | SHA-384/512 compact | 3,885 | 54 | 1,441,178 |
  | SHA-256 | 334 | 55 | 329,046 |

  Each update in SHA-384/512 pays 3,885 cycles before its first byte. Most
  of that is adding the length to the 128-bit counter: the counter is
  updated once per call, in one loop that runs eight times over all 16
  bytes, so the carry path is the same one the tests exercise. Merge small
  pieces into one update where you can. A TLS transcript fed record by
  record pays it once per record. SHA-256's 64-bit counter takes the length
  times 8 in a single pass, so its fixed cost is 334 cycles.

## 1. SHA-384 / SHA-512 entry points

| Symbol | Kind | Contract |
|---|---|---|
| `sha384_init` | code | Start a SHA-384 hash. Sets every state byte the hash reads, so BSS does not need zeroing. |
| `sha512_init` | code | Start a SHA-512 hash. |
| `sha384_update` = `sha512_update` | code (one routine, two names) | Absorb `sha2_len` bytes (0..65535) from `(sha2_src)`. On return `sha2_src` has advanced past the data and `sha2_len` = 0. Can be called any number of times. Zero length is a no-op. |
| `sha384_final` | code | Pad, compress, and write the 48-byte big-endian digest to `sha384_digest`. |
| `sha512_final` | code | Pad, compress, and write the 64-byte big-endian digest to `sha512_digest`. |
| `sha384_digest` = `sha512_digest` | data, 64 B | **One shared buffer.** SHA-384 fills bytes 0..47 and SHA-512 fills all 64. It stays valid until the next `*_final`. |

Rules:

* Call an init before the first update, and again after every final.
* Pair the routines: `sha384_init` with `sha384_final`, `sha512_init` with
  `sha512_final`. Update and final do not record which init ran, so a
  crossed pair returns a value that is not any standard digest.
* A message of any length is hashed by chaining update calls. One call
  accepts at most `LIB_SHA2_UPDATE_MAX` = 65535 bytes. The 128-bit bit
  counter is exact for any total length a C64 can feed it.

Example:

```asm
        .importzp sha2_src, sha2_len
        .import   sha384_init, sha384_update, sha384_final, sha384_digest

        jsr sha384_init
        lda #<msg
        sta sha2_src
        lda #>msg
        sta sha2_src+1
        lda #<msg_len
        sta sha2_len
        lda #>msg_len
        sta sha2_len+1
        jsr sha384_update          ; repeat for more data
        jsr sha384_final           ; digest in sha384_digest[0..47]
```

## 2. SHA-256 entry points

| Symbol | Kind | Contract |
|---|---|---|
| `sha256_init` | code | Start a hash. It sets the chaining value to the IV, the length to 0 and the buffer to empty. BSS does not need zeroing. |
| `sha256_update` | code | Absorb `sha2_len` bytes (0..65535) from `(sha2_src)`, with the same post-condition as SHA-512: `sha2_src` advanced and `sha2_len` = 0. Can be called any number of times, and zero length is a no-op. |
| `sha256_final` | code | Pad, compress, and write the 32-byte big-endian digest to `sha256_digest`. |
| `sha256_compress` | code | **Block-level entry** (see below). Returns C=0 when it ran and C=1 when it refused. |
| `sha256_block` | data, 64 B | The block buffer. `sha256_compress` reads its input from here. It is also `update`'s internal buffer. |
| `sha256_digest` | data, 32 B | Valid from `sha256_final` until the next one. |
| `sha256_ctx` | data, `SHA256_CTX_SIZE` B | Base of the stream state. Copy it out and back to save and restore a stream in progress (§2.1). `sha256_block` is the last 64 bytes of it. |
| `SHA256_CTX_SIZE` | absolute equate, 105 | Size of that block. |

The same rules apply: init before the first update and after every final
(or, after a final, restore a `sha256_ctx` copy saved before it, §2.1),
and any length can be hashed by chaining updates. The 64-bit bit counter is
exact for any total a C64 can feed it.

### `sha256_compress`

This entry exists so that HMAC can absorb its 64-byte key block without
copying it through `update`. It is **not** a raw compression function.

* **Effect.** It absorbs the 64 bytes in `sha256_block` exactly as if they
  had been passed to `sha256_update`. The block is compressed into the
  chaining value, and the 64 bytes are counted in the message length, so a
  later `sha256_final` pads correctly.
* **Precondition.** No partial block may be buffered: the bytes absorbed
  since `sha256_init` must total a multiple of 64. That holds right after
  init, and after any mix of compress calls and updates whose lengths total
  a multiple of 64.
* **If the precondition fails.** `sha256_block` is the update buffer, so
  writing it with a partial block buffered has already overwritten
  buffered input. The routine returns **C=1** and changes nothing else. The
  hash in progress is unusable; call `sha256_init`.
* **On success.** It returns **C=0**. The contents of `sha256_block` are
  destroyed: they are byte-swapped in place and reused as the message
  schedule.
* **Not for hand-padding.** Do not hand-pad a final block through it, and do
  not read the chaining value directly (it is not exported). Finish every
  hash with `sha256_final`.

HMAC-SHA256(K, m), with K already padded or hashed to a 64-byte block:

```asm
        .importzp sha2_src, sha2_len
        .import   sha256_init, sha256_update, sha256_final
        .import   sha256_compress, sha256_block, sha256_digest

        ; inner = SHA256(K^ipad || m)
        jsr sha256_init
        ldx #63
@i:     lda key_block, x
        eor #$36
        sta sha256_block, x
        dex
        bpl @i
        jsr sha256_compress        ; C=0: nothing was buffered
        ; sha2_src/sha2_len = m
        jsr sha256_update
        jsr sha256_final           ; inner digest in sha256_digest
        ; copy sha256_digest to inner (32 B), then
        ; outer = SHA256(K^opad || inner)
        jsr sha256_init
        ldx #63
@o:     lda key_block, x
        eor #$5c
        sta sha256_block, x
        dex
        bpl @o
        jsr sha256_compress
        ; sha2_src = inner, sha2_len = 32
        jsr sha256_update
        jsr sha256_final           ; MAC in sha256_digest
```

`tools/test_sha256.py` checks this exact sequence against Python's
`hmac.new` for data lengths 0, 32, 55 and 97.

**Porting from c64-https's `sha256.s` (edaab56).** The original is one-shot
and its HMAC driver pads by hand, so the port is not a rename:

| c64-https | Here |
|---|---|
| `input_buffer` / `input_length` (≤ 255 B, hashed by `sha256_update`) | `sha2_src` / `sha2_len`, any length, any number of calls |
| `sha256_final` copies H to `sha256_hash` | `sha256_final` pads and writes `sha256_digest` |
| `sha256_process_block` over hand-built padding blocks | `sha256_compress` for the key block only; the message goes through `update` and the padding through `final` |

### 2.1 Saving and restoring a stream in progress (`sha256_ctx`)

`sha256_final` ends a stream, and the stream state is private. Two uses need
more than that: the digest of the data so far while the same stream keeps
absorbing (a TLS transcript hash), and an HMAC run between two updates of a
stream. The library has one context and no save or restore routine; the
caller owns the copy.

**The contract.** Copy `SHA256_CTX_SIZE` bytes from `sha256_ctx` to a buffer
you own, and later copy them back, **between API calls and never during
one** (the routines are not re-entrant, §0). After the copy-back the stream is
exactly as it was when you copied it out: chaining value, message length and
any partly filled block. The block holds, in an order that is private and
may change in any release, the chaining value, the bit counter, the
buffered-byte count and `sha256_block`. Treat it as opaque and copy it whole.
`SHA256_CTX_SIZE` is 105 in this release.

What is *not* in the block, and so needs no saving: `sha2_src` / `sha2_len`
(set them before every update, as always), `sha256_digest` (output only: a
restore does not touch it, so a digest you have not yet copied away survives),
and the workspace and round scratch inside the library, which are dead
between calls. `tools/test_sha256.py` group `ctx` holds the library to that
for the `LIB_SHA2_SHA256_BSS` segment only: each digest-so-far, interleave
and HMAC case runs three times, once per fill value (`$00`, `$FF`, `$A5`).
It overwrites every byte of that segment outside the block with the value
after the save and before the restore (digest-so-far also does so after the
`final`, after the restore and after the resumed update), and fills the block
itself with the value just before each restore. State kept in any other
segment is not covered.

**Rules.**

* Save **before** `sha256_final`. A copy taken after a final is a padded
  state, and continuing from it is undefined (§0, final once). In the
  digest-so-far recipe below, the restore stands in for the init that
  would otherwise follow the final: no init is called, and none is needed.
* A saved copy is valid only for the library build that produced it. Do not
  keep one across a rebuild or a version change; the layout is private.
* Do not read or write fields inside the block; only the whole-block copy is
  supported. (`sha256_block` stays exported by name for `sha256_compress`
  and may be written when nothing is buffered, as §2 says.)
* **The copy is secret material.** It holds the chaining value and up to 63
  buffered message bytes, and the buffer holding it keeps them until
  overwritten. The caller is responsible for clearing its copy. The library
  does not wipe its own state after `sha256_final` either.
* **Size your buffer from the equate, not from 105.** `SHA256_CTX_SIZE` is
  an import, so it cannot size a `.res`. Reserve what you need and pin it at
  link time, as the snippet below does.
* **`sha256_compress` follows the restored state.** The "partial block
  buffered" test reads the buffered-byte count, which a restore brings back.
  Restoring a copy taken with a partial block makes `sha256_compress` refuse
  (C=1) even if the stream you restored over was block-aligned, and restoring
  one taken block-aligned makes it run even if the stream in between had
  bytes buffered. After `sha256_init` the count is 0, so an HMAC run between
  save and restore (below) can always use `sha256_compress`.

The copy loops, assuming a 105-byte reserve:

```asm
        .import   sha256_ctx, SHA256_CTX_SIZE

SAVED_MAX = 105
.assert SHA256_CTX_SIZE <= SAVED_MAX, lderror, "SHA256_CTX_SIZE grew: enlarge saved_ctx"
.assert SAVED_MAX <= 128, error, "the loops below end on BPL"

ctx_save:                          ; library -> saved_ctx
        ldx #<(SHA256_CTX_SIZE - 1)
@l:     lda sha256_ctx, x
        sta saved_ctx, x
        dex
        bpl @l
        rts

ctx_restore:                       ; saved_ctx -> library
        ldx #<(SHA256_CTX_SIZE - 1)
@l:     lda saved_ctx, x
        sta sha256_ctx, x
        dex
        bpl @l
        rts

        .segment "BSS"             ; writable; "BSS" is a segment cfg/sha2-example.cfg defines
saved_ctx:  .res SAVED_MAX         ; clear it when you are done with it
```

**Digest so far.** Absorb with `sha256_update` as usual. When you need the
digest of everything absorbed so far:

```asm
        jsr ctx_save
        jsr sha256_final           ; digest of the data so far in sha256_digest
        ; copy sha256_digest (32 B) to your own buffer now
        jsr ctx_restore            ; the stream is back; keep calling sha256_update
```

**HMAC between updates of a stream.** Build the HMAC as in §2; it starts
with `sha256_init`, which sets only the chaining value, the bit counter and
the buffered-byte count; the block buffer is overwritten later, by your key
block and by `compress` and `final`. The recipe is correct because the
restore copies the whole saved block back, buffer included:

```asm
        jsr ctx_save
        ; HMAC-SHA256 (§2): init, compress K^ipad, update, final, init,
        ; compress K^opad, update inner, final -> MAC in sha256_digest
        ; copy the MAC out of sha256_digest
        jsr ctx_restore            ; the interrupted stream continues
```

`tools/test_sha256.py` checks both recipes against `hashlib` and `hmac.new`,
with the stream saved at buffered-byte counts 0, 1, 55, 56 and 63 among
others.

There is no SHA-384/512 equivalent in this release.

## 3. Zero page (§2)

| Slot | Default | Bytes | Archives | Role |
|---|---|---|---|---|
| `sha2_src` | `$80` | 2 | all | input pointer, consumed by update |
| `sha2_len` | `$82` | 2 | all | input length, consumed by update |
| `sha2_kptr` | `$84` | 2 | SHA-512 (`sha2.a`, `sha2-sha512*.a`) | scratch: K[t] pointer during compression, length addend during update |
| `sha2_wptr` | `$86` | 2 | SHA-512 fast (`sha2.a`, `sha2-sha512.a`) | scratch: W[t] pointer during compression |

The ZP claim per archive is 8 B for `sha2.a` and `sha2-sha512.a`, 6 B for
`sha2-sha512-compact.a`, and 4 B for `sha2-sha256.a`. SHA-256 uses only
`sha2_src` / `sha2_len`.

**Why `$80-$87`.** A census of every sibling library's default zero-page
claims (c64-https, c64-wireguard, c64-x25519, c64-ChaCha20-Poly1305,
c64-polyval, c64-mlkem, c64-nist-curves, c64-aes256-ecdsa; commits and
ranges in `src/zp_config.s`) found `$02-$7F` and `$FB-$FF` fully claimed,
and the KERNAL owns `$90-$FA`. `$80-$8F` is the only range left. It belongs
to BASIC: `$80-$8A` is the tail of CHRGET and `$8B-$8F` is the RND seed. So
**BASIC must not run during a hash.**

**Returning to BASIC afterwards breaks it, unless you restore `$80-$87`.**
After any update `sha2_len` is 0, so `$82`, the opcode byte of CHRGET's
`BEQ`, holds `$00`, which is `BRK`. This was measured in VICE: after a
SHA-256 hash `$80-$83` read `49 0d 00 00`. After a BASIC warm start,
`?7*6` printed nothing; the `BRK` cleared the screen and dropped back to
`READY.` Only that one statement was run. By CHRGET's code, though, every
character below `:` reaches the `BRK`: digits, spaces, most punctuation and
the zero that ends each line. So BASIC should not be expected to run any
line.
Two remedies; with each in place, `?7*6` printed 42:

* save `$80-$87` before the first library call and restore it before
  returning; or
* recopy it from BASIC's ROM copy. Cold start copies CHRGET and the RND
  seed from `$E3A2-$E3BE` to `$73-$8F` (checked against RAM at boot), so
  `$80-$87` comes from `$E3AF-$E3B6`. With the standard memory map
  (`$01` = `$37`):

  ```asm
          ldx #7
  @r:     lda $e3af,x
          sta $80,x
          dex
          bpl @r
  ```

The sibling `$40-$7F` claims overwrite CHRGET at `$73-$7F`, so a program
that links those libraries has the same problem with BASIC already.

`make check-footprint` re-checks the defaults against the recorded census and
against the consumer ZP area in the shipped example cfg. It cannot notice a
sibling that has moved; re-take the census when the fleet changes.

The scratch slots are clobbered by every SHA-512 update and final call. To
relocate a slot, rebuild with `$`-free values (through make, `$02` silently
becomes 0):

```sh
make lib CONTRACT_ZP_DEFINES='-D sha2_src=0x02 -D sha2_len=0x04 -D sha2_kptr=0x06 -D sha2_wptr=0x08'
```

`zp_config.s` asserts at assembly time that every slot lies in `$02-$FF`
and that no two slots overlap. Other library defines (none are consumer
knobs in phase 1) go through `CONTRACT_DEFINES`. `CONTRACT_ZP_DEFINES`
reaches `zp_config.s` only (§6.2).

**The library's own switches are not consumer defines.** The variant
switches are `SHA2_WITH_SHA512`, `SHA2_WITH_SHA256`, `SHA2_COMPACT` and
`SHA2_COMPACT_TARGET`, and any other `SHA2_*` name counts too. Each make
target fixes its own switch set. If any `SHA2_*` name appears in
`CONTRACT_DEFINES` or `CONTRACT_ZP_DEFINES`, in any spelling (`-D NAME`,
`-DNAME`, `--asm-define NAME=v`), make stops before building:

```
Makefile:53: *** CONTRACT_DEFINES/CONTRACT_ZP_DEFINES must not set the library's own switches (SHA2_WITH_SHA512): the variant is chosen by the target (make lib, lib-sha512, lib-sha512-compact, lib-sha256).  Stop.
```

Before that check, `make lib-sha256 CONTRACT_DEFINES='-D SHA2_WITH_SHA512=1'`
shipped `sha2-sha256.a` with the SHA-512 ZP slots, manifest and precalc
rows. The lowercase `sha2_*` slot names are the consumer knobs and are not
affected.

As a second layer, `zp_config.s`, `lib_manifest.s` and
`precalc_manifest.s` reject `SHA2_COMPACT` without `SHA2_COMPACT_TARGET`.
These guards defend against accidents, not against deliberate bypass.
Overriding the Makefile's internal variables (`VDEFS_*`, `ASFLAGS`) or
defining `SHA2_COMPACT_TARGET` yourself on a direct `ca65` call gets around
both, by design.

## 4. Segments and placement (§4)

| Segment | Archives | Contents | Load-bearing attributes |
|---|---|---|---|
| `LIB_SHA2_SHA512_CODE` | SHA-512 | code | none |
| `LIB_SHA2_SHA512_RODATA` | SHA-512 | IVs, K[0..79] (compact also sigma descriptors) | file-emitting type, **never `bss`** |
| `LIB_SHA2_SHA512_TABLES` | SHA-512 fast | 12 × 256 B rotate LUTs | **`align = $100`** (constant time; each table is also asserted page-aligned with `lderror`), never `bss` |
| `LIB_SHA2_SHA512_BSS` | SHA-512 | hash state, schedule, block buffer, digest | any; zero-init not required |
| `LIB_SHA2_SHA256_CODE` | SHA-256 | code | none |
| `LIB_SHA2_SHA256_RODATA` | SHA-256 | IV, K[0..63], 12 B sigma descriptors | file-emitting type, **never `bss`**; no alignment (no table is indexed by data) |
| `LIB_SHA2_SHA256_BSS` | SHA-256 | workspace, chaining value, counter, digest (183 B) | any; zero-init not required |

A consumer that links only one algorithm has no empty segments of the
other to map. In `cfg/sha2-example.cfg` (shipped as
`build/lib/sha2-example.cfg`) every `LIB_SHA2_*` segment is
`optional = yes`, so the same cfg links any of the four archives.

## 5. Equates

All of these are exported `: abs`, so imports need no address-size override.

| Equate | sha2.a | sha2-sha512.a | sha2-sha512-compact.a | sha2-sha256.a |
|---|---:|---:|---:|---:|
| `LIB_SHA2_VERSION_MAJOR` / `_MINOR` / `_PATCH` | 0 / 1 / 0 | 0 / 1 / 0 | 0 / 1 / 0 | 0 / 1 / 0 |
| `LIB_SHA2_ABI_VERSION` | 2 | 2 | 2 | 2 |
| `LIB_SHA2_ZP_USAGE_BYTES` | 8 | 8 | 6 | 4 |
| `LIB_SHA2_RESIDENT_BYTES` | 10,240 (measured 10,100) | 8,960 (measured 8,888) | 1,792 (measured 1,569) | 1,280 (measured 1,212) |
| `LIB_SHA2_REU_BANKS_USED` | 0 | 0 | 0 | 0 |
| `LIB_SHA2_COLD_BYTES` | 0 | 0 | 0 | 0 |
| `LIB_SHA2_UPDATE_MAX` | 65,535 | 65,535 | 65,535 | 65,535 |
| `LIB_SHA2_PRECALC_sha384_k_{SIZE,REGION,SHARED}` (§8.4) | 640, RODATA, no | 640, RODATA, no | 640, RODATA, no | (absent) |
| `LIB_SHA2_PRECALC_sha384_rotr_lut_{SIZE,REGION,SHARED}` (§8.4) | 3,072, RODATA, no | 3,072, RODATA, no | (absent) | (absent) |
| `LIB_SHA2_PRECALC_sha256_k_{SIZE,REGION,SHARED}` (§8.4) | 256, RODATA, no | (absent) | (absent) | 256, RODATA, no |

* **RESIDENT** is CODE + RODATA + TABLES as placed, rounded up to 256 (§5
  safe direction). BSS is not part of it. BSS by archive:

  | Archive | BSS |
  |---|---:|
  | `sha2.a` | 1,241 B |
  | `sha2-sha512.a` | 1,058 B |
  | `sha2-sha512-compact.a` | 360 B |
  | `sha2-sha256.a` | 183 B |

  `make check-footprint` checks each declared figure against the built
  archive. It also checks that a precalc row is present exactly when its
  algorithm is, that each row's SIZE equals the table as built (end label
  minus start label in a real link), that its REGION matches the segment
  the table was placed in, and that SHARED is "no".
* **The bare forms** (`LIB_VERSION_*`, `LIB_ABI_VERSION`, `LIB_PRECALC_*`)
  are **not** exported. They exist for consumers written before the
  prefixed names. This library has never had such consumers, so the
  zero-consumer carve-out applies.

## 6. Known integration limits

* **Name collision with c64-nist-curves v0.16.0 and earlier, usually SILENT.**
  Fixed in nist-curves v0.17.0, which has no SHA-384 of its own and uses this
  library. Through v0.16.0, nist-curves exports its own `sha384_init`,
  `sha384_update`, `sha384_final` and `sha384_digest` from its full, `onchip`,
  `app-owned`, `p384-curve*` and `p384-sha384` archives. Linked beside this
  library, ld65 normally exits 0 and takes `sha384_*` from whichever archive
  comes first on the command line. If that is nist-curves', the code reads `sha_src` / `sha_len` while
  the caller sets `sha2_src` / `sha2_len`, so it hashes the wrong bytes. A
  duplicate-symbol error appears only when something pulls in both members,
  for example a program that also references `sha512_init`.
  * With nist-curves v0.16.0 or earlier, use only its archives without
    SHA-384 (for P-384: `p384-verify` or `p384-verify-onchip`).
  * Do not use that version's `ecdsa_verify_with_message_384` with this
    library. Hash first, then call `ecdsa_verify_384`.
  * With v0.17.0 or later, any of its archives can be linked with this library,
    and `ecdsa_verify_with_message_384` needs one of the SHA-512 archives here
    (`sha2.a`, `sha2-sha512.a` or `sha2-sha512-compact.a`), placed after the
    nist-curves archive.
  * When upgrading, remove the old `nistcurves-p384-sha384.a` from the link
    line, wherever it is. First on the line or after this library, it still
    supplies `sha_src` / `sha_len`, so code that missed the rename links cleanly
    and hashes the wrong bytes. Ahead of this library, it can also supply the
    old `sha384_*` to code that did rename and calls them directly.
* **Name collision with c64-https.** c64-https's own `sha256.s` and `data.s`
  export `sha256_init`, `sha256_update`, `sha256_final` and `sha256_block`.
  This library replaces that code; it is not meant to be linked alongside it.
* **BASIC zero page.** The default slots are in BASIC's `$80-$87`, and
  returning to BASIC after a hash breaks it unless they are restored (see
  §3 for the remedy).
* **The example cfg is for a single-library program.** Its consumer ZP area,
  `$02-$7F`, assumes nothing else in the program claims zero page. A
  multi-library program (c64-https, for example) must not copy that area as
  it is: it has to carve its ZEROPAGE area around every linked library's
  slots.
