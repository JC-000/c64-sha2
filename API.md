# c64-sha2 API (v0.1.0, ABI 1)

## 1. Entry points

Every routine clobbers A, X, Y and the flags, and none of them is re-entrant:
do not call into the library from an IRQ while another call is running.
Both profiles export the identical surface.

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

## 2. Zero page (§2)

| Slot | Default | Bytes | Profiles | Role |
|---|---|---|---|---|
| `sha2_src` | `$50` | 2 | all | input pointer, consumed by update |
| `sha2_len` | `$52` | 2 | all | input length, consumed by update |
| `sha2_kptr` | `$54` | 2 | all | scratch: K[t] pointer during compression, length addend during update |
| `sha2_wptr` | `$56` | 2 | fast only | scratch: W[t] pointer during compression |

The scratch slots are clobbered by every update and final call. To relocate
any slot, rebuild with `$`-free values (through make, `$80` silently becomes
0):

```sh
make lib CONTRACT_ZP_DEFINES='-D sha2_src=0x80 -D sha2_len=0x82 -D sha2_kptr=0x84 -D sha2_wptr=0x86'
```

`zp_config.s` asserts at assembly time that every slot lies in `$02-$FF`
and that no two slots overlap. Other library defines (none are consumer
knobs in phase 1a) go through `CONTRACT_DEFINES`, and `CONTRACT_ZP_DEFINES`
reaches `zp_config.s` only (§6.2).

## 3. Segments and placement (§4)

| Segment | Profiles | Contents | Load-bearing attributes |
|---|---|---|---|
| `LIB_SHA2_SHA512_CODE` | all | code | none |
| `LIB_SHA2_SHA512_RODATA` | all | IVs, K[0..79] (compact also sigma descriptors) | file-emitting type, **never `bss`** |
| `LIB_SHA2_SHA512_TABLES` | fast only | 12 × 256 B rotate LUTs | **`align = $100`** (constant time; each table is also asserted page-aligned with `lderror`), never `bss` |
| `LIB_SHA2_SHA512_BSS` | all | hash state, schedule, block buffer, digest | any; zero-init not required |

Segment names carry the algorithm (`SHA512`) so that the SHA-256 code planned
for later can ship its own `LIB_SHA2_SHA256_*` segments. A consumer linking
only one algorithm then has no empty segments to map. The annotated template
is `cfg/sha2-example.cfg` (shipped as `build/lib/sha2-example.cfg`).

## 4. Equates

All of these are exported `: abs`, so imports need no address-size override.

| Equate | sha2.a / sha2-sha512.a | sha2-sha512-compact.a |
|---|---:|---:|
| `LIB_SHA2_VERSION_MAJOR` / `_MINOR` / `_PATCH` | 0 / 1 / 0 | 0 / 1 / 0 |
| `LIB_SHA2_ABI_VERSION` | 1 | 1 |
| `LIB_SHA2_ZP_USAGE_BYTES` | 8 | 6 |
| `LIB_SHA2_RESIDENT_BYTES` | 8,960 (measured 8,886) | 1,792 (measured 1,567) |
| `LIB_SHA2_REU_BANKS_USED` | 0 | 0 |
| `LIB_SHA2_COLD_BYTES` | 0 | 0 |
| `LIB_SHA2_UPDATE_MAX` | 65,535 | 65,535 |
| `LIB_SHA2_PRECALC_sha384_k_{SIZE,REGION,SHARED}` (§8.4) | 640, RODATA, no | 640, RODATA, no |
| `LIB_SHA2_PRECALC_sha384_rotr_lut_{SIZE,REGION,SHARED}` (§8.4) | 3,072, RODATA, no | (absent) |

RESIDENT is CODE + RODATA + TABLES as placed, rounded up to 256 (§5
safe direction). BSS is not part of it: fast uses 1,058 B and compact 360 B.
`make check-footprint` checks each declared figure against the built
archive.

The bare forms (`LIB_VERSION_*`, `LIB_ABI_VERSION`, `LIB_PRECALC_*`) are
**not** exported. They exist for consumers written before the prefixed
names, and this library has never had such consumers, so the zero-consumer
carve-out applies.

## 5. Known integration limits

* **Name collision with c64-nist-curves.** nist-curves' SHA-384 archive
  exports `sha384_init`, `sha384_update`, `sha384_final` and
  `sha384_digest` itself. Linking both libraries into one program fails with
  duplicate-symbol errors. Phase 1a does not resolve this. The way out is
  for nist-curves to defer to this library, and that is a cross-repo
  decision.
* `sha2_` is this library's own §6.1 shortname prefix, but it has **not yet
  been entered in the upstream §2 ZP prefix registry**.
