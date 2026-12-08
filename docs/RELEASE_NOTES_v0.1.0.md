# c64-sha2 v0.1.0

First release: SHA-256, SHA-384 and SHA-512 (FIPS 180-4) for the Commodore
64, as a c64-lib-contract (SPEC v1.3.0) library. `LIB_SHA2_ABI_VERSION` is 1.

| Archive | Target | Resident | BSS | ZP | Cycles per block |
|---|---|---:|---:|---:|---:|
| `sha2-sha256.a` | `make lib-sha256` | 1,212 B | 183 B | 4 B | 325,824 (64 B) |
| `sha2-sha512-compact.a` | `make lib-sha512-compact` | 1,569 B | 360 B | 6 B | 1,441,178 (128 B) |
| `sha2-sha512.a` | `make lib-sha512` | 8,888 B | 1,058 B | 8 B | 484,448 (128 B) |
| `sha2.a` (fast SHA-512 + SHA-256) | `make lib` | 10,100 B | 1,241 B | 8 B | as above |

Resident is code, rodata and tables, measured from a link. The SHA-256 cycle
figure is `sha256_compress`; streaming updates cost 329,046 per block. The
SHA-512 archives provide both SHA-384 and SHA-512.

## Before you integrate

- **BASIC.** The default zero-page slots are `$80-$87`, inside BASIC's
  CHRGET. Restore them before returning to BASIC (API.md §3).
- **HMAC is not included.** Build it on `sha256_compress` as API.md §2
  describes. That entry counts its 64 bytes in the length and returns C=1 if
  a partial block is buffered.
- **Names.** `sha384_*` is also exported by c64-nist-curves up to v0.16.0,
  and `sha256_*` is defined by c64-https's own `sha256.s`. Link one or the
  other.

## Verification

The suites pass under VICE with `hashlib` as the oracle: fast 58/58, compact
58/58, SHA-256 41/41. Nothing has been run on real hardware. `sha2.a` is
link-checked but is not itself executed by a test PRG. The absence of
data-dependent timing rests on source review plus a sampling check.
