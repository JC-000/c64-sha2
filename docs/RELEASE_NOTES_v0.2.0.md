# c64-sha2 v0.2.0

Adds a way to save and restore a SHA-256 stream in progress. SHA-384/512 are
unchanged. `LIB_SHA2_ABI_VERSION` moves from 1 to 2.

## New

- **`sha256_ctx` and `SHA256_CTX_SIZE`** (105, an absolute equate). The
  SHA-256 stream state (chaining value, bit counter, buffered-byte count and
  the block buffer) is now one contiguous block. Copy `SHA256_CTX_SIZE` bytes
  out of `sha256_ctx` between calls, and copy them back later, to save and
  restore the stream. The field order inside is private; treat the block as
  opaque and copy it whole. API.md §2.1 has the contract, the copy loops and
  two recipes:
  - **digest so far:** save, `sha256_final`, copy the digest out, restore, and
    keep calling `sha256_update`. The restore stands in for the init that
    would otherwise follow the final (a TLS transcript hash needs this);
  - **HMAC between two updates of a stream:** save, run the whole HMAC
    (`sha256_compress` for the key blocks), restore.
- The saved copy is message-derived secret material. Clear it when done. A
  copy is valid only for the library build that produced it.

## What changed for existing consumers

- **Raise your ABI assert from 1 to 2:**
  `.assert LIB_SHA2_ABI_VERSION = 2, lderror, ...`. The exported surface
  gained two names, and the counter moves whenever it does.
- `sha256_block` keeps its name and its meaning, but its address moved, and
  the SHA-256 BSS layout changed (size unchanged, 183 B). Link it by name;
  do not hard-code its address.
- No entry point's behaviour changed, and no name was removed or renamed.
- SHA-384/512 have no equivalent and are unchanged.

## Cost

No new code. SHA-256 code is 912 B and resident is 1,212 B, as before.
Cycles are identical in the test link: 325,824 per `sha256_compress`, and
329,046 per block through update. One caveat: those figures were measured
where the workspace window sits inside one page. The window grew from 104 to
145 B, so a link that places it across a page boundary pays different,
data-independent, page-crossing cycles. That was not measured.

## Documentation

- API.md §0 and §2: after a final, the stream is defined again by an init or
  by restoring a copy saved before that final.
- API.md §6: c64-nist-curves v0.17.0 no longer exports `sha384_*`, so the
  silent name collision is limited to its v0.16.0 and earlier.

Tested under VICE only; nothing has been run on real hardware.
