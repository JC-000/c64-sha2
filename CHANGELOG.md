# Changelog

This project follows semver. While MAJOR is 0, a MINOR bump may break the
exported surface (c64-lib-contract §7). `LIB_SHA2_ABI_VERSION` moves
whenever an entry point's behaviour or the exported surface changes.

## [Unreleased]

### Added

- **Tests: experimental `--target ultimate`.** `tools/test_sha256.py` and
  `tools/test_sha512.py` can run the unmodified test PRG on a C64 Ultimate
  through the harness (`tools/sha2_hw.py`), and take `--groups` to run a
  subset. On hardware, all three suites passed on one device at stock 1 MHz,
  and a deliberately broken build failed; see README, "On a C64 Ultimate".
  `make check-hw-offline` tests the start-up path against a fake device.
  No library code changed.

## [0.2.0] - 2026-12-08

### Added

- **SHA-256: save and restore a stream in progress (issue #1).** Two new
  exports, `sha256_ctx` and `SHA256_CTX_SIZE` (105, an absolute equate). The
  stream state (chaining value, bit counter, buffered-byte count and
  `sha256_block`) is now one contiguous block; copying `SHA256_CTX_SIZE` bytes
  out of `sha256_ctx` between calls, and back in later, saves and restores
  the stream. That gives the digest of the data so far followed by more
  updates, and an HMAC run between two updates, with no new code: resident
  bytes and cycles are unchanged (code 912 B, 325,824 cycles per
  `sha256_compress`, 329,046 per block via update, before and after). The
  cycle figures were measured in the test PRG's link, where the workspace
  window sits inside one page. The window grew from 104 to 145 B, so a
  consumer link that places it across a page boundary pays different
  (data-independent) page-crossing cycles; that was not measured. The
  field order inside is private. The saved copy is message-derived state and
  the caller must clear it. API.md §2.1; `tools/test_sha256.py` group `ctx`;
  red/green record in `docs/redgreen-issue1-ctx.md`.
  Moving the block changed the address of `sha256_block` and the layout of
  the library's BSS (size unchanged, 183 B); no exported name was removed or
  renamed. `LIB_SHA2_ABI_VERSION` moves 1 to 2: the exported surface gained
  two names, and this changelog's header says the counter moves whenever the
  surface changes (`docs/redgreen-issue1-ctx.md` section 7 has the history).
- SHA-384/512 have no equivalent.

### Documentation

- API.md §6: c64-nist-curves v0.17.0 no longer exports `sha384_*`, so the
  silent name collision is limited to its v0.16.0 and earlier. Says how to link
  the two from v0.17.0 on, and to remove the old `nistcurves-p384-sha384.a`.

## [0.1.1] - 2026-12-08

Build and documentation fixes. The library code and ABI are unchanged.

### Changed
- The `sha2_` zero-page prefix is registered to this library in
  c64-lib-contract v1.3.1 (§2). API.md §6 no longer lists it as missing.

### Fixed
- **A changed `CONTRACT_DEFINES` / `CONTRACT_ZP_DEFINES` could be ignored
  silently.** With GNU Make 3.81, the version macOS ships, an override given
  in the same second as the previous build was dropped: the build succeeded
  with the old zero-page addresses, and repeating the command did not help.
  v0.1.0 is affected; the workaround is `make clean` after changing either
  variable. A change now forces every output to be rebuilt whatever the file
  times say, and `make check-flags` tests it. `make -q` now also reports up to
  date correctly. Red/green: `docs/redgreen-check-flags.md`.
- API.md §6 said that linking this library beside c64-nist-curves' SHA-384
  fails with duplicate-symbol errors. It usually links silently, and the
  first archive on the command line supplies `sha384_*`. The section now says
  so and names the nist-curves archives that are safe. Documentation only.

## [0.1.0] - 2026-12-08

First release: SHA-256, SHA-384 and SHA-512. `LIB_SHA2_ABI_VERSION` is 1. The
"Fixed" sections below record defects found by review before this release; no
tagged version ever had them.

### Added (phase 1a)
- SHA-384 and SHA-512 (FIPS 180-4 §6.4/§6.5), streaming:
  `sha384_init` / `sha512_init`, `sha384_update` = `sha512_update`,
  `sha384_final` / `sha512_final`, shared 64-byte `sha384_digest` =
  `sha512_digest`, input in ZP `sha2_src` / `sha2_len`.
- Two profiles with the same ABI. **fast** (default) is ported from
  c64-nist-curves `sha384.s` and runs at 484,448 cycles per block, 8,888 B
  resident. **compact** (`make lib-sha512-compact`) has no LUTs and rolled rounds,
  and runs at 1,441,178 cycles per block, 1,569 B resident. Measured figures
  are in README.md.
- Changes from the nist-curves port: the bit counter is advanced once per
  update call instead of once per byte, and `bit_rotr1` is branch-free. The
  round index moved out of the code segment.
- c64-lib-contract v1.3.0 scaffolding:
  - §1 prefixed version equates (0.1.0, ABI 1);
  - §2 `.ifndef`-guarded `sha2_*` ZP slots with range and overlap asserts;
  - §4 `LIB_SHA2_SHA512_*` segments and the annotated
    `cfg/sha2-example.cfg`;
  - §5 per-archive manifests (RESIDENT measured, rounded up to 256);
  - §6 `make lib`, `lib-sha512` and `lib-sha512-compact`, with
    `CONTRACT_DEFINES` / `CONTRACT_ZP_DEFINES` forwarding;
  - §8.4 precalc enumeration (`sha384_k`, plus `sha384_rotr_lut` in fast).
- Tests (`tools/test_sha512.py`, both profiles, hashlib oracle), cycle bench
  (`tools/bench_sha512.py`, CIA-timed, oracle- and data-independence-gated),
  and `make check-footprint` (`tools/measure_footprint.py`).

### Added (phase 1b)
- SHA-256 (FIPS 180-4 §6.2), streaming: `sha256_init`, `sha256_update` (ZP
  `sha2_src` / `sha2_len`, any length), `sha256_final` (32-byte BE
  `sha256_digest`).
- `sha256_compress`, the block-level entry for HMAC. It absorbs the 64 bytes
  in `sha256_block` as if they had been passed to update, counting them in
  the length. If a partial block is buffered it refuses with C=1. Contract in
  API.md §2.
- Written to replace c64-https's `sha256.s` (edaab56), and co-measured
  against it by `tools/bench_https_sha256.py`:
  - resident 1,212 B vs 1,609 B;
  - BSS 183 B vs 430 B, plus that API's 257 B input buffer;
  - ZP 4 B vs 9 B;
  - 325,824 vs ~323,342 cycles per block (+0.8%);
  - data-independent timing, where the original has a 266-cycle
    data-dependent spread.
- The IV and K are derived by `tools/gen_sha256_consts.py` (exact integer
  roots) into `src/sha256_consts.inc`, which `make check-consts` verifies.
  They were also cross-checked against c64-https's table (72 words, no
  mismatch).
- New `sha2-sha256.a` (`make lib-sha256`, 4 B ZP, RESIDENT 1,280), and
  `sha2.a` gains SHA-256 (RESIDENT 10,240, still 8 B ZP).
  - The §8.4 row `sha256_k` (256 B) is enumerated.
  - The segments are `LIB_SHA2_SHA256_{CODE,RODATA,BSS}`.
- `tools/test_sha256.py` (41 cases, including `compress` against a host
  compression oracle and HMAC against `hmac.new`) and
  `tools/bench_sha256.py`.

### Changed (phase 1b)
- `sha2_kptr` is claimed only by archives that contain SHA-512, and
  `sha2_wptr` only by the fast SHA-512 ones.
- In `cfg/sha2-example.cfg` (and the test cfg), every `LIB_SHA2_*` segment
  is `optional = yes`, so one cfg links any archive.
- `make check-footprint` checks the following per algorithm:
  - an exact exported surface for each algorithm member;
  - that each precalc row is present exactly when its algorithm is;
  - the ZP claim of each archive.

### Fixed (phase 1a review)
Red/green records: `docs/redgreen-1a-review-fixes.md`.
- **ZP defaults moved from `$50-$57` to `$80-$87`.** `$50-$57` sat inside
  the `$40-$7F` claims of c64-https, c64-wireguard, c64-x25519 and
  c64-ChaCha20-Poly1305. A sibling census left only BASIC's `$80-$8F` free.
  `make check-footprint` now checks the defaults against that census and
  against the example cfg's consumer ZP area. The example cfg's area,
  formerly `$58-$FF`, is now `$02-$7F`.
- **`SHA2_COMPACT` is a make-target property.** As a consumer define it used
  to ship the fast code with the compact ZP set and manifest. It is now a
  build error.
- **Checks honour `BUILD_DIR`.** The test, bench and footprint tools take
  `--build-dir`, and the Makefile passes it. Before, they examined `./build`
  whatever was built.
- **§8.4 rows are measured.** The K tables' SIZE is taken from the built link
  (end label minus start label), and REGION and SHARED are checked too.
  Before, SIZE was compared with a literal 640.
- **Data-independence gate.** It now times every non-zero length on five
  messages (all-zero, all-`$FF`, `$55`/`$AA`, two random), and L=0 makes no
  claim. It is documented as a sampling gate, not a proof.
- **`make check-footprint` depends on the shipped cfg**, so a `cfg/` edit is
  measured rather than the stale copy in `build/lib`.
- **Decimal mode:** updates, finals and `sha256_compress` now start with
  `CLD` (+2 B per SHA-512 archive, +3 B SHA-256). This is a behaviour change:
  a D=1 caller used to get wrong digests.
- Documented: the per-update fixed cost (SHA-384/512 3,885 cycles, SHA-256
  334), that a final twice is undefined, that `sha2_src` wraps, and that
  `make -q` never reports up to date.

### Fixed (final review)
Red/green records: `docs/redgreen-final-review.md`.
- **The Makefile refuses any `SHA2_*` name in `CONTRACT_DEFINES` /
  `CONTRACT_ZP_DEFINES`.** Before this,
  `make lib-sha256 CONTRACT_DEFINES='-D SHA2_WITH_SHA512=1'` shipped
  `sha2-sha256.a` with the SHA-512 ZP slots, the SHA-512 manifest and the
  sha384 precalc rows. The `SHA2_COMPACT` guard had covered one name only.
- **`make check-footprint` checks the ZP claim against the code.** It now
  requires `zp_config`'s slots to equal the union of the members' zeropage
  imports. Before, it compared the manifest with `zp_config`, and both come
  from the same switches, so an over-claim in both passed.
- **`make check-footprint` takes its population from the Makefile**
  (new `make print-variants`). It fails on an archive in the lib dir that
  no variant builds. Before, the four archives were hard-coded, so a fifth
  variant or a stray `.a` went unchecked.
- Documented: returning to BASIC after a hash breaks BASIC, because the
  hash leaves a `BRK` in CHRGET at `$82`. The remedy is to save and restore
  `$80-$87`, or recopy them from ROM `$E3AF-$E3B6`; both were verified in
  VICE. Also documented: the example cfg's ZP area assumes a single-library
  program, and a final does not reset the block count, so a compress after
  a final is undefined.
