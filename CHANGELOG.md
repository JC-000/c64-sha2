# Changelog

This project follows semver. While MAJOR is 0, a MINOR bump may break the
exported surface (c64-lib-contract §7). `LIB_SHA2_ABI_VERSION` moves
whenever an entry point's behaviour or the exported surface changes.

## [Unreleased]

### Added (phase 1a)
- SHA-384 and SHA-512 (FIPS 180-4 §6.4/§6.5), streaming:
  `sha384_init` / `sha512_init`, `sha384_update` = `sha512_update`,
  `sha384_final` / `sha512_final`, shared 64-byte `sha384_digest` =
  `sha512_digest`, input in ZP `sha2_src` / `sha2_len`.
- Two profiles with the same ABI. **fast** (default) is ported from
  c64-nist-curves `sha384.s` and runs at 484,441 cycles per block, 8,886 B
  resident. **compact** (`-D SHA2_COMPACT`) has no LUTs and rolled rounds,
  and runs at 1,441,097 cycles per block, 1,567 B resident. Measured figures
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
