# c64-sha2

SHA-384 and SHA-512 (FIPS 180-4) for the Commodore 64, in 6502 assembly
(ca65/ld65). This is a c64-lib-contract adopter (SPEC v1.3.0) with library
shortname `sha2`.

Phase 1a ships the SHA-512 family in two profiles that share one ABI:

| Profile | Archive | Built with | For |
|---|---|---|---|
| fast (default) | `build/lib/sha2.a`, `build/lib/sha2-sha512.a` | | throughput: unrolled rounds, 3 KB of page-aligned rotate LUTs |
| compact | `build/lib/sha2-sha512-compact.a` | `-D SHA2_COMPACT` | resident size: rolled rounds, no LUTs, 16-word rolling schedule |

`sha2.a` is "everything": today it holds exactly what `sha2-sha512.a`
holds. It will also carry SHA-256 when `src/sha256.s` / `make lib-sha256`
land.

## Build

```sh
make                      # all archives + both test PRGs
make lib                  # build/lib/sha2.a (+ shipped cfg)
make lib-sha512           # build/lib/sha2-sha512.a
make lib-sha512-compact   # build/lib/sha2-sha512-compact.a
make check-footprint      # measure each archive, check its §5/§8.4 manifest
```

Consumers link one archive with their own config. Start from
`build/lib/sha2-example.cfg` and keep its annotated `LIB_SHA2_*` lines. API
and integration details are in [API.md](API.md).

## Size and speed

Sizes were measured from built objects. `tools/measure_footprint.py` links
each archive against `test/footprint_stub.s`, which imports the whole public
surface, using the shipped example cfg, and reads the ld65 map. Cycles were
measured by `tools/bench_sha512.py` under VICE x64sc (NTSC, 1 MHz). That tool
uses the CIA2 timer A+B chained as a 32-bit cycle counter, with IRQs masked
and the display off (no badline DMA), and subtracts a measured call overhead
of 22 cycles. Every timed run's digest was checked against `hashlib`, and
every length was timed on two different random messages with identical
results.

| | fast | compact | c64-nist-curves `sha384.s` (reference) |
|---|---:|---:|---:|
| code | 5,046 B | 787 B | 5,225 B |
| rodata (IVs, K) | 768 B | 780 B | 704 B |
| page-aligned tables | 3,072 B | 0 | 3,072 B |
| **resident (code+rodata+tables)** | **8,886 B** | **1,567 B** | 9,001 B |
| BSS (state, digest) | 1,058 B | 360 B | 1,041 B |
| zero page | 8 B | 6 B | 8 B |
| **cycles per 128-byte block** (steady state) | **484,441** | **1,441,097** | ~517,000 |
| empty message (init + 1 block + final) | 481,466 | 1,438,122 | |
| 1,536-byte message end to end | 6,296,720 (6.2 s) | 18,733,248 (18.3 s) | |
| declared `LIB_SHA2_RESIDENT_BYTES` | 8,960 | 1,792 | |

* Per-block cost = (cycles for 4096 B − cycles for 1024 B) / 24 blocks, for
  SHA-512. SHA-384 is identical per block. Its end-to-end figures are 346
  cycles lower for fast and 301 lower for compact, a difference that comes
  from the shorter digest copy.
* The compact profile is 5.7× smaller resident (5.2× counting BSS: 9,944 B vs 1,927 B) and about
  3.0× slower.
* rodata: both profiles carry both IVs (2 × 64 B). Compact adds a 12-byte
  sigma descriptor table.
* **The reference column was not co-measured.** Its sizes and the ~517
  kcy/block figure come from the c64-nist-curves documentation, and that
  measurement method differs from this one. Treat the fast-vs-nist cycle
  difference (~6%) as indicative only. The structural changes that plausibly
  account for it are listed in the `src/sha512.s` header: the bit counter
  moved from per-byte to per-update, and `bit_rotr1` became branch-free.

## Timing behaviour

No branch in either profile depends on message bytes or hash state. Branches
depend only on lengths and round indices. The fast profile's rotate LUTs
are indexed by data, so each of them is asserted page-aligned at link
(`lderror`): an aligned `abs,x` read costs the same for every index. The
bench checks the consequence and finds equal cycle counts for different data
at the same length. A cycle count is still a function of the message
*length*, as for any SHA-2.

## Tests

The tests need Python ≥ 3.10 with `c64-test-harness`. They use VICE through
the harness's `ViceInstanceManager` and must not launch VICE directly.

```sh
PY=python3   # any Python >= 3.10 with c64-test-harness installed
$PY tools/test_sha512.py --profile fast      # or --profile compact; --seed N to reproduce
$PY tools/bench_sha512.py --profile fast     # oracle-gated cycle counts
make test HARNESS_PYTHON=$PY                 # both profiles (C64_SKIP_BUILD=1)
```

The oracle is `hashlib`. The FIPS 180-4 example digests are checked against
`hashlib` when the suite starts. Coverage per algorithm and profile is 28
cases:

* the empty message, `abc`, and the two-block 112-byte FIPS example;
* random data at the boundary lengths {0, 1, 55, 56, 57, 63, 64, 111, 112,
  113, 127, 128, 129, 200, 255, 256};
* multi-block {1023, 1024, 1025, 4096, 8200}, where 8200 B is the only case
  whose bit length carries into byte 2 of the length counter;
* three random-split chained messages, including zero-length updates;
* `final` called directly after `init`.

Random data is unseeded (`secrets`) unless `--seed` is given, and the seed is
always printed. After each `update` the suite also checks that `sha2_len`
is 0 and that `sha2_src` advanced by exactly the length.

The red/green record for phase 1a (mutations and verbatim failure text) is
[docs/redgreen-phase1a.md](docs/redgreen-phase1a.md).

## License

See [LICENSE](LICENSE).
