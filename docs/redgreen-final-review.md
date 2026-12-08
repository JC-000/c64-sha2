# Red/green record: final review of 5dfb990

Each fix was shown red first, then green. Every mutation was copied aside
before it was made, restored with `cp` and checked with `cmp`. The throwaway
builds used their own `BUILD_DIR`s under `build/`.

## 1. `SHA2_*` switches through `CONTRACT_DEFINES` (MED)

**Red, scenario A.** `make lib-sha256 BUILD_DIR=build/fr1 CONTRACT_DEFINES='-D SHA2_WITH_SHA512=1'`
exited 0. The archive it shipped, `sha2-sha256.a`, contained these objects:

- `lib_manifest.o`: `LIB_SHA2_RESIDENT_BYTES` = 10240 and
  `LIB_SHA2_ZP_USAGE_BYTES` = 8. The correct values for sha256 are 1280
  and 4.
- `zp_config.o`: exported `sha2_src` $80, `sha2_len` $82, `sha2_kptr` $84
  and `sha2_wptr` $86.
- `precalc_manifest.o`: the `sha384_k` (640) and `sha384_rotr_lut` (3072)
  rows beside `sha256_k`.

**Red, scenario B.** `make lib-sha512-compact BUILD_DIR=build/fr2 CONTRACT_DEFINES='-D SHA2_WITH_SHA256=1'`
exited 0. In `sha2-sha512-compact.a`, `lib_manifest.o` had RESIDENT 10240
and ZP 8, while `zp_config.o` exported only three slots (6 B).

**Fix.** The Makefile refuses any `SHA2_*` name in either variable. The
check strips `-D`, splits on `=`, and filters `SHA2_%`, so it covers all of
these spellings: `-D NAME`, `-DNAME`, `-D NAME=v` and `--asm-define NAME=v`.
It closes the class by prefix, so a future `SHA2_*` switch is covered
without edits. Lowercase `sha2_*` slot names pass.

**Green.** Both scenarios, in fresh build dirs (`build/fr1h`, `build/fr2h`),
exit 2 before building:

```
Makefile:53: *** CONTRACT_DEFINES/CONTRACT_ZP_DEFINES must not set the library's own switches (SHA2_WITH_SHA512): the variant is chosen by the target (make lib, lib-sha512, lib-sha512-compact, lib-sha256).  Stop.
Makefile:53: *** CONTRACT_DEFINES/CONTRACT_ZP_DEFINES must not set the library's own switches (SHA2_WITH_SHA256): the variant is chosen by the target (make lib, lib-sha512, lib-sha512-compact, lib-sha256).  Stop.
```

Another spelling, and the ZP route, failed the same way:
`CONTRACT_ZP_DEFINES='-DSHA2_COMPACT_TARGET -D sha2_src=0x02' CONTRACT_DEFINES='--asm-define SHA2_COMPACT=1'`
was refused with `(SHA2_COMPACT SHA2_COMPACT_TARGET)`.

**Positive control.**
`make lib-sha256 BUILD_DIR=build/fr4h CONTRACT_ZP_DEFINES='-D sha2_src=0x02 -D sha2_len=0x04' CONTRACT_DEFINES='-D LIB_NO_BARE_EXPORTS=1'`
built. `od65` shows that its `zp_config.o` exports `sha2_src` = 2 and
`sha2_len` = 4.

**Limit, by design.** Overriding `VDEFS_*` or `ASFLAGS` on the make command
line, or calling `ca65` directly, bypasses the check. This is documented in
API.md §3.

## 2. Returning to BASIC after a hash (LOW-MED, docs)

Measured in VICE with `scratch/verify_chrget.py` (not committed). Each case
booted a fresh instance of the sha256 test PRG.

- **ROM source.** At boot, RAM `$73-$8F` equals ROM `$E3A2-$E3BE`, except
  `$7A/$7B` (TXTPTR, which changes at runtime). So `$80-$87` comes from
  `$E3AF-$E3B6` = `c9 20 f0 ef 38 e9 30 38`.
- **After `sha256("abc")`.** `$80-$87` = `49 0d 00 00 38 e9 30 38`, so `$82`,
  CHRGET's `BEQ` opcode, is `$00` (`BRK`).

Each case then jumped through `($A002)` (BASIC warm start) and typed
`?7*6`:

| case | " 42" printed | screen afterwards |
|---|---|---|
| no remedy | no | cleared, only `READY.` (BRK, then screen reset, then warm start) |
| recopy `$E3AF-$E3B6` → `$80-$87` | yes | ` 42` |
| save `$80-$87` before, restore after | yes | ` 42` |

The reviewer said it "loops until reset". What was observed is different:
the statement aborted, the screen cleared, and BASIC returned to `READY.`
It was not an endless loop. Only `?7*6` was run. The wider claim, that
every character below `:` (including the zero that ends each line) reaches
the `BRK`, is read from CHRGET's code, not measured; the docs say so.

**Slip in my own instrument.** The first version of the script reported "42
seen" in the no-remedy case. `wait_for_text` returns `None` on timeout and
does not raise, and the script had not checked the return value. A screen
dump showed only `READY.`. I fixed the check and re-ran all three cases;
the table above is from the re-run.

**Docs updated:** `src/zp_config.s`, API.md §0 and §3 (with the remedy
code) and §6, README, `cfg/sha2-example.cfg`.

## 3. ZP leg was a self-comparison (LOW)

**Red.** The mutation added `sha2_kptr = $84` / `.exportzp sha2_kptr` to
`zp_config.s` for any build without `SHA2_WITH_SHA512`, and set the sha256
manifest's `LIB_SHA2_ZP_USAGE_BYTES` to 6.
`make check-footprint BUILD_DIR=build/zpover2` printed:

```
sha2-sha256.a               912    300      0    183     1212     1280   6
OK: 4 archives checked, ZP census clear
```

`od65` confirmed that the archive's `zp_config.o` exported three slots.

(A first attempt was a no-op: both Edit calls were rejected, so that run
built the unmutated tree. It was discarded.)

**Fix.** `measure_footprint.py` reads every non-`zp_config` member's
imports with `od65 --dump-imports`. It requires `zp_config`'s zeropage
exports to equal the union of those members' zeropage imports, and fails
when that union is empty.

**Green (tool red on the mutant).**

```
FOOTPRINT CHECK FAILURES:
  sha2-sha256.a: zp_config slots ['sha2_kptr', 'sha2_len', 'sha2_src'] != slots the members import ['sha2_len', 'sha2_src']
```

Only this leg fired. The sources were restored, and `cmp` matched.

## 4. Hard-coded archive population (LOW)

**Red, stray archive.** `build/lib/sha2.a` was copied to
`build/lib/sha2-stray.a`. The old tool printed
`OK: 4 archives checked, ZP census clear`.

**Red, fifth variant.** The mutation added a variant `sha256x` to the
Makefile (SHA-512 switches, SHA-256 member). `make check-footprint
BUILD_DIR=build/v5` built `sha2-sha256x.a` and printed
`OK: 4 archives checked, ZP census clear`.

**Fix.** A new `make print-variants` target prints one line per variant:
the archive file and its members. The tool takes its population from that
output and derives each archive's algorithms from its members, using
`ALG_OF_MEMBER`. It fails in four cases:

- an unknown member name;
- a variant with no algorithm member;
- an archive whose actual members differ from the Makefile's list;
- any `.a` in the lib dir that no variant builds.

**Green (tool red on both mutants).**

```
FOOTPRINT CHECK FAILURES:
  sha2-stray.a: in /…/build/lib but no Makefile variant builds it
```

```
sha2-sha256x.a              912    300      0    183     1212    10240   8
FOOTPRINT CHECK FAILURES:
  sha2-sha256x.a: RESIDENT_BYTES 10240 vs measured 1212 (want the next multiple of 256 at or above it: 1280)
  sha2-sha256x.a: zp_config slots ['sha2_kptr', 'sha2_len', 'sha2_src', 'sha2_wptr'] != slots the members import ['sha2_len', 'sha2_src']
  sha2-sha256x.a: precalc row sha384_k exported but sha512 is not shipped
  sha2-sha256x.a: sha384_rotr_lut row exported but archive ships no TABLES
```

The stray archive was removed, and the Makefile restored (`cmp` matched).

## 5. Single-library example cfg (INFO)

The example cfg and API.md §6 now say that the `$02-$7F` consumer ZP area
assumes a single-library program, and that a multi-library program such as
c64-https must carve its ZP area around every library's slots.

## F5. Compress after final (doc only)

API.md §0 now says that a final does not reset the block count. The code
bears this out: `sha256_final` reads `blen` and never writes it. A
`sha256_compress` or update after a final, without an init first, is
undefined.

## Full gates

All were run after every fix and restore, on a clean tree:

| gate | result |
|---|---|
| `make clean`, then `make` | built: four archives, three test PRGs |
| `make check-consts` | `OK: … sha256_consts.inc matches the derivation` |
| `make check-footprint` | `OK: 4 archives checked, ZP census clear` |
| `make test HARNESS_PYTHON=<harness venv python>` | fast 58/58 (seed 14841619961379056195), compact 58/58 (seed 9591255979266645749), sha256 41/41 (seed 13347258235619543039) |
