# Issue #1 red/green record (SHA-256 `sha256_ctx`)

Issue #1 asks for a supported way to save and restore a SHA-256 stream in
progress. The change lays the stream state out as one block and exports its
base and size (`sha256_ctx`, `SHA256_CTX_SIZE` = 105). No code was added.

The runs used VICE (x64sc) through c64-test-harness `ViceInstanceManager`, a
Python 3.15 venv with the harness, and `hashlib` / `hmac` as oracles, all with
`--seed 42`. Every mutated `src/` file was copied to `scratch/issue1/` first
and restored with `cp`; `cmp` against the copy showed no difference after
each restore, and no `git checkout` was used. The assert-only mutations (N1
to N12) were made on a scratch copy and assembled with `ca65` directly, so
`src/` was not touched for them.

## 1. What the change does and what depended on the old placement

Before: `sha256_block` was an equate, `ws + 32`, inside the 104-byte
workspace `ws` (V at +0, the block at +32 so that it doubles as the schedule
W, R at +96, S at +100). `sha256_h`, `total_bits` and `blen` followed it in
BSS, then the scratch bytes and `sha256_digest`.

| Symbol | Before | After |
|---|---|---|
| `ws` | `$114D` | `$114D` |
| `sha256_block` | `$116D` (`ws`+32) | `$119E` (`ws`+81) |
| `sha256_ctx` = `sha256_h` | (`sha256_h` `$11B5`) | `$1175` |
| `total_bits` / `blen` | `$11D5` / `$11DD` | `$1195` / `$119D` |
| `sha256_digest` | `$11E4` | `$11E4` |
| `SHA256_CTX_SIZE` | none | `$69` = 105 |
| BSS of `sha2-sha256.a` | 183 B | 183 B |

What depended on the old placement, and what was done:

* **The code.** Every word a round touches is addressed as `ws` plus an 8-bit
  offset, so V, R, S and W must all be within 256 bytes of `ws`. `voff`
  returns a bare 0..31 (it never adds a V offset), so V has to sit at `ws`+0,
  and W is the block buffer. With the issue's field order (`h | total_bits |
  blen | block`) the block cannot also sit 32 bytes into a window that starts
  with V. The window now starts at the V/R/S scratch (40 B) and runs through
  the ctx: `W_OFF` went from 32 to 81, `R_OFF`/`S_OFF` from 96/100 to 32/36.
  `woff` adds `W_OFF` as an immediate and every other use is symbolic, so no
  instruction was edited, and the archive's code size is unchanged (912 B).
  The first draft of the asserts also had a second size assert (`= 32 + 8 + 1
  + 64`); it could never fire without the `= 105` one, so it was dropped.
* **Segment, alignment, cfg.** Nothing. `LIB_SHA2_SHA256_BSS` is "any; zero-init
  not required" (API.md §4), has no `align`, and the shipped and test cfgs
  place it with no address constraint. No tool hard-codes an address or an
  offset.
* **Tools and tests.** They use names only: `sha2_vice.py` (`compress256`
  writes `sha256_block`; `read_h256` / `write_h256` use `sha256_h`),
  `bench_sha256.py`, the `misuse` case (`total_bits`), `test_main.s` and
  `footprint_stub.s` (import `sha256_block`), and `measure_footprint.py`
  (`SURFACE`). All still resolve. `tools/bench_https_sha256.py` mentions a
  `sha256_block` that belongs to the c64-https library it compares against.
* **Surface check.** `measure_footprint.py`'s `SURFACE["sha256"]` must list
  the two new names or `make check-footprint` fails (section 5).

## 2. Red before green

### R1: the new tests against the unchanged source

`tools/test_sha256.py` group `ctx` (35 cases) and the label requirements in
`tools/sha2_vice.py` were added first.

```
FATAL: labels missing from build/labels-sha256.txt: sha256_ctx, SHA256_CTX_SIZE
```

Red for the right reason: the surface does not exist. It does not exercise
the test logic, so R2 does.

### R2: the two names exported, nothing moved

`sha256_ctx = sha256_h`, `SHA256_CTX_SIZE = 105`, both exported, with the
layout untouched. 80 bytes of padding after `sha256_digest` kept the 105-byte
copy inside the segment (without it every case fails on "ctx block lies outside
LIB_SHA2_SHA256_BSS", a mundane red; that run was `2/35`).

```
Profile sha256: 48/76 passed, 28 failed (seed 42)
[sha256] ctx           7/35 passed
  FAIL ctx layout: sha256_block $116D-$11AC outside ctx $11B5-$121D; gap of 8 B between sha256_block and sha256_h; ctx block does not start/end on a field
  FAIL ctx digest-so-far prefix=1 (blen=1): digest so far
    expected c19a797fa1fd590cd2e5b42d1cf5f246e29b91684e2f87404b81dc345c7a56a0
    got      6922e93e3827642ce4b883c756b31abf80036649d3614bf5fcb3adda43b8ea32
  FAIL ctx interleave prefix=55: (unrelated hash 100 B)
  FAIL ctx hmac-interleave prefix=55 data=55: transcript after the HMAC
```

Red for the right reason: digest mismatches and the layout case. The 7 passes
are the cases that never need the block: buffered-byte count 0 (nothing in the
block), and the two `sha256_compress` refusal cases. Profile: `sha256`
(`sha2-sha256.a`).

## 3. Green

| Source | Seed | Result |
|---|---|---|
| final | 42 | `Profile sha256: 76/76 passed, 0 failed`; `ctx 35/35` |
| final, `make test` (all three profiles) | see section 6 | see section 6 |

## 4. Mutations (profile `sha256`, seed 42)

Each of M1 to M4 was run twice. (a) is the mutated source as is: a layout
`.assert` fires at assembly time and nothing is built. (b) is the same
mutation with the asserts it tripped commented out, to see whether the
*tests* catch it without them. The asserts are the first line of defence, so
(b) is what shows the test suite is not leaning on them.

### M1: `SHA256_CTX_SIZE` one short (`... - 1`)

* (a) `src/sha256.s(667): Error: SHA256_CTX_SIZE must cover exactly h,
  total_bits, blen, block` and `(668): Error: SHA256_CTX_SIZE is published as
  105` (that was the two-assert wording; section 4a merged them).
* (b) `Profile sha256: 75/76 passed, 1 failed`:
  ```
  FAIL ctx layout: SHA256_CTX_SIZE=104, fields total 105; sha256_block $119E-$11DD outside ctx $1175-$11DC; ctx block does not start/end on a field
  ```
* **Finding (a surviving mutation, at the functional level).** Every
  save/restore case passes with a size of 104. The last byte of the block,
  `sha256_block[63]`, is never live between calls: a buffered count is at most
  63, so `[0..62]` is the most `update` can have left, and `final` and
  `compress` overwrite the rest. A copy that stops one byte short restores
  every byte that can matter. Only the `ctx layout` case (extent from link
  addresses against the equate) and the assert catch it. The size is
  published as 105 anyway, because the block is a whole contiguous run and a
  consumer has no reason to know about a dead byte; this is recorded so
  nobody reads the functional cases as proof of the size.

### M2: `blen` moved out of the block, size kept at 105

A 1-byte filler takes `blen`'s place in the block; `blen` is defined after
`sha256_digest`.

* (a) `Error: ctx block: blen must follow total_bits` and `Error: ctx block:
  sha256_block must follow blen`.
* (b) `Profile sha256: 41/76 passed, 35 failed`; `ctx 0/35`. The layout case
  names it (`blen $1204-$1204 outside ctx $1175-$11DD`), and every other case
  fails on a digest, including `prefix=0` at the first `final`: the poisoning
  of the bytes outside the block between the save and the `final` destroys a
  live `blen`. That is the "dead between calls" check doing its job.

### M3: `total_bits` moved out, size kept at 105

* (a) `Error: ctx block: total_bits must follow sha256_h` and `Error: ctx
  block: blen must follow total_bits`.
* (b) `Profile sha256: 42/76 passed, 34 failed`; `ctx 1/35`. The layout case
  names it (`total_bits $1204-$120B outside ctx`); digest mismatches on every
  case but refusal (a), which does not read the counter.

### M4: `sha256_block` moved out, size kept at 105

The block sits between the scratch and the ctx (`W_OFF` = 40) and 64 bytes of
filler take its place in the ctx.

* (a) `Error: ctx must follow the V/R/S scratch directly`, `Error: ctx block:
  sha256_block must follow blen`, `Error: ctx block must end with
  sha256_block`.
* (b) `Profile sha256: 48/76 passed, 28 failed`; `ctx 7/35`, with exactly the
  digests of R2 (the same failure: the block is not saved). The layout case:
  `sha256_block $1175-$11B4 outside ctx $11B5-$121D`. The 7 passes are the
  cases with nothing buffered and the refusal cases, as in R2.

## 4a. The new asserts, one mutation each (no VICE)

Each fires from the mutation aimed at it; N0 is the control. Messages as
printed by ca65 (`error`-class asserts, so `make lib*` fails by itself). A
mutation that adds a byte to the block also changes its size, so the 105
assert fires beside it; that is listed, not hidden.

| # | Mutation | Fired |
|---|---|---|
| N0 | none (control) | nothing, exit 0 |
| N1 | scratch grown to 160 B (`R_OFF` 152, `S_OFF` 156, `SCR_SIZE` 160) | only `SHA-256 workspace window must fit an 8-bit index` |
| N2 | `SCR_SIZE` 44 | only `workspace layout changed: recheck offsets` |
| N3 | `R_OFF` 31 | only `add_bits uses R:S as one 8-byte addend` (pre-existing assert, re-tested because its operands changed) |
| N4 | 1 byte after `ws`, `W_OFF` +1 | only `ctx must follow the V/R/S scratch directly` |
| N5 | 1 byte before `sha256_h` | `ctx block: sha256_h must open the block`, and the 105 assert |
| N6 | 1 byte between `sha256_h` and `total_bits` | `ctx block: total_bits must follow sha256_h`, and the 105 assert |
| N7 | 1 byte between `total_bits` and `blen` | `ctx block: blen must follow total_bits`, and the 105 assert |
| N8 | 1 byte between `blen` and the block | `ctx block: sha256_block must follow blen`, and the 105 assert |
| N9 | 1 byte after the block | `ctx block must end with sha256_block`, the 105 assert, and `W_OFF must address ...` (the N4 `W_OFF` was still in the copy) |
| N10 | `SHA256_CTX_SIZE = ... - 1` | only `SHA256_CTX_SIZE is published as 105 = h 32 + total_bits 8 + blen 1 + block 64` |
| N12 | `W_OFF` off by one | only `W_OFF must address sha256_block inside the workspace window` |

**What this run changed in the source.** The first draft wrote the layout
asserts as `blen = total_bits + 8`. ca65 cannot fold that form, so it deferred
it to ld65: on the M2 run the failure came from `ld65: Error:
src/sha256.s(665): ctx block: blen must follow total_bits` after `ar65` had
already built `sha2-sha256.a`, i.e. `make lib-sha256` would have shipped the
broken archive and only a link would have said so. They are now label
differences (`blen - total_bits = 8`), which ca65 folds, and the M-series (a)
runs above are the assembly-time result.

## 5. Gate negatives (no VICE)

### FP-SURF: the surface list names the new exports

`SURFACE["sha256"]` was missing `sha256_ctx` / `SHA256_CTX_SIZE` after the
source change, and `make check-footprint` went red for that reason alone; then
the entries were added. To show the leg consults them, they were removed again:

```
sha2.a: sha256.o surface: extra ['SHA256_CTX_SIZE', 'sha256_ctx'], missing []
sha2-sha256.a: sha256.o surface: extra ['SHA256_CTX_SIZE', 'sha256_ctx'], missing []
```

### FP-IMPORT: a consumer can import them

`test/footprint_stub.s` now imports and references both, and is linked
against every archive with the shipped example cfg. With `.export
sha256_ctx` commented out of `src/sha256.s`:

```
FAILED: ld65 -C .../build/lib/sha2-example.cfg ... footprint_stub.o .../build/lib/sha2.a
Unresolved external 'sha256_ctx' referenced in:
  .../test/footprint_stub.s(46)
```

This is the stub-link leg firing, not the surface leg: a missing export and
an unexpected one are different failures, and the stub link runs first.

## 6. Cost, and the rest of the suite

| | Before | After |
|---|---|---|
| `sha2-sha256.a` code / rodata / resident / declared | 912 / 300 / 1212 / 1280 | 912 / 300 / 1212 / 1280 |
| BSS (all four archives) | 183 / 1241 / 1058 / 360 | 183 / 1241 / 1058 / 360 |
| `sha256_compress`, 1 block | 325,824 cycles | 325,824 |
| steady state per block via update | 329,046 | 329,046 |
| update fixed cost / per byte | 334 / 55.0 | 334 / 55.0 |
| empty message / 1536-byte message | 327,737 / 8,225,021 | 327,737 / 8,225,021 |

`tools/bench_sha256.py --seed 1`, run once on the unchanged tree and once on
the final tree in the same session, gave identical numbers on every line, and
`make check-footprint` reports identical segment sizes. The data-independence
gate (five data sets, equal cycles at every non-zero length) passed in both
runs. Caveat: `abs,x` loads pay a cycle when they cross a page, and this link
puts the workspace window (now 145 B instead of 104 B) inside one page
(`$114D..$11DD`). A consumer link that straddles a page boundary inside the
window can differ by some cycles in either direction from before; that is
link-dependent and was not measured.

Final tree, `make`, `make check-footprint`, `make check-consts`, `make
check-flags` (make 3.81 only, the macOS make; 4.x not run) all passed, and
`make test` gave:

| Profile | Seed | Result |
|---|---|---|
| fast | 8350495802535602692 | 58/58 |
| compact | 3648001184200749058 | 58/58 |
| sha256 | 5615719592527896962 | 76/76 (`ctx` 35/35) |

## 7. The ABI counter

**Outcome: `LIB_SHA2_ABI_VERSION` moves 1 to 2.** It was first left at 1 (the
reading below) and then bumped on review. The review's supervisor decision:
the `CHANGELOG.md` header says the counter moves whenever the exported surface
changes, this change adds two exports, and a consumer's
`.assert LIB_SHA2_ABI_VERSION = N` is the only way it learns that the surface
it was written against is not the one it is linking. The `lib_version.s`
reason line and every doc that states the value were updated in the fix
commit; `VERSION`, the `VERSION_*` equates and the release notes were not. The
original reasoning follows, kept because the two wordings it compares still
disagree.

The texts that bear on it:

* `src/lib_version.s`: "ABI_VERSION is a generation counter for the exported
  surface ... Bump it in the commit that causes a break".
* c64-lib-contract SPEC §1: incremented "on any breaking export change — a
  removed or renamed symbol, a changed calling convention, a changed memory
  model"; §7: it moves when "a consumer conforming to the previously
  documented contract can be broken by the change".
* `CHANGELOG.md` header: it "moves whenever an entry point's behaviour or the
  exported surface changes".

This change adds two exports, removes and renames none, changes no calling
convention, and moves the address of `sha256_block` (a link-resolved name)
without changing what was documented about it. Under `lib_version.s` and SPEC
that is not a break. The CHANGELOG sentence read literally ("the exported
surface changes") would count an added export. The two wordings disagree, so
the counter was first not bumped and the disagreement was left for the
maintainer to settle; it was settled in favour of the bump. The issue also
expected a bump "if state is rearranged".

## 8. Review fix round (G1, G2, D1 to D4, N1)

### G1: the poison was one value, so "dead" was proved for $A5 only

A stale state byte equal to the poison value survives a fill with it. Test
group `ctx` now runs every digest-so-far, interleave and HMAC case under each
of `$00`, `$FF` and `$A5` (`POISON_VALUES` in `tools/sha2_vice.py`; the case
name carries `poison=$XX`). The layout case and the two refusal cases poison
nothing and run once.

Mutant (profile `sha256`, `sha2-sha256.a`; `src/sha256.s` copied to
`scratch/fix1/sha256.s.orig` first, restored with `cp`, `cmp` clean): a
one-byte `open_flag` in `LIB_SHA2_SHA256_BSS` after `sha256_digest`, i.e.
outside the ctx block. `sha256_init` sets it to 1, `sha256_final` clears it,
`sha256_update` returns at once when it is 0. Labels confirm it was built
(`al C:1214 .open_flag`). It is a real stream-state byte outside the block: a
save/restore across a `final` loses it.

* (a) OLD group (the `c44363a` test, single poison `$A5`), the mutant
  survives completely: `[sha256] ctx 35/35 passed`, `Profile sha256: 76/76
  passed, 0 failed (seed 15666621534693703332)`. The `$A5` fill leaves the
  flag non-zero, which is exactly "open", so the fill hid the dead byte.
* (b) NEW group, same mutant: `[sha256] ctx 71/99 passed`, `Profile sha256:
  112/140 passed, 28 failed (seed 1187510227002168044)`. All 28 failures are
  `poison=$00` cases and every one with a non-empty resumed update (the
  `$00` fill clears the flag, so the post-restore `update` returns at once),
  for example
  ```
  FAIL ctx digest-so-far prefix=0 (blen=0) poison=$00: update post-condition: sha2_src=$0D56 (want $0D95), sha2_len=63 (want 0)
  FAIL ctx interleave prefix=56 poison=$00: update post-condition: sha2_src=$0D56 (want $0E1E), sha2_len=200 (want 0)
  FAIL ctx hmac-interleave prefix=55 data=55 poison=$00: update post-condition: sha2_src=$0D56 (want $0DBA), sha2_len=100 (want 0)
  ```
  13 digest-so-far, 11 interleave and 4 hmac cases (those with `rest` empty
  never call the resumed `update`, so they pass). Every `$FF` and `$A5` case
  passes on the mutant, as predicted (both leave the flag non-zero).
  Red for the right reason: the failure is the update refusing, i.e. the dead
  byte was live. The driver's update post-condition reports it before any
  digest comparison.

Unmutated tree, fix-round run: `[sha256] ctx 99/99 passed`, `Profile sha256:
140/140 passed, 0 failed (seed 5353679579281503936)`. `make`, `make
check-footprint` (sha256 code still 912 B, `OK: 4 archives checked`), `make
check-consts` and `make check-flags` passed under make 3.81, and `gmake
check-flags` (GNU Make 4.4.1) passed too. The fast and compact SHA-512 suites
and the benches were not rerun: no SHA-512 file changed.

### G2

The `segment_range` docstring in `tools/sha2_vice.py` claimed an out-of-block
state byte "cannot hide from a poisoning test". It now says that holds inside
`LIB_SHA2_SHA256_BSS` only.

### D1 to D4

D1 and D2 are API.md section 2.1 wording (the HMAC recipe no longer says init
overwrites the block; the test description names the cases, points and values).
D3: README.md "one 104-byte workspace" now reads 145 B (40 B scratch plus the
105 B ctx); no other live reference to the old size remains (this file's own
history lines excepted). D4: CHANGELOG `[Unreleased]` carries the page-crossing
caveat of section 6.

### N1: `V_OFF` was unasserted

`voff` returns a bare 0..31 offset and ignores `V_OFF`, so `V_OFF` other than 0
would silently address the wrong bytes. Added beside the other layout asserts:
`.assert V_OFF = 0, error, "voff returns a bare 0..31 offset and ignores
V_OFF: V must sit at ws+0"`. Control (unmutated) `ca65` assembles with exit
0. Mutant `V_OFF = 8` (source copied to `scratch/fix1/sha256.s.new`, restored
with `cp`, `cmp` clean; assembly only, no VICE):
```
src/sha256.s(662): Error: voff returns a bare 0..31 offset and ignores V_OFF: V must sit at ws+0
```
Only that assert fired. The interleave test docstring no longer says the
unrelated hash overwrites every ctx field; what guarantees it is the ctx
poison before the restore.
