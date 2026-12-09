# CLAUDE.md

Guidance for Claude Code working in this repository.

# c64-sha2

SHA-2 hashing for the Commodore 64 (6502, ca65/ld65). The library is a
c64-lib-contract adopter, conformant at SPEC v1.3.0 except where API.md §5
says otherwise. Shortname `sha2`, equates `LIB_SHA2_*`, ZP slots and
internal symbols `sha2_*`.

What the library provides:
- **SHA-384/512** in two profiles, fast and compact. Phase 1a.
- **SHA-256** in one profile (`src/sha256.s`, `make lib-sha256`,
  `LIB_SHA2_SHA256_*` segments). Phase 1b. It replaces c64-https's
  `sha256.s`, and README.md has the co-measured comparison.

Read alongside:
- `README.md`: sizes, cycles, tests.
- `API.md`: ABI, ZP, segments, equates, and the `sha256_compress`
  contract.
- `docs/redgreen-phase1a.md`, `docs/redgreen-phase1b.md`, and
  `docs/redgreen-1a-review-fixes.md` (the phase 1a review's seven fixes);
  `docs/redgreen-issue1-ctx.md` (the SHA-256 ctx block).

## Working practice (mandatory on any change to src/, tools/, test/, cfg/ or the Makefile)

Two gates apply to every change, however small: a **red/green test** and an
**adversarial review**.

### 1. Red/green before the fix

- Write the failing test **first**, watch it fail, and record *how* it
  failed: the mutation and the exact failure text go in the commit or PR
  body. A check you have not watched fail is not a check.
- **Red for the right reason.** A digest mismatch and a post-condition
  failure are different reds. Say which one you got.
- **Red in the right configuration.** Name the profile (fast, compact or
  sha256) and the archive that went red.
  - Shared between the two SHA-512 profiles: the streaming code
    (`sha512_stream.inc`) and the constants (`sha512_iv.inc`,
    `sha512_k.inc`). Their compression functions are not shared.
  - SHA-256 shares no code with SHA-512. Its streaming code is its own.
- **A surviving mutation is a finding.** Phase 1a's first carry-chain
  mutation survived because the counter's loop could not see any carry a
  test can produce. The fix was to restructure the code so it could be
  tested, not to call the mutation unrealistic. See
  docs/redgreen-phase1a.md, M2.
- **Negative tests are destructive.** Copy the file into `scratch/` before
  mutating it, restore it with `cp`, and `cmp` against the copy. Never
  restore with `git checkout`.
- **New checks owe a negative test per leg**, and the leg that fires must be
  the one under test, not a neighbouring one.

The ways a green check can examine nothing: self-comparison, an unlinked
config, absence checked over an empty population, an invariant a refactor ate,
a claim nothing depends on, a fixture that encodes the defect, and a failure
branch that cannot propagate. Python checks here collect failures in a
list and exit non-zero.

### 2. Adversarial review before the PR

Run an adversarial reviewer (a separate agent that attacks the change and
reports without fixing) on the branch diff before a PR, and again on any new
check. Triage its findings: fix each one or record why not. Verify its
claims from built objects (`od65`, the ld65 map, the PRG), not from source
comments, and grep every quote and `file:line` it cites.

### 3. Measurement, not prediction

Any change that costs bytes or claims a speedup cites `tools/bench_sha512.py`
or `tools/bench_sha256.py` before and after, in one session, and reruns
`make check-footprint`. Update
`LIB_SHA2_RESIDENT_BYTES` in `src/lib_manifest.s` from the measurement
(round up to 256), never by estimate.

## Invariants not to break

- **No data-dependent branches.** Branches may depend on lengths and round
  indices only. The fast profile's rotate LUTs are data-indexed, so they
  must stay page-aligned (they are asserted with `lderror`). The bench fails
  a non-zero length whose cycle count differs across five messages
  (all-zero, all-$FF, $55/$AA, two random). That is a sampling gate, not a
  proof, and L=0 claims nothing.
- **Decimal mode:** every entry that reaches ADC (update, final,
  `sha256_compress`) starts with `CLD`. A new arithmetic entry needs one
  too; the `decimal` test groups catch a missing one.
- **ZP defaults are `$80-$87`,** the only range a census of every sibling and
  the KERNAL left free (BASIC's CHRGET tail and RND seed). Do not move them
  without re-taking the census in `src/zp_config.s` and
  `tools/measure_footprint.py` (`SIBLING_ZP`); `make check-footprint` fails
  a default that lands in a recorded claim or in the example cfg's consumer
  ZP area.
- **Variant switches are make-target properties.** The Makefile refuses
  any `SHA2_*` name in `CONTRACT_DEFINES` / `CONTRACT_ZP_DEFINES`, in any
  spelling, so a new `SHA2_*` switch is covered without editing the check.
  Name a new internal switch `SHA2_*`, or it falls outside the check. As a
  second layer, `SHA2_COMPACT` without `SHA2_COMPACT_TARGET` (set only by
  `VDEFS_sha512-compact`) is a build error in `zp_config.s`,
  `lib_manifest.s` and `precalc_manifest.s`.
- **Define changes are forced, not timed.** `CONTRACT_*` text is compared with
  the stamp at parse time, and a mismatch adds the phony `flags-changed`
  prerequisite to every object, archive and PRG. A new output must list
  `$(FLAGS_FORCE)` as a normal prerequisite. Never go back to comparing the
  stamp's mtime. `make check-flags`, under make 3.81 and 4.x.
- **The footprint population comes from the Makefile** (`make
  print-variants`). A new variant is checked without editing the tool. A
  new algorithm member must be added to `ALG_OF_MEMBER` in
  `tools/measure_footprint.py`, or the check fails on it. Any unknown `.a`
  in the lib dir fails.
- **The ZP claim is what the code imports.** The zeropage exports of
  `zp_config.o` must equal the union of the other members' zeropage
  imports, per archive.
- **Tools take `--build-dir`.** Every Makefile recipe that runs a tool
  passes `$(BUILD_DIR)`. A new tool that reads the build must do the same,
  or `BUILD_DIR=x` runs examine a stale `./build`.
- **Carry chains:** never put `CPX`/`CPY`/`CMP` between the ADCs of a
  multi-byte add. Use INX/BNE or DEC/BNE loop control, or unroll.
- **ZP:** values passed through make must be `$`-free (`0x80`, not `$80`).
  `CONTRACT_ZP_DEFINES` reaches `zp_config.s` only.
- **Manifests are derived facts.** `lib_manifest.s` figures are
  deliberately not `.ifndef`-guarded.
- **Member isolation (§6.1):** `lib_version.s`, `lib_manifest.s` and
  `precalc_manifest.s` hold equates only. Do not add code or data to them.
- **Constants are derived, never hand-edited.** `src/sha256_consts.inc` is
  generated by `tools/gen_sha256_consts.py`. `make check-consts` fails if
  anyone edits it.
- **The SHA-256 ctx block is exactly its live state, and contiguous.**
  `sha256_ctx` .. `SHA256_CTX_SIZE` is `sha256_h` (32) | `total_bits` (8) |
  `blen` (1) | `sha256_block` (64), and consumers save and restore a stream
  by copying it. Every byte of state that survives between calls must be
  inside it; anything outside (`ws` scratch, round and sigma temporaries,
  `sha256_digest`) must be dead between calls, and the `ctx` test group
  poisons all of it to hold that. A new state variable goes inside the block
  and bumps the size (and the `105` in the asserts, API.md §2.1, the
  changelog); a temporary stays outside. The `ws` window is scratch (V, R, S)
  followed by the ctx, because W is `sha256_block`: do not reorder it without
  re-deriving `W_OFF`. The asserts at the end of `src/sha256.s` pin the
  layout and are written as label differences so ca65 folds them at
  assembly time; the `a = b + n` form is deferred to the first ld65 link.
  Field order is private, so API.md and tests must not promise one.
- **Nothing pins `LIB_SHA2_ABI_VERSION` against the exported surface.** A
  forgotten bump passes every gate and rests on review. Bump it in the commit
  that adds, removes or changes an export, with a `; k -> k+1 (issue #N)
  <reason>` line in `src/lib_version.s`, and update the documented value in
  API.md, `cfg/sha2-example.cfg` and the header example.
- **`sha256_compress` counts its block in the length and refuses (C=1)
  with a partial block buffered.** HMAC depends on both properties. The
  `compress` group of `tools/test_sha256.py` pins them.

## Build and test

```sh
make                         # archives + test PRGs
make check-footprint         # sizes vs manifests (no VICE)
make check-consts            # SHA-256 IV/K include vs derivation (no VICE)
make test HARNESS_PYTHON=<python with c64-test-harness>
make bench HARNESS_PYTHON=<python with c64-test-harness>
```

VICE is driven only through c64-test-harness's `ViceInstanceManager`. Never
launch or kill VICE directly. Test PRGs signal readiness by writing `$42` to
`$02A7`. Labels are converted from ld65 `-Ln` into VICE `al C:` form by the
Makefile.
