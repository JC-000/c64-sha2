# CLAUDE.md

Guidance for Claude Code working in this repository.

# c64-sha2

SHA-2 hashing for the Commodore 64 (6502, ca65/ld65). The library is a
c64-lib-contract adopter, conformant at SPEC v1.3.0 except where API.md §5
says otherwise. Shortname `sha2`, equates `LIB_SHA2_*`, ZP slots and
internal symbols `sha2_*`. Phase 1a provides SHA-384/512 in two profiles,
fast and compact. SHA-256 (`src/sha256.s`, `make lib-sha256`,
`LIB_SHA2_SHA256_*` segments) is planned.

Read alongside: `README.md` (sizes, cycles, tests), `API.md` (ABI, ZP,
segments, equates), `docs/redgreen-phase1a.md`.

## Working practice (mandatory on any change to src/, tools/, test/, cfg/ or the Makefile)

Two gates apply to every change, however small: a **red/green test** and an
**adversarial review**.

### 1. Red/green before the fix

- Write the failing test **first**, watch it fail, and record *how* it
  failed: the mutation and the exact failure text go in the commit or PR
  body. A check you have not watched fail is not a check.
- **Red for the right reason.** A digest mismatch and a post-condition
  failure are different reds. Say which one you got.
- **Red in the right configuration.** Name the profile (fast or compact) and
  the archive that went red. Streaming code (`sha512_stream.inc`) and the
  constants (`sha512_iv.inc`, `sha512_k.inc`) are shared by both profiles.
  The compression functions are not shared.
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
before and after, in one session, and reruns `make check-footprint`. Update
`LIB_SHA2_RESIDENT_BYTES` in `src/lib_manifest.s` from the measurement
(round up to 256), never by estimate.

## Invariants not to break

- **No data-dependent branches.** Branches may depend on lengths and round
  indices only. The fast profile's rotate LUTs are data-indexed, so they
  must stay page-aligned (they are asserted with `lderror`). The bench fails
  a length whose cycle count differs between two random messages.
- **Carry chains:** never put `CPX`/`CPY`/`CMP` between the ADCs of a
  multi-byte add. Use INX/BNE or DEC/BNE loop control, or unroll.
- **ZP:** values passed through make must be `$`-free (`0x80`, not `$80`).
  `CONTRACT_ZP_DEFINES` reaches `zp_config.s` only.
- **Manifests are derived facts.** `lib_manifest.s` figures are
  deliberately not `.ifndef`-guarded.
- **Member isolation (§6.1):** `lib_version.s`, `lib_manifest.s` and
  `precalc_manifest.s` hold equates only. Do not add code or data to them.

## Build and test

```sh
make                         # archives + test PRGs
make check-footprint         # sizes vs manifests (no VICE)
make test HARNESS_PYTHON=<python with c64-test-harness>
make bench HARNESS_PYTHON=<python with c64-test-harness>
```

VICE is driven only through c64-test-harness's `ViceInstanceManager`. Never
launch or kill VICE directly. Test PRGs signal readiness by writing `$42` to
`$02A7`. Labels are converted from ld65 `-Ln` into VICE `al C:` form by the
Makefile.
