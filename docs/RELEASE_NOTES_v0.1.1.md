# c64-sha2 v0.1.1

A build fix. The library code is unchanged: the three test PRGs are
byte-identical to v0.1.0's, and `LIB_SHA2_ABI_VERSION` stays at 1.

## Fixed

- **A changed `CONTRACT_DEFINES` or `CONTRACT_ZP_DEFINES` could be ignored
  silently.** With GNU Make 3.81, the version macOS ships, an override given
  in the same second as the previous build was dropped. The build succeeded
  with the old zero-page addresses, and repeating the command did not help.
  If you relocated the slots with v0.1.0, run `make clean` and rebuild, or
  upgrade. `make check-flags` now tests this.
- `make -q` reports up to date correctly.

## Documentation

- Linking this library beside a c64-nist-curves archive (v0.16.0 or earlier)
  that has its own SHA-384 usually succeeds **silently** and can use the
  wrong code. v0.1.0's API.md wrongly said it fails with an error. API.md §6
  lists the archives that are safe.
- The `sha2_` zero-page prefix is registered in c64-lib-contract v1.3.1.

Tested under VICE only; nothing has been run on real hardware.
