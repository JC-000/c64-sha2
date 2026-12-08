# Red/green record: `make check-flags`

**Defect (v0.1.0).** Found by the adversarial review of this library's
registration in c64-lib-contract. On GNU Make 3.81, `make lib-sha256` followed
in the same second by `make lib-sha256 CONTRACT_ZP_DEFINES='-D sha2_src=0x02 -D
sha2_len=0x04'` exited 0 with `zp_config.o` still at `$80`/`$82`. The stamp
already recorded the override, so repeating the command rebuilt nothing.

`tools/check_flags.py` makes the race deterministic by future-dating every
output before each change, so GNU Make 4.x shows it too. It then reads the slot
values from the archive with `od65`.

**Red**, with the v0.1.0 Makefile and the same result under make 3.81 and 4.x:

```
CHECK-FLAGS FAILURES:
  make -q when up to date: got 1, want 0
  override reaches the built variant: got {'sha2_src': 128, 'sha2_len': 130}, want {'sha2_src': 2, 'sha2_len': 4}
  override reaches a variant built later: got {'sha2_src': 128, 'sha2_len': 130}, want {'sha2_src': 2, 'sha2_len': 4}
```

**Green**, after the parse-time comparison and the `flags-changed` phony
prerequisite: all eight rows pass under make 3.81 and 4.x.

**No library code changed.** The three test PRGs are byte-identical to those
built from tag v0.1.0.

**Not shown red:** the `make -n` row and the "dropping the override restores
defaults" row. Both passed before the fix as well; the second was vacuous then,
because the override had never arrived.
