.setcpu "6502"

; =============================================================================
; zp_config.s - c64-sha2 zero-page slot inventory (c64-lib-contract §2)
;
; Every slot the library claims is an `.ifndef`-guarded equate, exported with
; `.exportzp`, so a consumer can relocate it:
;
;     make lib CONTRACT_ZP_DEFINES='-D sha2_src=0x80 -D sha2_len=0x82'
;
; Values MUST be `$`-free (`0x` hex or decimal): through make, `$80` becomes 0
; with no diagnostic anywhere (SPEC §2). CONTRACT_ZP_DEFINES reaches this TU
; only; every other library TU `.importzp`s the slots, and a `-D` of an
; imported name is "Symbol already defined" (SPEC §6.2).
;
; Prefix: `sha2_` (this library's §6.1 shortname prefix, registered to it by
; construction). Note `sha_` is registered to c64-nist-curves, which is why
; the input slots are `sha2_src` / `sha2_len` and not `sha_src` / `sha_len`.
;
; Default layout ($50-$57) was chosen to avoid every sibling adopter's
; default slots as of 2026-12 (nist-curves $02-$0B/$22-$3C/$FB-$FE, polyval
; $02-$09/$10-$30/$FB-$FE, x25519/chacha $02-$40/$FB-$FE). $50-$57 is BASIC
; string-temporary space: safe whenever BASIC is not executing during a call.
;
;   slot          bytes  profiles       role
;   sha2_src        2    all            LE pointer to the next input byte
;   sha2_len        2    all            LE count of bytes left for this update
;   sha2_kptr       2    all            LE pointer to K[t] during compression
;   sha2_wptr       2    fast only      LE pointer to W[t] during compression
;
; Built once per archive variant (§6.4): the compact profile (SHA2_COMPACT)
; never touches sha2_wptr, so its archive neither claims nor exports it, and
; its manifest reports 6 bytes instead of 8.
;
; CLOBBER CONTRACT: sha2_src and sha2_len are inputs AND are consumed by the
; update routines (src advances past the data, len ends at 0). sha2_kptr /
; sha2_wptr are scratch, clobbered by any update or final call.
; =============================================================================

.ifndef sha2_src
  sha2_src  = $50
.endif
.ifndef sha2_len
  sha2_len  = $52
.endif
.ifndef sha2_kptr
  sha2_kptr = $54
.endif
.exportzp sha2_src, sha2_len, sha2_kptr

.ifndef SHA2_COMPACT
  .ifndef sha2_wptr
    sha2_wptr = $56
  .endif
  .exportzp sha2_wptr
.endif

; --- Range: every slot wholly inside $02-$FF ---------------------------------
; $00/$01 are the 6510 data-direction register and processor port; a slot
; there re-banks the machine on every store. `error`, not `lderror`: `make lib`
; never runs ld65, so a deferred assert would not fire on the build that
; received the bad -D.
.macro SHA2_ZP_RANGE addr, size, name
  .assert (addr >= $02) && (addr + size <= $100), error, .sprintf("zp_config: %s is outside $02-$ff", name)
.endmacro
SHA2_ZP_RANGE sha2_src,  2, "sha2_src"
SHA2_ZP_RANGE sha2_len,  2, "sha2_len"
SHA2_ZP_RANGE sha2_kptr, 2, "sha2_kptr"
.ifndef SHA2_COMPACT
SHA2_ZP_RANGE sha2_wptr, 2, "sha2_wptr"
.endif

; --- Pairwise non-overlap ----------------------------------------------------
; Every slot is 2 bytes, so [a,a+2) and [b,b+2) are disjoint iff |a-b| >= 2.
.macro SHA2_ZP_DISJOINT s1, s2, n1, n2
  .assert (s1 >= s2 + 2) || (s2 >= s1 + 2), error, .sprintf("zp_config: %s and %s overlap", n1, n2)
.endmacro
SHA2_ZP_DISJOINT sha2_src,  sha2_len,  "sha2_src",  "sha2_len"
SHA2_ZP_DISJOINT sha2_src,  sha2_kptr, "sha2_src",  "sha2_kptr"
SHA2_ZP_DISJOINT sha2_len,  sha2_kptr, "sha2_len",  "sha2_kptr"
.ifndef SHA2_COMPACT
SHA2_ZP_DISJOINT sha2_src,  sha2_wptr, "sha2_src",  "sha2_wptr"
SHA2_ZP_DISJOINT sha2_len,  sha2_wptr, "sha2_len",  "sha2_wptr"
SHA2_ZP_DISJOINT sha2_kptr, sha2_wptr, "sha2_kptr", "sha2_wptr"
.endif
