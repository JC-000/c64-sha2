.setcpu "6502"

; =============================================================================
; zp_config.s - c64-sha2 zero-page slot inventory (c64-lib-contract §2)
;
; Every slot the library claims is an `.ifndef`-guarded equate, exported with
; `.exportzp`, so a consumer can relocate it:
;
;     make lib CONTRACT_ZP_DEFINES='-D sha2_src=0x02 -D sha2_len=0x04'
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
; DEFAULTS: $80-$87. ZERO-PAGE CENSUS (2026-12-06, each sibling's committed
; HEAD; inclusive ranges of DEFAULT claims):
;
;   c64-https          edaab56  $02-$3F (constants.inc / zp_canon.inc; ip65
;                               $02-$1B), $40-$7F (ZP_WIDE: X25519 fe_wide,
;                               ML-KEM relocated to $40-$4F), $FB-$FF
;   c64-wireguard      4d10903  $02-$2D, $40-$7F (cc20_work), $FB-$FE
;   c64-x25519         1fbf967  $14-$16, $1C, $1E-$2F, $40-$7F (fe_wide)
;   c64-ChaCha20-Poly1305 d99f832  $02-$09, $14-$1F, $40-$7F (cc20_work),
;                               $FB-$FE
;   c64-polyval        8815ecd  $02-$09, $10-$30, $FB-$FE
;   c64-mlkem          2948f0f  $30-$3F (standalone default)
;   c64-nist-curves    3583788  $02-$0B, $22-$2A, $2C-$2D, $3B-$3C, $FB-$FE
;   c64-aes256-ecdsa   820afdd  $02-$12, $22-$2B, $39-$3C, $FB-$FE
;   KERNAL                      $90-$FA (IRQ, keyboard, screen editor, I/O)
;
; Together the siblings cover $02-$7F completely and $FB-$FF; the KERNAL owns
; $90-$FA. The only zero page clear of all of them is $80-$8F, which belongs
; to BASIC: $80-$8A is the tail of CHRGET and $8B-$8F is the RND seed (BASIC
; cold start copies both from ROM $E3A2-$E3BE to $73-$8F). So the defaults are $80-$87, and they
; carry a condition: BASIC must not run while a hash is in progress, AND
; RETURNING TO BASIC AFTER A HASH BREAKS BASIC unless $80-$87 is restored.
; After any update sha2_len is 0, so $82 (CHRGET's BEQ opcode) holds $00 =
; BRK. Measured in VICE: after a hash and a BASIC warm start, `?7*6` printed
; nothing; the BRK cleared the screen and dropped back to READY. By CHRGET's
; code (not run line by line), every character below ':' reaches the BRK:
; digits, space, most punctuation, and the zero ending each line. Remedy,
; before returning to BASIC (both verified in VICE, `?7*6` -> 42):
;   * save $80-$87 before the first library call and restore it after, or
;   * recopy it from ROM: $80-$87 = $E3AF-$E3B6 (BASIC's CHRGET source is
;     $E3A2-$E3BE -> $73-$8F; checked against RAM at boot in VICE), with the
;     standard memory map ($01 = $37):
;         ldx #7
;     :   lda $e3af,x
;         sta $80,x
;         dex
;         bpl :-
; The fleet's $40-$7F claims overwrite CHRGET's $73-$7F, so any program that
; links those siblings has the same problem with BASIC already.
; The earlier default ($50-$57, chosen against an incomplete census) sat
; inside every $40-$7F claim, so a hash run while, say, ChaCha's working
; block was live at $40-$7F would have overwritten it (a consequence of the
; overlap, not an observed failure).
;
; A sibling no longer claiming its range, or a new sibling, is not detected
; by anything here. `make check-footprint` re-checks THESE defaults against
; the census recorded in tools/measure_footprint.py (SIBLING_ZP); re-take the
; census when the fleet changes.
;
;   slot          bytes  claimed by                 role
;   sha2_src        2    every archive              LE pointer to the next input byte
;   sha2_len        2    every archive              LE count of bytes left for this update
;   sha2_kptr       2    SHA-512 archives           SHA-512 scratch: K[t] pointer,
;                                                   length addend in update
;   sha2_wptr       2    SHA-512 fast profile only  SHA-512 scratch: W[t] pointer
;
; SHA-256 (src/sha256.s) uses sha2_src / sha2_len only: it indexes K by the
; round number and keeps all scratch in its own BSS.
;
; Built once per archive variant (§6.4), selected by the same switches as the
; archive's members: SHA2_WITH_SHA512 (claims sha2_kptr, and sha2_wptr unless
; SHA2_COMPACT), SHA2_WITH_SHA256 (nothing extra). Each archive's manifest
; reports exactly the slots its zp_config.o exports:
;   sha2.a 8, sha2-sha512.a 8, sha2-sha512-compact.a 6, sha2-sha256.a 4.
;
; CLOBBER CONTRACT: sha2_src and sha2_len are inputs AND are consumed by the
; update routines (src advances past the data, len ends at 0). sha2_kptr /
; sha2_wptr are scratch, clobbered by any SHA-384/512 update or final call.
; =============================================================================

; The profile is a property of the make target, not a consumer knob: only
; `make lib-sha512-compact` builds the compact profile, and it says so by
; also defining SHA2_COMPACT_TARGET. SHA2_COMPACT arriving any other way
; (e.g. CONTRACT_DEFINES='-D SHA2_COMPACT=1' on `make lib`) would ship the
; fast code with the compact ZP set and manifest; refuse it here.
.ifdef SHA2_COMPACT
  .ifndef SHA2_COMPACT_TARGET
    .error "SHA2_COMPACT is not a consumer define: build the compact profile with `make lib-sha512-compact`"
  .endif
.endif

.ifndef sha2_src
  sha2_src  = $80
.endif
.ifndef sha2_len
  sha2_len  = $82
.endif
.exportzp sha2_src, sha2_len

.ifdef SHA2_WITH_SHA512
  .ifndef sha2_kptr
    sha2_kptr = $84
  .endif
  .exportzp sha2_kptr
  .ifndef SHA2_COMPACT
    .ifndef sha2_wptr
      sha2_wptr = $86
    .endif
    .exportzp sha2_wptr
  .endif
.endif

; --- Range: every slot wholly inside $02-$FF ---------------------------------
; $00/$01 are the 6510 data-direction register and processor port; a slot
; there re-banks the machine on every store. `error`, not `lderror`: `make lib`
; never runs ld65, so a deferred assert would not fire on the build that
; received the bad -D.
.macro SHA2_ZP_RANGE addr, size, name
  .assert (addr >= $02) && (addr + size <= $100), error, .sprintf("zp_config: %s is outside $02-$ff", name)
.endmacro

; --- Pairwise non-overlap ----------------------------------------------------
; Every slot is 2 bytes, so [a,a+2) and [b,b+2) are disjoint iff |a-b| >= 2.
.macro SHA2_ZP_DISJOINT s1, s2, n1, n2
  .assert (s1 >= s2 + 2) || (s2 >= s1 + 2), error, .sprintf("zp_config: %s and %s overlap", n1, n2)
.endmacro

SHA2_ZP_RANGE sha2_src,  2, "sha2_src"
SHA2_ZP_RANGE sha2_len,  2, "sha2_len"
SHA2_ZP_DISJOINT sha2_src,  sha2_len,  "sha2_src",  "sha2_len"

.ifdef SHA2_WITH_SHA512
SHA2_ZP_RANGE sha2_kptr, 2, "sha2_kptr"
SHA2_ZP_DISJOINT sha2_src,  sha2_kptr, "sha2_src",  "sha2_kptr"
SHA2_ZP_DISJOINT sha2_len,  sha2_kptr, "sha2_len",  "sha2_kptr"
  .ifndef SHA2_COMPACT
SHA2_ZP_RANGE sha2_wptr, 2, "sha2_wptr"
SHA2_ZP_DISJOINT sha2_src,  sha2_wptr, "sha2_src",  "sha2_wptr"
SHA2_ZP_DISJOINT sha2_len,  sha2_wptr, "sha2_len",  "sha2_wptr"
SHA2_ZP_DISJOINT sha2_kptr, sha2_wptr, "sha2_kptr", "sha2_wptr"
  .endif
.endif
