.setcpu "6502"

; =============================================================================
; precalc_manifest.s - c64-sha2 §8.4 precalc-table enumeration.
;                      ISOLATED TRANSLATION UNIT: nothing else goes here.
;
; SPEC §8.4: one LIB_PRECALC_TABLE invocation per precalculated table of
; >= 256 bytes that is read in a per-byte/per-row inner loop or page-aligned.
; The macro must be included from a single TU (§6.1 member isolation), and is
; src/precalc_table.inc, copied byte-for-byte from c64-lib-contract (do not
; edit it locally).
;
; TABLE NAMES DELIBERATELY MATCH c64-nist-curves. §8.4 exists so duplication
; across adopters is mechanically visible: c64-nist-curves enumerates the
; same SHA-512 round constants as "sha384_k" (640 B) and the same twelve
; within-byte rotate LUTs as "sha384_rotr_lut" (3072 B). A consumer linking
; both libraries ships both copies; using the same names is what lets the
; cross-adopter audit see that. A library-specific name here would hide it.
;
; ZERO-CONSUMER CARVE-OUT (§8.4, same reasoning as §1). c64-sha2 has no
; released consumer, so it does not emit the deprecated bare
; LIB_PRECALC_<name>_* triple: LIB_NO_BARE_EXPORTS is defined here,
; `.ifndef`-guarded so a consumer's build-wide `-D LIB_NO_BARE_EXPORTS=1` is
; not a redefinition. Only the prefixed LIB_SHA2_PRECALC_<name>_* triples
; are exported.
;
; Per-archive (§6.4): built once per archive variant with the same switches
; as its algorithm members, so each archive enumerates only what it ships.
;   SHA-512 fast    : sha384_k (RODATA, 640 B) + sha384_rotr_lut (3072 B)
;   SHA-512 compact : sha384_k only (no rotate LUTs)
;   SHA-256         : sha256_k (RODATA, 256 B: K[0..63], indexed by round)
; The IV tables (64 B, 32 B) are under the 256-byte floor and are exempt.
; c64-https carries the same SHA-256 K table but enumerates no precalc rows
; (checked at its edaab56), so there was no existing name to match.
; =============================================================================

.if .not (.defined(SHA2_WITH_SHA512) .or .defined(SHA2_WITH_SHA256))
  .error "precalc_manifest.s: no algorithm selected (build through the Makefile)"
.endif
; The profile is a make-target property (see src/zp_config.s).
.ifdef SHA2_COMPACT
  .ifndef SHA2_COMPACT_TARGET
    .error "SHA2_COMPACT is not a consumer define: build the compact profile with `make lib-sha512-compact`"
  .endif
.endif

.ifndef LIB_NO_BARE_EXPORTS
  LIB_NO_BARE_EXPORTS = 1
.endif

.include "precalc_table.inc"

.ifdef SHA2_WITH_SHA512
  LIB_PRECALC_TABLE "sha384_k", 640, PRECALC_REGION_RODATA, PRECALC_SHARED_NO, "SHA2"
  .ifndef SHA2_COMPACT
    LIB_PRECALC_TABLE "sha384_rotr_lut", 3072, PRECALC_REGION_RODATA, PRECALC_SHARED_NO, "SHA2"
  .endif
.endif

.ifdef SHA2_WITH_SHA256
  LIB_PRECALC_TABLE "sha256_k", 256, PRECALC_REGION_RODATA, PRECALC_SHARED_NO, "SHA2"
.endif
