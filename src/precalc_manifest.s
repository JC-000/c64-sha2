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
; as its sha512 member, so each archive enumerates only what it ships.
;   fast profile    : sha384_k (RODATA, 640 B) + sha384_rotr_lut (3072 B)
;   compact profile : sha384_k only (no rotate LUTs)
; The two 64-byte IV tables are under the 256-byte floor and are exempt.
; =============================================================================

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
