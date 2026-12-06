.setcpu "6502"

; =============================================================================
; lib_manifest.s - c64-sha2 aggregate manifest (c64-lib-contract §5)
;
;   LIB_SHA2_ZP_USAGE_BYTES  sum of every .exportzp slot this archive's
;                            zp_config.o claims (src/zp_config.s)
;   LIB_SHA2_REU_BANKS_USED  0: c64-sha2 never touches an REU
;   LIB_SHA2_RESIDENT_BYTES  code + rodata + tables span, as placed (§5 basis)
;   LIB_SHA2_COLD_BYTES      0: no init-only code worth overlaying
;   LIB_SHA2_UPDATE_MAX      §5 published input bound: the largest byte
;                            count one update call accepts (sha2_len is a
;                            16-bit slot). Messages of any length are hashed
;                            by calling update repeatedly.
;
; Built once per archive variant (§6.4): the figures below describe the
; archive this object ships in, selected by the same switches as that
; archive's members (SHA2_WITH_SHA512, SHA2_COMPACT).
;
; RESIDENT basis (§5): the placed span of the library's initialised segments
; (LIB_SHA2_SHA512_CODE + _RODATA + _TABLES), including alignment fill
; internal to them, excluding fill before/between them. BSS is RAM state, not
; code+rodata, so it is not in RESIDENT; it is reported in README.md's size
; table and API.md for consumers sizing RAM.
;
; SAFE-DIRECTION (§5): declared >= measured, rounded UP to the next 256-byte
; boundary. Measured by tools/measure_footprint.py, which links each archive
; against test/footprint_stub.s and reads the ld65 map; `make check-footprint`
; fails if any declared value is below the measurement or ZP_USAGE_BYTES is
; not exactly the exported slot sum.
;
; NOT `.ifndef`-guarded, deliberately: these are derived facts about the
; archive, not knobs. A `-D LIB_SHA2_RESIDENT_BYTES=...` must collide
; loudly ("Symbol already defined") rather than ship a false figure.
; =============================================================================

.ifndef SHA2_WITH_SHA512
  .error "lib_manifest.s: no algorithm selected (build through the Makefile)"
.endif

.ifdef SHA2_COMPACT
  ; sha2-sha512-compact.a
  LIB_SHA2_ZP_USAGE_BYTES = 6        ; sha2_src, sha2_len, sha2_kptr
  ; measured 2026-12-06: code 787 + rodata 780 + tables 0 = 1567 -> 1792
  LIB_SHA2_RESIDENT_BYTES = 1792
.else
  ; sha2.a, sha2-sha512.a
  LIB_SHA2_ZP_USAGE_BYTES = 8        ; sha2_src, sha2_len, sha2_kptr, sha2_wptr
  ; measured 2026-12-06: code 5046 + rodata 768 + tables 3072 = 8886 -> 8960
  ; (sum of segment sizes; the example cfg places TABLES on its own page, so
  ; the fill before it is consumer-layout-dependent and not counted)
  LIB_SHA2_RESIDENT_BYTES = 8960
.endif

LIB_SHA2_REU_BANKS_USED = 0
LIB_SHA2_COLD_BYTES     = 0
LIB_SHA2_UPDATE_MAX     = 65535

.export LIB_SHA2_ZP_USAGE_BYTES: abs
.export LIB_SHA2_REU_BANKS_USED: abs
.export LIB_SHA2_RESIDENT_BYTES: abs
.export LIB_SHA2_COLD_BYTES:     abs
.export LIB_SHA2_UPDATE_MAX:     abs
