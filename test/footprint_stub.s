.setcpu "6502"

; footprint_stub.s - minimal consumer used by tools/measure_footprint.py.
; Imports the whole public surface (entry points, digest, ZP slots, §1 and §5
; equates) so every member a real consumer would pull is linked, and links
; with the SHIPPED example cfg (build/lib/sha2-example.cfg). Emits only a
; load address and a table of references; it is never run.

.import sha384_init, sha512_init, sha384_update, sha512_update
.import sha384_final, sha512_final, sha384_digest, sha512_digest
.importzp sha2_src, sha2_len
.import LIB_SHA2_VERSION_MAJOR, LIB_SHA2_VERSION_MINOR
.import LIB_SHA2_VERSION_PATCH, LIB_SHA2_ABI_VERSION
.import LIB_SHA2_ZP_USAGE_BYTES, LIB_SHA2_REU_BANKS_USED
.import LIB_SHA2_RESIDENT_BYTES, LIB_SHA2_COLD_BYTES, LIB_SHA2_UPDATE_MAX
.import LIB_SHA2_PRECALC_sha384_k_SIZE

.segment "LOADADDR"
        .word $0801

.segment "CODE"
        .word sha384_init, sha512_init, sha384_update, sha512_update
        .word sha384_final, sha512_final, sha384_digest, sha512_digest
        .byte sha2_src, sha2_len
        .word LIB_SHA2_VERSION_MAJOR, LIB_SHA2_VERSION_MINOR
        .word LIB_SHA2_VERSION_PATCH, LIB_SHA2_ABI_VERSION
        .word LIB_SHA2_ZP_USAGE_BYTES, LIB_SHA2_REU_BANKS_USED
        .word LIB_SHA2_RESIDENT_BYTES, LIB_SHA2_COLD_BYTES, LIB_SHA2_UPDATE_MAX
        .word LIB_SHA2_PRECALC_sha384_k_SIZE
