.setcpu "6502"

; footprint_stub.s - minimal consumer used by tools/measure_footprint.py.
; Imports the whole public surface of one archive (entry points, buffers, ZP
; slots, §1 and §5 equates, §8.4 rows) so every member a real consumer would
; pull is linked, and links with the SHIPPED example cfg
; (build/lib/sha2-example.cfg). Assembled per archive with -D FP_SHA512
; and/or -D FP_SHA256. Emits only a load address and a table of references;
; it is never run.

.importzp sha2_src, sha2_len
.import LIB_SHA2_VERSION_MAJOR, LIB_SHA2_VERSION_MINOR
.import LIB_SHA2_VERSION_PATCH, LIB_SHA2_ABI_VERSION
.import LIB_SHA2_ZP_USAGE_BYTES, LIB_SHA2_REU_BANKS_USED
.import LIB_SHA2_RESIDENT_BYTES, LIB_SHA2_COLD_BYTES, LIB_SHA2_UPDATE_MAX

.ifdef FP_SHA512
.import sha384_init, sha512_init, sha384_update, sha512_update
.import sha384_final, sha512_final, sha384_digest, sha512_digest
.import LIB_SHA2_PRECALC_sha384_k_SIZE
.endif
.ifdef FP_SHA256
.import sha256_init, sha256_update, sha256_final, sha256_compress
.import sha256_digest, sha256_block
.import sha256_ctx, SHA256_CTX_SIZE
.import LIB_SHA2_PRECALC_sha256_k_SIZE
.endif

.segment "LOADADDR"
        .word $0801

.segment "CODE"
        .byte sha2_src, sha2_len
        .word LIB_SHA2_VERSION_MAJOR, LIB_SHA2_VERSION_MINOR
        .word LIB_SHA2_VERSION_PATCH, LIB_SHA2_ABI_VERSION
        .word LIB_SHA2_ZP_USAGE_BYTES, LIB_SHA2_REU_BANKS_USED
        .word LIB_SHA2_RESIDENT_BYTES, LIB_SHA2_COLD_BYTES, LIB_SHA2_UPDATE_MAX
.ifdef FP_SHA512
        .word sha384_init, sha512_init, sha384_update, sha512_update
        .word sha384_final, sha512_final, sha384_digest, sha512_digest
        .word LIB_SHA2_PRECALC_sha384_k_SIZE
.endif
.ifdef FP_SHA256
        .word sha256_init, sha256_update, sha256_final, sha256_compress
        .word sha256_digest, sha256_block
        .word sha256_ctx, SHA256_CTX_SIZE
        .word LIB_SHA2_PRECALC_sha256_k_SIZE
.endif
