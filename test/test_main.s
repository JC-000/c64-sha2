.setcpu "6502"

; =============================================================================
; test_main.s - test / bench driver PRG for c64-sha2. NOT part of any archive.
;
; Linked against a shipped archive exactly as a consumer would (build/lib/
; sha2-sha512.a or sha2-sha512-compact.a), so the tests exercise the archive
; as shipped rather than loose objects.
;
; Boot: BASIC stub `10 SYS 2061`, then write the init sentinel $42 to $02A7 and
; spin. The Python tools poll $02A7 (never wait_for_text), then drive the
; library with the harness's jsr().
;
; Bench: bench_run calls the routine whose address is in bench_vec with
; interrupts masked, the VIC display disabled (no badline DMA), and CIA2
; timers A and B chained into a 32-bit phi2 down-counter. The raw end values
; land in bench_cycles (TA lo, TA hi, TB lo, TB hi). The host converts to
; elapsed cycles and subtracts a calibration run (bench_vec -> an RTS), so
; the result is the exact cycle count of the target call, not a jiffy
; estimate.
; =============================================================================

; Assembled once per algorithm family (-D TEST_SHA256 for the SHA-256 PRG):
; the entry table may only name what the linked archive exports.
; -D TEST_HTTPS links the c64-https original SHA-256 instead (used only by
; tools/bench_https_sha256.py, for the size/speed comparison); it has no
; sha2_src/sha2_len.
.if .defined(TEST_HTTPS)
.import sha256_init, sha256_update, sha256_final, sha256_process_block
.import sha256_block, sha256_hash, input_buffer, input_length
.elseif .defined(TEST_SHA256)
.import sha256_init, sha256_update, sha256_final, sha256_compress
.import sha256_digest, sha256_block
.importzp sha2_src, sha2_len
.else
.import sha384_init, sha512_init, sha384_update, sha512_update
.import sha384_final, sha512_final, sha384_digest, sha512_digest
.importzp sha2_src, sha2_len
.endif

.export sha2_test_msg, bench_run, bench_vec, bench_cycles, bench_rts
.export test_entry_table

MSG_BUF_SIZE = 1024

.segment "LOADADDR"
        .word $0801

.segment "EXEHDR"
        .word @next             ; link to next BASIC line
        .word 10                ; line number
        .byte $9e, "2061", 0    ; SYS 2061
@next:  .word 0                 ; end of program

.segment "CODE"
start:
        cld
        lda #$42
        sta $02a7               ; init sentinel: tests poll this
@spin:  jmp @spin

; -----------------------------------------------------------------------------
; bench_run - time one call of (bench_vec) in exact phi2 cycles.
; -----------------------------------------------------------------------------
bench_run:
        php
        sei
        lda #$7f
        sta $dd0d               ; no CIA2 NMIs during the measurement
        lda $d011
        sta bench_save_d011
        and #$ef                ; DEN off: no badlines from the next frame on
        sta $d011
@vbl:   bit $d011               ; wait for raster >= 256, i.e. past the last
        bpl @vbl                ; possible badline of the current frame
        lda #0
        sta $dd0e               ; stop timer A
        sta $dd0f               ; stop timer B
        lda #$ff
        sta $dd04
        sta $dd05
        sta $dd06
        sta $dd07               ; latches = $FFFF
        lda #$51                ; TB: count TA underflows, force load, start
        sta $dd0f
        lda #$11                ; TA: count phi2, continuous, force load, start
        sta $dd0e
        jsr @call
        lda #0
        sta $dd0e               ; stop TA first: TB only moves on TA underflow
        sta $dd0f
        lda $dd04
        sta bench_cycles+0
        lda $dd05
        sta bench_cycles+1
        lda $dd06
        sta bench_cycles+2
        lda $dd07
        sta bench_cycles+3
        lda bench_save_d011
        sta $d011
        plp
        rts
@call:  jmp (bench_vec)

bench_rts:
        rts                     ; calibration target

; Referencing every entry point keeps the archive member linked even though
; only the host calls them.
test_entry_table:
.if .defined(TEST_HTTPS)
        .word sha256_init, sha256_update, sha256_final, sha256_process_block
        .word sha256_block, sha256_hash, input_buffer, input_length
.elseif .defined(TEST_SHA256)
        .word sha256_init, sha256_update, sha256_final, sha256_compress
        .word sha256_digest, sha256_block
        .byte sha2_src, sha2_len
.else
        .word sha384_init, sha512_init, sha384_update, sha512_update
        .word sha384_final, sha512_final, sha384_digest, sha512_digest
        .byte sha2_src, sha2_len
.endif

.segment "BSS"
sha2_test_msg:    .res MSG_BUF_SIZE
bench_vec:        .res 2
bench_cycles:     .res 4
bench_save_d011:  .res 1

; NMOS JMP (abs) reads the high byte from the same page when the pointer sits
; at $xxFF.
.assert (bench_vec & $ff) <> $ff, lderror, "bench_vec must not straddle a page (6502 JMP indirect bug)"
