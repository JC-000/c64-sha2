; =============================================================================
; sha512_stream.inc -- init / update / final for SHA-384 and SHA-512.
;
; Included by BOTH profiles (src/sha512.s fast, src/sha512_compact.s compact)
; inside their LIB_SHA2_SHA512_CODE segment, so the streaming, padding and
; output logic is one text. The including file must define:
;   H            64 B   chaining value, LE words
;   blk          128 B  block buffer, wire order (may be destroyed by compress)
;   blen         1 B    bytes in blk
;   total_bits   16 B   message length in bits, 128-bit LE
;   sha512_digest 64 B  output buffer (sha384_digest is the same address)
;   iv_table     128 B  SHA-512 IV then SHA-384 IV (sha512_iv.inc)
;   compress            one block from blk into H
;
; Timing: every branch here depends on a length or a loop index only.
;
; Decimal mode: update and final (the entries that reach ADC) begin with CLD,
; so a caller that left D set still gets binary arithmetic (1 B, 2 cy each;
; tools/test_sha512.py group `decimal`). init does no arithmetic. D is left
; clear on return.
; =============================================================================

; -----------------------------------------------------------------------------
; init: H = IV, blen = 0, total_bits = 0
; -----------------------------------------------------------------------------
sha384_init:
        ldy #127                ; SHA-384 IV is the second 64-byte row
        bne init_common         ; always
sha512_init:
        ldy #63
init_common:
        ldx #63
@iv:    lda iv_table, y
        sta H, x
        dey
        dex
        bpl @iv
        lda #0
        sta blen
        ldx #15
@zl:    sta total_bits, x
        dex
        bpl @zl
        rts

; -----------------------------------------------------------------------------
; update: absorb sha2_len bytes from (sha2_src). Consumes both slots: on
; return sha2_src points past the data and sha2_len = 0.
; -----------------------------------------------------------------------------
sha384_update:
sha512_update:
        cld                     ; binary ADC whatever the caller left in D
        ; total_bits += 8 * sha2_len, as eight additions of the 16-bit length.
        ;
        ; All sixteen bytes go through ONE loop, with the addend held in
        ; sha2_kptr (free here: it is compression scratch) and shifted down a
        ; byte per step, so every inter-byte carry, including the ones the
        ; test suite can reach (into byte 1 from 32 bytes on, into byte 2 at
        ; 8192 bytes), travels through the same loop control. An earlier
        ; version added bytes 0..1 in straight-line code and looped from
        ; byte 2: the loop then never carried between its own iterations at
        ; any length a test can hash (that needs 2 MiB), and reintroducing
        ; the CPX bug below left the whole suite green. See
        ; docs/redgreen-phase1a.md, mutation M2.
        ;
        ; Loop control is INX/BNE and the addend shift is LDA/STA: none of
        ; them touch C. Do NOT use CPX/CPY between the ADCs: a compare
        ; clobbers C and drops the carry (c64-nist-curves shipped exactly
        ; that bug in this counter).
        ldy #8
@rep:   lda sha2_len+0
        sta sha2_kptr+0
        lda sha2_len+1
        sta sha2_kptr+1
        clc
        ldx #$F0                ; X = $F0..$FF -> total_bits+0 .. +15
@rip:   lda total_bits-$F0, x
        adc sha2_kptr+0
        sta total_bits-$F0, x
        lda sha2_kptr+1         ; addend >>= 8
        sta sha2_kptr+0
        lda #0
        sta sha2_kptr+1
        inx
        bne @rip
        dey
        bne @rep

@loop:  lda sha2_len+0
        ora sha2_len+1
        beq @done
        ldy #0
        lda (sha2_src), y
        ldx blen
        sta blk, x
        inx
        stx blen
        inc sha2_src+0
        bne :+
        inc sha2_src+1
:       lda sha2_len+0
        bne :+
        dec sha2_len+1
:       dec sha2_len+0
        cpx #128
        bne @loop
        jsr compress
        lda #0
        sta blen
        beq @loop               ; always
@done:  rts

; -----------------------------------------------------------------------------
; final
; -----------------------------------------------------------------------------
sha384_final:
        jsr pad_and_compress
        ldx #48
        bne emit_digest         ; always
sha512_final:
        jsr pad_and_compress
        ldx #64
emit_digest:
        ; digest[j] = H[j XOR 7], j = X-1 .. 0: LE words out as BE bytes.
@o:     dex
        txa
        eor #7
        tay
        lda H, y
        sta sha512_digest, x
        txa
        bne @o
        rts

; FIPS 180-4 §5.1.2: $80, zeros, then the 128-bit BE bit length in the last
; 16 bytes of the final block; an extra block when the $80 lands at 112+.
pad_and_compress:
        cld                     ; both finals enter here: binary ADC in compress
        ldx blen
        lda #$80
@fill:  sta blk, x              ; $80 at blk[blen], zeros up to blk[127]
        lda #0
        inx
        bpl @fill
        lda blen
        cmp #112                ; message bytes 0..111 here: the tail fits
        bcc @tail
        jsr compress
        lda #0                  ; compress may have destroyed blk: clear it
        ldx #111
@z:     sta blk, x
        dex
        bpl @z
@tail:  ldx #15
        ldy #0
@t:     lda total_bits, x       ; LE counter -> BE bytes 112..127
        sta blk+112, y
        iny
        dex
        bpl @t
        jmp compress
