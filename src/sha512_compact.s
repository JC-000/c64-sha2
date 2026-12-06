.setcpu "6502"

; ===========================================================================
; sha512_compact.s -- SHA-384 / SHA-512, COMPACT profile (-D SHA2_COMPACT).
;
; Same ABI, same streaming / padding / output code (sha512_stream.inc), same
; constants (sha512_iv.inc, sha512_k.inc) as the fast profile; only the
; compression function differs. Built for consumers that hash a little data
; once and care about resident bytes, not cycles: no rotate LUTs, rolled
; rounds, a rolling 16-word schedule kept in the block buffer, and small
; generic 64-bit helpers. See README.md for the measured size and speed.
;
; Design:
;   * One workspace `ws` (208 B) holds every word the round touches, so the
;     64-bit helpers take two 8-bit offsets (X = destination, Y = source):
;        ws+  0 .. 63   V: working variables a..h, rotating (see below)
;        ws+ 64 ..191   blk / W: the block buffer, reused in place as the
;                       rolling schedule W[t mod 16] (FIPS 180-4 §6.4 with
;                       the 16-word circular buffer of §6.1.3's alternative)
;        ws+192 ..199   R: rotate register
;        ws+200 ..207   S: accumulator
;   * The a..h "shift" is a pointer move, not 56 bytes of copying: letter k
;     lives at V[(p + 8k) mod 64] and each round does p -= 8. 80 rounds is a
;     multiple of 8, so the letters are back in place for H += V.
;   * T1/T2 are never materialised: T1 is accumulated into h's slot
;     (h += Sigma1(e) + Ch(e,f,g) + K[t] + W[t]), then d += h, then
;     h += Sigma0(a) + Maj(a,b,c), and the pointer move renames h to a.
;   * Ch = g ^ (e & (f ^ g));  Maj = b ^ ((a ^ b) & (c ^ b)).
;   * Each sigma is three ROTR/SHR terms XORed into S. rotR performs a
;     rotate/shift of R in place: whole bytes by moving bytes, the remainder
;     one bit at a time. Terms are chained (ROTR 28, then 6 more, then 5 more
;     for Sigma0) to avoid re-rotating from scratch; an SHR term restarts
;     from a fresh copy of x.
;
; Timing: as for the fast profile, no branch depends on data. Branches in
; rotR test the term's mode byte (a constant from sig_desc), never data.
; There are no data-indexed tables at all in this profile.
; ===========================================================================

.export sha384_init, sha512_init
.export sha384_update, sha512_update
.export sha384_final, sha512_final
.export sha384_digest, sha512_digest

.importzp sha2_src, sha2_len, sha2_kptr

V_OFF   = 0
W_OFF   = 64
R_OFF   = 192
S_OFF   = 200
WS_SIZE = 208

; sig_desc row offsets
D_SIG0 = 0              ; Sigma0: ROTR 28, 34, 39
D_SIG1 = 3              ; Sigma1: ROTR 14, 18, 41
D_sig0 = 6              ; sigma0: ROTR 1, 8, SHR 7
D_sig1 = 9              ; sigma1: ROTR 19, 61, SHR 6

; ---------------------------------------------------------------------------
.segment "LIB_SHA2_SHA512_BSS"

ws:         .res WS_SIZE
H:          .res 64
total_bits: .res 16
blen:       .res 1
t_idx:      .res 1      ; round index 0..79
p_off:      .res 1      ; offset of `a` inside V (multiple of 8)
cnt:        .res 1      ; byte counter of the 64-bit helpers
rmode:      .res 1      ; rotR: bit 7 set = SHR (zero fill), clear = ROTR
sg_src:     .res 1      ; sigma: ws offset of x
sg_desc:    .res 1      ; sigma: next descriptor byte
sg_n:       .res 1      ; sigma: terms left
sha384_digest:
sha512_digest:
            .res 64

blk = ws + W_OFF

; ---------------------------------------------------------------------------
.segment "LIB_SHA2_SHA512_CODE"

.include "sha512_stream.inc"

; ===========================================================================
; compress -- one block, blk (wire order) into H. Destroys blk.
; ===========================================================================
compress:
        ; blk -> W[0..15]: reverse each 8-byte word in place (swap j, j^7
        ; for the four j with bit 2 clear).
        ldx #0
@rv:    txa
        and #4
        bne @rvn
        txa
        eor #7
        tay
        lda blk, x
        pha
        lda blk, y
        sta blk, x
        pla
        sta blk, y
@rvn:   inx
        bpl @rv

        ldx #63                 ; a..h = H
@vh:    lda H, x
        sta ws+V_OFF, x
        dex
        bpl @vh

        lda #<k_table
        sta sha2_kptr+0
        lda #>k_table
        sta sha2_kptr+1
        lda #0
        sta t_idx
        sta p_off

@round:
        lda t_idx
        cmp #16
        bcc @nosched
        ; W[t] (slot t mod 16, holding W[t-16]) += sigma1(W[t-2]) + W[t-7]
        ;                                          + sigma0(W[t-15])
        lda #14
        jsr woff
        ldx #D_sig1
        jsr sigma
        jsr addS_wt
        lda #1
        jsr woff
        ldx #D_sig0
        jsr sigma
        jsr addS_wt
        lda #0
        jsr woff
        tax
        lda #9
        jsr woff
        jsr add8
@nosched:
        ; h += Sigma1(e)
        lda #32
        jsr voff
        ldx #D_SIG1
        jsr sigma
        jsr addS_h
        ; h += Ch(e,f,g) = g ^ (e & (f ^ g))
        lda #40
        jsr voff
        ldx #S_OFF
        jsr cp8
        lda #48
        jsr voff
        ldx #S_OFF
        jsr xor8
        lda #32
        jsr voff
        ldx #S_OFF
        jsr and8
        lda #48
        jsr voff
        ldx #S_OFF
        jsr xor8
        jsr addS_h
        ; h += K[t]
        ldy #7
@k:     lda (sha2_kptr), y
        sta ws+S_OFF, y
        dey
        bpl @k
        jsr addS_h
        clc
        lda sha2_kptr+0
        adc #8
        sta sha2_kptr+0
        bcc :+
        inc sha2_kptr+1
:       ; h += W[t]               (h now holds T1)
        lda #56
        jsr voff
        tax
        lda #0
        jsr woff
        jsr add8
        ; d += T1
        lda #24
        jsr voff
        tax
        lda #56
        jsr voff
        jsr add8
        ; h += Sigma0(a)
        lda #0
        jsr voff
        ldx #D_SIG0
        jsr sigma
        jsr addS_h
        ; h += Maj(a,b,c) = b ^ ((a ^ b) & (c ^ b))
        lda #0
        jsr voff
        ldx #S_OFF
        jsr cp8
        lda #8
        jsr voff
        ldx #S_OFF
        jsr xor8
        lda #16
        jsr voff
        ldx #R_OFF
        jsr cp8
        lda #8
        jsr voff
        ldx #R_OFF
        jsr xor8
        ldx #S_OFF
        ldy #R_OFF
        jsr and8
        lda #8
        jsr voff
        ldx #S_OFF
        jsr xor8
        jsr addS_h
        ; rename: h becomes a, a becomes b, ...
        lda p_off
        sec
        sbc #8
        and #63
        sta p_off
        inc t_idx
        lda t_idx
        cmp #80
        beq @fin
        jmp @round

@fin:   ; H += a..h (p_off is back to 0). C is cleared at each word start;
        ; the loop control (AND, TXA/EOR) leaves C alone inside a word.
        ldx #0
@hv:    txa
        and #7
        bne @nc
        clc
@nc:    lda H, x
        adc ws+V_OFF, x
        sta H, x
        inx
        txa
        eor #64
        bne @hv
        rts

; ---------------------------------------------------------------------------
; Offsets. voff: A = 8k (k = 0 for a .. 7 for h) -> A = Y = ws offset of the
; letter. woff: A = d -> A = Y = ws offset of W[(t + d) mod 16].
; ---------------------------------------------------------------------------
voff:   clc
        adc p_off
        and #63
        tay
        rts

woff:   clc
        adc t_idx
        and #15
        asl a
        asl a
        asl a                   ; <= 120, so C = 0
        adc #W_OFF
        tay
        rts

addS_h: lda #56                 ; h += S
        jsr voff
        tax
        ldy #S_OFF
        jmp add8

addS_wt:
        lda #0                  ; W[t] += S
        jsr woff
        tax
        ldy #S_OFF
        jmp add8

; ---------------------------------------------------------------------------
; 64-bit helpers on ws: X = destination offset, Y = source offset.
; Loop control is DEC/BNE on `cnt`, which leaves C alone (add8 needs that).
; ---------------------------------------------------------------------------
cp8:    lda #8
        sta cnt
@l:     lda ws, y
        sta ws, x
        inx
        iny
        dec cnt
        bne @l
        rts

xor8:   lda #8
        sta cnt
@l:     lda ws, x
        eor ws, y
        sta ws, x
        inx
        iny
        dec cnt
        bne @l
        rts

and8:   lda #8
        sta cnt
@l:     lda ws, x
        and ws, y
        sta ws, x
        inx
        iny
        dec cnt
        bne @l
        rts

add8:   lda #8
        sta cnt
        clc
@l:     lda ws, x
        adc ws, y
        sta ws, x
        inx
        iny
        dec cnt
        bne @l
        rts

; ---------------------------------------------------------------------------
; sigma -- S = f(x) for x at ws+Y, f given by the 3-byte row at sig_desc+X.
; Each byte is one term: bit 7 clear = rotate the running R further by n
; (R starts as x); bit 7 set = SHR a fresh copy of x by n & $7f.
; ---------------------------------------------------------------------------
sigma:  sty sg_src
        stx sg_desc
        lda #0
        ldx #7
@z:     sta ws+S_OFF, x
        dex
        bpl @z
        ldx #R_OFF              ; R = x
        jsr cp8
        lda #3
        sta sg_n
@term:  ldx sg_desc
        inc sg_desc
        lda sig_desc, x
        bpl @rot
        pha
        ldy sg_src              ; SHR term: start again from x
        ldx #R_OFF
        jsr cp8
        pla
@rot:   jsr rotR
        ldx #S_OFF
        ldy #R_OFF
        jsr xor8
        dec sg_n
        bne @term
        rts

; ---------------------------------------------------------------------------
; rotR -- R = ROTR(R, n) or SHR(R, n), in place. A = n | ($80 for SHR).
; ---------------------------------------------------------------------------
rotR:   sta rmode
        and #$7f
        pha
        lsr a
        lsr a
        lsr a
        beq @bits
        tay                     ; whole-byte steps
@byte:  lda ws+R_OFF            ; byte 0 wraps to byte 7 (ROTR) ...
        bit rmode
        bpl @keep
        lda #0                  ; ... or is dropped (SHR)
@keep:  pha
        ldx #0
@bs:    lda ws+R_OFF+1, x
        sta ws+R_OFF, x
        inx
        cpx #7
        bne @bs
        pla
        sta ws+R_OFF+7
        dey
        bne @byte
@bits:  pla
        and #7
        beq @done
        tay
@bit:   lda ws+R_OFF            ; C = bit 0, the bit that wraps (ROTR)
        lsr a
        bit rmode               ; BIT leaves C alone
        bpl @r1
        clc                     ; SHR: a zero enters at the top
@r1:    ldx #7
@rr:    ror ws+R_OFF, x
        dex
        bpl @rr
        dey
        bne @bit
@done:  rts

; ===========================================================================
.segment "LIB_SHA2_SHA512_RODATA"

sig_desc:
        .byte 28, 6, 5                  ; Sigma0: 28, 34, 39
        .byte 14, 4, 23                 ; Sigma1: 14, 18, 41
        .byte 1, 7, $80 | 7             ; sigma0: 1, 8, SHR 7
        .byte 19, 42, $80 | 6           ; sigma1: 19, 61, SHR 6

        .include "sha512_iv.inc"

k_table:
        .include "sha512_k.inc"
k_table_end:            ; tools/measure_footprint.py measures the §8.4 row

; ws is indexed abs,x / abs,y with offsets up to WS_SIZE-1; the layout must
; fit one index range.
.assert WS_SIZE <= 256, error, "compact workspace must fit an 8-bit index"
.assert S_OFF + 8 = WS_SIZE, error, "workspace layout changed: recheck offsets"
