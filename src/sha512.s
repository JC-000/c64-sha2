.setcpu "6502"

; ===========================================================================
; sha512.s -- SHA-384 / SHA-512, FAST profile (the default).
;
; FIPS 180-4 §6.4 (SHA-512) and §6.5 (SHA-384 = SHA-512 compression with
; the §5.3.4 IV, output truncated to 384 bits). Ported from c64-nist-curves
; src/sha384.s (same round structure and rotate LUTs, ~5.2 KB code); see
; "Changes from the nist-curves port" below. The compact profile
; (src/sha512_compact.s, -D SHA2_COMPACT) exports the identical ABI.
;
; ABI (A/X/Y and flags clobbered by every routine; not re-entrant):
;
;   sha384_init / sha512_init
;       Reset the running state to the algorithm's IV.
;   sha384_update / sha512_update      (the same routine, two names)
;       Absorb sha2_len (16-bit ZP, 0..65535) bytes from (sha2_src).
;       On return sha2_src has advanced past the data and sha2_len = 0.
;       May be called any number of times, with any lengths (0 is a no-op).
;   sha384_final
;       Pad, compress, write the 48-byte big-endian digest to sha384_digest.
;   sha512_final
;       Pad, compress, write the 64-byte big-endian digest to sha512_digest.
;   sha384_digest = sha512_digest
;       ONE shared 64-byte buffer: SHA-384 fills bytes 0..47, SHA-512 all 64.
;       The digest stays valid until the next *_final call.
;   After a final, call an init before hashing again.
;
; Mixing: update/final do not know which algorithm init selected (the two
; differ only in IV and output length), so sha512_final after sha384_init
; returns a 64-byte value that is NOT any standard digest. Pair them.
;
; Endianness:
;   * On-chip 64-bit words (H, W, a..h, temps) are LITTLE-ENDIAN within the
;     word (byte 0 = LSB), matching 6502 ADC carry order.
;   * blk (the block buffer) holds input bytes in wire order (BE words);
;     compression byte-reverses each word into W[0..15].
;   * total_bits is kept LE; final writes it BE into blk[112..127].
;   * The digest is written BE: digest[j] = H[j XOR 7] (word-wise reverse).
;
; Timing: no branch depends on message or state bits. Loop and padding
; branches depend only on lengths and round indices. The rotate LUTs are
; indexed by data bytes; they are page-aligned (asserted at link) so no
; indexed read crosses a page, and on a 6502 an aligned abs,x read has a
; fixed cost whatever the index.
;
; Changes from the nist-curves port:
;   * Symbols renamed (sha2_ prefix; `sha_` is registered to nist-curves).
;   * The round index lived in the CODE segment (a writable .byte in code);
;     it is BSS here, so the code segment is never written.
;   * bit_rotr1 used `bcc` on the shifted-out bit, a data-dependent branch;
;     it now folds the bit back in branch-free.
;   * The 128-bit bit counter was incremented by 8 once per input byte (an
;     unrolled 16-byte chain, ~200 cycles/byte); it is now incremented by
;     8*sha2_len once per update call.
;   * SHA-512 added: a second IV and sha512_init / sha512_final, sharing all
;     other code with SHA-384.
; ===========================================================================

.export sha384_init, sha512_init
.export sha384_update, sha512_update
.export sha384_final, sha512_final
.export sha384_digest, sha512_digest

.importzp sha2_src, sha2_len, sha2_kptr, sha2_wptr

; ---------------------------------------------------------------------------
; RAM state
; ---------------------------------------------------------------------------
.segment "LIB_SHA2_SHA512_BSS"

H:          .res 64     ; H[0..7] chaining value, LE words
W:          .res 640    ; W[0..79] message schedule, LE words
V:          .res 64     ; working variables a..h, LE words
T:          .res 16     ; T1, T2
SCR:        .res 64     ; 8 x 8-byte helper slots
blk:        .res 128    ; current block, wire order
blen:       .res 1      ; bytes in blk, 0..127
total_bits: .res 16     ; message length in bits, 128-bit LE
t_idx:      .res 1      ; round / expansion index
sha384_digest:
sha512_digest:
            .res 64

s_in   = SCR +  0
s_out  = SCR +  8
s_tmp1 = SCR + 16
s_tmp2 = SCR + 24
s_tmp4 = SCR + 40
s_tmp5 = SCR + 48
s_tmp6 = SCR + 56

T1 = T + 0
T2 = T + 8

v_a = V +  0
v_b = V +  8
v_c = V + 16
v_d = V + 24
v_e = V + 32
v_f = V + 40
v_g = V + 48
v_h = V + 56

; ---------------------------------------------------------------------------
; 64-bit helpers (unrolled)
; ---------------------------------------------------------------------------
.macro copy64 dst, src
        .repeat 8, i
                lda src+i
                sta dst+i
        .endrepeat
.endmacro

.macro xor64 dst, src
        .repeat 8, i
                lda dst+i
                eor src+i
                sta dst+i
        .endrepeat
.endmacro

.macro add64 dst, src
        clc
        .repeat 8, i
                lda dst+i
                adc src+i
                sta dst+i
        .endrepeat
.endmacro

.segment "LIB_SHA2_SHA512_CODE"

; init / update / final / padding: shared verbatim with the compact profile.
.include "sha512_stream.inc"

; ===========================================================================
; compress -- one 128-byte block: blk (wire order) into H.
; ===========================================================================
compress:
        ; ---- W[0..15] = blk with each 8-byte word reversed
        ldx #0
@wc:    txa
        asl a
        asl a
        asl a
        tay
        .repeat 8, j
                lda blk + j, y
                sta W + (7 - j), y
        .endrepeat
        inx
        cpx #16
        bne @wc

        ; ---- W[16..79]; sha2_wptr = &W[t]
        lda #<(W + 128)
        sta sha2_wptr+0
        lda #>(W + 128)
        sta sha2_wptr+1
        lda #16
        sta t_idx
@expand:
        lda #<(0-16)            ; s_tmp1 = sigma1(W[t-2])
        ldx #>(0-16)
        jsr load_w_rel
        jsr sigma1_in
        lda #<(0-120)           ; s_tmp2 = sigma0(W[t-15])
        ldx #>(0-120)
        jsr load_w_rel
        jsr sigma0_in
        add64 s_tmp1, s_tmp2
        lda #<(0-56)            ; + W[t-7]
        ldx #>(0-56)
        jsr load_w_rel
        add64 s_tmp1, s_in
        lda #<(0-128)           ; + W[t-16]
        ldx #>(0-128)
        jsr load_w_rel
        add64 s_tmp1, s_in
        ldy #7
@sw:    lda s_tmp1, y
        sta (sha2_wptr), y
        dey
        bpl @sw
        clc
        lda sha2_wptr+0
        adc #8
        sta sha2_wptr+0
        bcc :+
        inc sha2_wptr+1
:       inc t_idx
        lda t_idx
        cmp #80
        beq @expanded
        jmp @expand
@expanded:

        ; ---- a..h = H
        ldx #63
@cv:    lda H, x
        sta V, x
        dex
        bpl @cv

        ; ---- 80 rounds; sha2_wptr = &W[t], sha2_kptr = &K[t]
        lda #<W
        sta sha2_wptr+0
        lda #>W
        sta sha2_wptr+1
        lda #<k_table
        sta sha2_kptr+0
        lda #>k_table
        sta sha2_kptr+1
        lda #0
        sta t_idx
@rnd:   jsr round
        clc
        lda sha2_wptr+0
        adc #8
        sta sha2_wptr+0
        bcc :+
        inc sha2_wptr+1
:       clc
        lda sha2_kptr+0
        adc #8
        sta sha2_kptr+0
        bcc :+
        inc sha2_kptr+1
:       inc t_idx
        lda t_idx
        cmp #80
        bne @rnd

        ; ---- H += a..h
        add64 H +  0, v_a
        add64 H +  8, v_b
        add64 H + 16, v_c
        add64 H + 24, v_d
        add64 H + 32, v_e
        add64 H + 40, v_f
        add64 H + 48, v_g
        add64 H + 56, v_h
        rts

; s_in = 8 bytes at sha2_wptr + signed16(A,X). Uses sha2_kptr as scratch
; (it is not live during expansion).
load_w_rel:
        clc
        adc sha2_wptr+0
        sta sha2_kptr+0
        txa
        adc sha2_wptr+1
        sta sha2_kptr+1
        ldy #7
@l:     lda (sha2_kptr), y
        sta s_in, y
        dey
        bpl @l
        rts

; ---------------------------------------------------------------------------
; round -- T1 = h + Sigma1(e) + Ch(e,f,g) + K[t] + W[t]
;          T2 = Sigma0(a) + Maj(a,b,c)
;          h=g g=f f=e e=d+T1 d=c c=b b=a a=T1+T2
; ---------------------------------------------------------------------------
round:
        copy64 s_in, v_e
        jsr Sigma1_in
        copy64 s_tmp4, s_tmp1

        .repeat 8, i            ; Ch = (e & f) ^ (~e & g)
                lda v_e + i
                and v_f + i
                sta s_tmp5 + i
        .endrepeat
        .repeat 8, i
                lda v_e + i
                eor #$ff
                and v_g + i
                sta s_tmp6 + i
        .endrepeat
        xor64 s_tmp5, s_tmp6

        copy64 T1, v_h
        add64 T1, s_tmp4
        add64 T1, s_tmp5

        clc                     ; T1 += K[t]  (unrolled: keeps C live)
        .repeat 8, i
                ldy #i
                lda (sha2_kptr), y
                adc T1 + i
                sta T1 + i
        .endrepeat
        clc                     ; T1 += W[t]
        .repeat 8, i
                ldy #i
                lda (sha2_wptr), y
                adc T1 + i
                sta T1 + i
        .endrepeat

        copy64 s_in, v_a
        jsr Sigma0_in
        copy64 T2, s_tmp1

        .repeat 8, i            ; Maj = (a&b) ^ (a&c) ^ (b&c)
                lda v_a + i
                and v_b + i
                sta s_tmp4 + i
        .endrepeat
        .repeat 8, i
                lda v_a + i
                and v_c + i
                sta s_tmp5 + i
        .endrepeat
        .repeat 8, i
                lda v_b + i
                and v_c + i
                sta s_tmp6 + i
        .endrepeat
        xor64 s_tmp4, s_tmp5
        xor64 s_tmp4, s_tmp6
        add64 T2, s_tmp4

        copy64 v_h, v_g
        copy64 v_g, v_f
        copy64 v_f, v_e
        copy64 v_e, v_d
        add64 v_e, T1
        copy64 v_d, v_c
        copy64 v_c, v_b
        copy64 v_b, v_a
        copy64 v_a, T1
        add64 v_a, T2
        rts

; ---------------------------------------------------------------------------
; sigma functions: input s_in, scratch s_out.
; ---------------------------------------------------------------------------
sigma0_in:                      ; ROTR1 ^ ROTR8 ^ SHR7 -> s_tmp2
        jsr rotr_1
        copy64 s_tmp2, s_out
        jsr rotr_8
        xor64 s_tmp2, s_out
        jsr shr_7
        xor64 s_tmp2, s_out
        rts

sigma1_in:                      ; ROTR19 ^ ROTR61 ^ SHR6 -> s_tmp1
        jsr rotr_19
        copy64 s_tmp1, s_out
        jsr rotr_61
        xor64 s_tmp1, s_out
        jsr shr_6
        xor64 s_tmp1, s_out
        rts

Sigma0_in:                      ; ROTR28 ^ ROTR34 ^ ROTR39 -> s_tmp1
        jsr rotr_28
        copy64 s_tmp1, s_out
        jsr rotr_34
        xor64 s_tmp1, s_out
        jsr rotr_39
        xor64 s_tmp1, s_out
        rts

Sigma1_in:                      ; ROTR14 ^ ROTR18 ^ ROTR41 -> s_tmp1
        jsr rotr_14
        copy64 s_tmp1, s_out
        jsr rotr_18
        xor64 s_tmp1, s_out
        jsr rotr_41
        xor64 s_tmp1, s_out
        rts

; ---------------------------------------------------------------------------
; Rotates. ROTR(x, 8q + r): byte rotate by q, bit rotate by r.
; r = 1 uses the LSR/ROR chain (cheaper than the LUT pair for one bit);
; r = 0 is byte-only; r in 2..7 uses the fused two-LUT body.
; ---------------------------------------------------------------------------
.macro byte_rotr_q q
        .repeat 8, i
                lda s_in + ((i + q) .mod 8)
                sta s_out + i
        .endrepeat
.endmacro

; out[i] = lo_r[in[(i+q)%8]] | hi_r[in[(i+q+1)%8]]
.macro rotr_lut_body q, lo_tbl, hi_tbl
        .repeat 8, i
                ldx s_in + ((i + q) .mod 8)
                lda lo_tbl, x
                ldx s_in + ((i + q + 1) .mod 8)
                ora hi_tbl, x
                sta s_out + i
        .endrepeat
.endmacro

; SHR by r in 1..7 (zero fill at the MSB end)
.macro shr_lut_body lo_tbl, hi_tbl
        .repeat 7, i
                ldx s_in + i
                lda lo_tbl, x
                ldx s_in + (i + 1)
                ora hi_tbl, x
                sta s_out + i
        .endrepeat
        ldx s_in + 7
        lda lo_tbl, x
        sta s_out + 7
.endmacro

; In-place ROTR-by-1 of s_out, branch-free. The LSR/ROR chain leaves the
; wrapped bit (old bit 0) in C; ROR A moves it to bit 7 of A, which is then
; ORed into the top byte. (The nist-curves original used `bcc` here: a
; branch on a data bit.)
bit_rotr1:
        lsr s_out + 7
        ror s_out + 6
        ror s_out + 5
        ror s_out + 4
        ror s_out + 3
        ror s_out + 2
        ror s_out + 1
        ror s_out + 0
        lda #0
        ror a
        ora s_out + 7
        sta s_out + 7
        rts

rotr_1:
        byte_rotr_q 0
        jmp bit_rotr1
rotr_8:
        byte_rotr_q 1
        rts
rotr_14:
        rotr_lut_body 1, lo_6_tbl, hi_6_tbl
        rts
rotr_18:
        rotr_lut_body 2, lo_2_tbl, hi_2_tbl
        rts
rotr_19:
        rotr_lut_body 2, lo_3_tbl, hi_3_tbl
        rts
rotr_28:
        rotr_lut_body 3, lo_4_tbl, hi_4_tbl
        rts
rotr_34:
        rotr_lut_body 4, lo_2_tbl, hi_2_tbl
        rts
rotr_39:
        rotr_lut_body 4, lo_7_tbl, hi_7_tbl
        rts
rotr_41:
        byte_rotr_q 5
        jmp bit_rotr1
rotr_61:
        rotr_lut_body 7, lo_5_tbl, hi_5_tbl
        rts
shr_6:
        shr_lut_body lo_6_tbl, hi_6_tbl
        rts
shr_7:
        shr_lut_body lo_7_tbl, hi_7_tbl
        rts

; ===========================================================================
; Constants. 64-bit values stored LE within the word; the comment is the
; FIPS 180-4 big-endian form.
; ===========================================================================
.segment "LIB_SHA2_SHA512_RODATA"

        .include "sha512_iv.inc"

k_table:
        .include "sha512_k.inc"
k_table_end:            ; tools/measure_footprint.py measures the §8.4 row

; ===========================================================================
; Within-byte shift LUTs for the fused rotates, k in 2..7:
;   lo_k[b] = b >> k,   hi_k[b] = (b << (8-k)) & $ff
; ===========================================================================
.segment "LIB_SHA2_SHA512_TABLES"

lo_2_tbl:
        .repeat 256, i
                .byte (i >> 2) & $ff
        .endrepeat
hi_2_tbl:
        .repeat 256, i
                .byte (i << 6) & $ff
        .endrepeat
lo_3_tbl:
        .repeat 256, i
                .byte (i >> 3) & $ff
        .endrepeat
hi_3_tbl:
        .repeat 256, i
                .byte (i << 5) & $ff
        .endrepeat
lo_4_tbl:
        .repeat 256, i
                .byte (i >> 4) & $ff
        .endrepeat
hi_4_tbl:
        .repeat 256, i
                .byte (i << 4) & $ff
        .endrepeat
lo_5_tbl:
        .repeat 256, i
                .byte (i >> 5) & $ff
        .endrepeat
hi_5_tbl:
        .repeat 256, i
                .byte (i << 3) & $ff
        .endrepeat
lo_6_tbl:
        .repeat 256, i
                .byte (i >> 6) & $ff
        .endrepeat
hi_6_tbl:
        .repeat 256, i
                .byte (i << 2) & $ff
        .endrepeat
lo_7_tbl:
        .repeat 256, i
                .byte (i >> 7) & $ff
        .endrepeat
hi_7_tbl:
        .repeat 256, i
                .byte (i << 1) & $ff
        .endrepeat

; Each table's page alignment, asserted at link on the RESOLVED address.
; Only the first is aligned by the segment's `align = $100`; the other
; eleven are aligned by derivation (each is exactly 256 bytes). These catch
; a consumer cfg that drops the align, or a future edit that inserts bytes.
; `lderror`: the addresses are relocatable, so ca65 must defer to ld65.
.assert (lo_2_tbl & $00ff) = 0, lderror, "lo_2_tbl must be page-aligned (LIB_SHA2_SHA512_TABLES needs align = $100)"
.assert (hi_2_tbl & $00ff) = 0, lderror, "hi_2_tbl must be page-aligned"
.assert (lo_3_tbl & $00ff) = 0, lderror, "lo_3_tbl must be page-aligned"
.assert (hi_3_tbl & $00ff) = 0, lderror, "hi_3_tbl must be page-aligned"
.assert (lo_4_tbl & $00ff) = 0, lderror, "lo_4_tbl must be page-aligned"
.assert (hi_4_tbl & $00ff) = 0, lderror, "hi_4_tbl must be page-aligned"
.assert (lo_5_tbl & $00ff) = 0, lderror, "lo_5_tbl must be page-aligned"
.assert (hi_5_tbl & $00ff) = 0, lderror, "hi_5_tbl must be page-aligned"
.assert (lo_6_tbl & $00ff) = 0, lderror, "lo_6_tbl must be page-aligned"
.assert (hi_6_tbl & $00ff) = 0, lderror, "hi_6_tbl must be page-aligned"
.assert (lo_7_tbl & $00ff) = 0, lderror, "lo_7_tbl must be page-aligned"
.assert (hi_7_tbl & $00ff) = 0, lderror, "hi_7_tbl must be page-aligned"
