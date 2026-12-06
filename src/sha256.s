.setcpu "6502"

; ===========================================================================
; sha256.s -- SHA-256 (FIPS 180-4 §6.2), streaming, one profile.
;
; Written for c64-https's TLS handshake path, where it replaces that
; project's sha256.s (adapted from c64-aes256-ecdsa): same algorithm, a
; streaming API instead of a one-shot 255-byte hash, a block-level entry for
; HMAC, no data-dependent branches, and smaller (see README.md for the
; measured comparison).
;
; ABI (A/X/Y and flags clobbered by every routine; not re-entrant):
;
;   sha256_init
;       Start a hash: chaining value = IV, length = 0, block buffer empty.
;   sha256_update
;       Absorb sha2_len (16-bit ZP, 0..65535) bytes from (sha2_src).
;       On return sha2_src has advanced past the data and sha2_len = 0.
;       Any number of calls, any lengths (0 is a no-op).
;   sha256_final
;       Pad, compress, write the 32-byte big-endian digest to sha256_digest.
;       Call sha256_init before hashing again.
;   sha256_compress                       (the block-level entry, for HMAC)
;       Absorb the 64 bytes the caller has written to sha256_block, exactly
;       as if they had been passed to sha256_update: compresses them into
;       the chaining value and counts them in the message length.
;       PRECONDITION: no partial block is buffered, i.e. the bytes absorbed
;       since sha256_init are a multiple of 64 (true right after init, and
;       after any sequence of compress calls and updates totalling a
;       multiple of 64). sha256_block IS the update buffer, so writing it
;       while a partial block is buffered has already overwritten buffered
;       input; in that case sha256_compress returns C=1 and changes nothing
;       else (the hash in progress is lost: call sha256_init). On success it
;       returns C=0. It destroys the contents of sha256_block.
;       HMAC-SHA256(K, m) for a 64-byte key block:
;           init; sha256_block = K^ipad; compress; update(m); final -> inner
;           init; sha256_block = K^opad; compress; update(inner); final
;   sha256_block    64 B   (BSS)  the block buffer, wire (big-endian) order
;   sha256_digest   32 B   (BSS)  valid from sha256_final until the next one
;
; ZP: sha2_src, sha2_len only. All other state is in LIB_SHA2_SHA256_BSS.
;
; Decimal mode: update, final and compress (the entries that reach ADC) begin
; with CLD, so a caller that left D set still gets binary arithmetic (1 B,
; 2 cy each; tools/test_sha256.py group `decimal`). init does no arithmetic.
; D is left clear on return.
;
; Storage: on-chip words (chaining value, a..h, schedule, temporaries) are
; LITTLE-ENDIAN within the 32-bit word, matching 6502 ADC carry order. The
; block is byte-reversed word by word in place at the start of compression;
; the digest is written big-endian: digest[j] = H[j XOR 3].
;
; Design (same shape as the SHA-512 compact profile, src/sha512_compact.s):
;   * One workspace `ws` (104 B) holds every word a round touches, so the
;     32-bit helpers take two 8-bit offsets (X = destination, Y = source):
;        ws+  0 .. 31   V: working variables a..h, rotating (see below)
;        ws+ 32 .. 95   sha256_block, reused in place as the rolling schedule
;                       W[t mod 16] (FIPS 180-4 §6.2.2 with a 16-word buffer)
;        ws+ 96 .. 99   R: rotate register
;        ws+100 ..103   S: accumulator
;   * The a..h shift is a pointer move: letter k lives at V[(p + 4k) mod 32]
;     and each round does p -= 4. 64 rounds is a multiple of 8, so the
;     letters are back in place for H += V.
;   * T1/T2 are never materialised: T1 accumulates into h's slot, then
;     d += h, then h += Sigma0(a) + Maj(a,b,c), and the pointer move renames
;     h to a.
;   * Ch = g ^ (e & (f ^ g));  Maj = b ^ ((a ^ b) & (c ^ b)).
;   * Each sigma is three ROTR/SHR terms: the first is copied into S, the
;     other two are XORed into it. A term is a byte
;     move count plus a bit count; a ROTR whose bit remainder is above 4 is
;     done as one more byte move and a ROTL by 8 - remainder. Rotations are
;     chained (ROTR 2, then 11 more, then 9 more for Sigma0); an SHR term
;     restarts from a fresh copy of x. The table is built by macro from the
;     FIPS rotation amounts.
;
; Timing: no branch depends on message bytes or hash state. Branches test
; lengths, loop indices, the round number, and the rotate descriptors (ROM
; constants). No table is indexed by data: K is indexed by the round number.
; ===========================================================================

.export sha256_init, sha256_update, sha256_final, sha256_compress
.export sha256_digest, sha256_block

.importzp sha2_src, sha2_len

V_OFF   = 0
W_OFF   = 32
R_OFF   = 96
S_OFF   = 100
WS_SIZE = 104

; sig_desc row offsets
D_SIG0 = 0              ; Sigma0: ROTR 2, 13, 22
D_SIG1 = 3              ; Sigma1: ROTR 6, 11, 25
D_sig0 = 6              ; sigma0: ROTR 7, 18, SHR 3
D_sig1 = 9              ; sigma1: ROTR 17, 19, SHR 10

; ---------------------------------------------------------------------------
.segment "LIB_SHA2_SHA256_BSS"

ws:            .res WS_SIZE
sha256_h:      .res 32  ; chaining value H0..H7, LE words (not exported)
total_bits:    .res 8   ; message length in bits, 64-bit LE
blen:          .res 1   ; bytes buffered in sha256_block (0..63)
t_idx:         .res 1   ; round 0..63
p_off:         .res 1   ; offset of `a` in V (multiple of 4)
rmode:         .res 1   ; rotR: current descriptor
sg_src:        .res 1   ; sigma: ws offset of x
sg_desc:       .res 1   ; sigma: next descriptor index
sg_n:          .res 1   ; sigma: terms left
sha256_digest: .res 32

sha256_block = ws + W_OFF
blk          = sha256_block

; ---------------------------------------------------------------------------
.segment "LIB_SHA2_SHA256_CODE"

sha256_init:
        ldx #31
@iv:    lda sha256_iv_table, x
        sta sha256_h, x
        dex
        bpl @iv
        lda #0
        sta blen
        ldx #7
@z:     sta total_bits, x
        dex
        bpl @z
        rts

; ---------------------------------------------------------------------------
sha256_compress:
        cld                     ; binary ADC whatever the caller left in D
        lda blen
        beq @ok
        sec                     ; partial block buffered: refuse
        rts
@ok:    lda #64
        ldx #0
        jsr add_bits
        jsr compress
        clc
        rts

; add_bits -- total_bits += 8 * (X:A), a 16-bit byte count.
; The addend is built as 8 bytes in R:S (free outside compression) and added
; in ONE loop over all eight counter bytes, so every inter-byte carry goes
; through the same loop control. INX/BNE leave C alone. Do NOT use CPX/CPY
; between the ADCs: a compare clobbers C and drops the carry.
add_bits:
        sta ws+R_OFF+0
        stx ws+R_OFF+1
        lda #0
        ldx #5
@z:     sta ws+R_OFF+2, x       ; R+2 .. S+3
        dex
        bpl @z
        ldx #3
@sh:    asl ws+R_OFF+0          ; x 8
        rol ws+R_OFF+1
        rol ws+R_OFF+2
        dex
        bne @sh
        clc
        ldx #$F8                ; X = $F8..$FF -> byte 0..7
@add:   lda total_bits-$F8, x
        adc ws+R_OFF-$F8, x
        sta total_bits-$F8, x
        inx
        bne @add
        rts

; ---------------------------------------------------------------------------
sha256_update:
        cld                     ; binary ADC whatever the caller left in D
        lda sha2_len+0
        ldx sha2_len+1
        jsr add_bits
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
        cpx #64
        bne @loop
        jsr compress
        lda #0
        sta blen
        beq @loop               ; always
@done:  rts

; ---------------------------------------------------------------------------
; final: FIPS 180-4 §5.1.1 padding -- $80, zeros, 64-bit BE bit length in the
; last 8 bytes; an extra block when the $80 lands at byte 56 or later.
sha256_final:
        cld                     ; binary ADC whatever the caller left in D
        ldx blen
        lda #$80
@fill:  sta blk, x
        lda #0
        inx
        cpx #64
        bne @fill
        lda blen
        cmp #56
        bcc @tail
        jsr compress
        lda #0                  ; compress destroyed blk: clear bytes 0..55
        ldx #55
@z:     sta blk, x
        dex
        bpl @z
@tail:  ldx #7
        ldy #0
@t:     lda total_bits, x       ; LE counter -> BE bytes 56..63
        sta blk+56, y
        iny
        dex
        bpl @t
        jsr compress
        ldx #31                 ; digest[j] = H[j XOR 3]
@o:     txa
        eor #3
        tay
        lda sha256_h, y
        sta sha256_digest, x
        dex
        bpl @o
        rts

; ===========================================================================
; compress -- one block, blk (wire order) into sha256_h. Destroys blk.
; ===========================================================================
compress:
        ; blk -> W[0..15]: reverse each 4-byte word in place (swap j, j^3 for
        ; the two j of each word with bit 1 clear).
        ldx #0
@rv:    txa
        and #2
        bne @rvn
        txa
        eor #3
        tay
        lda blk, x
        pha
        lda blk, y
        sta blk, x
        pla
        sta blk, y
@rvn:   inx
        cpx #64
        bne @rv

        ldx #31                 ; a..h = H
@vh:    lda sha256_h, x
        sta ws+V_OFF, x
        dex
        bpl @vh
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
        jsr add4
@nosched:
        ; h += Sigma1(e)
        lda #16
        jsr voff
        ldx #D_SIG1
        jsr sigma
        jsr addS_h
        ; h += Ch(e,f,g) = g ^ (e & (f ^ g))
        lda #20
        jsr voff
        ldx #S_OFF
        jsr cp4
        lda #24
        jsr voff
        ldx #S_OFF
        jsr xor4
        lda #16
        jsr voff
        ldx #S_OFF
        jsr and4
        lda #24
        jsr voff
        ldx #S_OFF
        jsr xor4
        jsr addS_h
        ; h += K[t]
        lda t_idx
        asl a
        asl a
        tay
        lda sha256_k_table+0, y
        sta ws+S_OFF+0
        lda sha256_k_table+1, y
        sta ws+S_OFF+1
        lda sha256_k_table+2, y
        sta ws+S_OFF+2
        lda sha256_k_table+3, y
        sta ws+S_OFF+3
        jsr addS_h
        ; h += W[t]               (h now holds T1)
        lda #28
        jsr voff
        tax
        lda #0
        jsr woff
        jsr add4
        ; d += T1
        lda #12
        jsr voff
        tax
        lda #28
        jsr voff
        jsr add4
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
        jsr cp4
        lda #4
        jsr voff
        ldx #S_OFF
        jsr xor4
        lda #8
        jsr voff
        ldx #R_OFF
        jsr cp4
        lda #4
        jsr voff
        ldx #R_OFF
        jsr xor4
        ldx #S_OFF
        ldy #R_OFF
        jsr and4
        lda #4
        jsr voff
        ldx #S_OFF
        jsr xor4
        jsr addS_h
        ; rename: h becomes a, a becomes b, ...
        lda p_off
        sec
        sbc #4
        and #31
        sta p_off
        inc t_idx
        lda t_idx
        cmp #64
        beq @fin
        jmp @round

@fin:   ; H += a..h (p_off is back to 0). C is cleared at each word start;
        ; the loop control (AND, TXA/EOR) leaves C alone inside a word.
        ldx #0
@hv:    txa
        and #3
        bne @nc
        clc
@nc:    lda sha256_h, x
        adc ws+V_OFF, x
        sta sha256_h, x
        inx
        txa
        eor #32
        bne @hv
        rts

; ---------------------------------------------------------------------------
; Offsets. voff: A = 4k (k = 0 for a .. 7 for h) -> A = Y = ws offset of the
; letter. woff: A = d -> A = Y = ws offset of W[(t + d) mod 16].
; ---------------------------------------------------------------------------
voff:   clc
        adc p_off
        and #31
        tay
        rts

woff:   clc
        adc t_idx
        and #15
        asl a
        asl a                   ; <= 60, so C = 0
        adc #W_OFF
        tay
        rts

addS_h: lda #28                 ; h += S
        jsr voff
        tax
        ldy #S_OFF
        jmp add4

addS_wt:
        lda #0                  ; W[t] += S
        jsr woff
        tax
        ldy #S_OFF
        jmp add4

; ---------------------------------------------------------------------------
; 32-bit helpers on ws: X = destination offset, Y = source offset. Unrolled.
; ---------------------------------------------------------------------------
cp4:    lda ws+0, y
        sta ws+0, x
        lda ws+1, y
        sta ws+1, x
        lda ws+2, y
        sta ws+2, x
        lda ws+3, y
        sta ws+3, x
        rts

xor4:   lda ws+0, x
        eor ws+0, y
        sta ws+0, x
        lda ws+1, x
        eor ws+1, y
        sta ws+1, x
        lda ws+2, x
        eor ws+2, y
        sta ws+2, x
        lda ws+3, x
        eor ws+3, y
        sta ws+3, x
        rts

and4:   lda ws+0, x
        and ws+0, y
        sta ws+0, x
        lda ws+1, x
        and ws+1, y
        sta ws+1, x
        lda ws+2, x
        and ws+2, y
        sta ws+2, x
        lda ws+3, x
        and ws+3, y
        sta ws+3, x
        rts

add4:   clc
        lda ws+0, x
        adc ws+0, y
        sta ws+0, x
        lda ws+1, x
        adc ws+1, y
        sta ws+1, x
        lda ws+2, x
        adc ws+2, y
        sta ws+2, x
        lda ws+3, x
        adc ws+3, y
        sta ws+3, x
        rts

; ---------------------------------------------------------------------------
; sigma -- S = f(x) for x at ws+Y, f given by the 3-byte row at sig_desc+X.
; ---------------------------------------------------------------------------
sigma:  sty sg_src
        stx sg_desc
        ldx #R_OFF              ; R = x
        jsr cp4
        lda #3
        sta sg_n
@term:  ldx sg_desc
        inc sg_desc
        lda sig_desc, x
        bpl @rot
        pha                     ; SHR term: start again from x
        ldy sg_src
        ldx #R_OFF
        jsr cp4
        pla
@rot:   jsr rotR
        ldx #S_OFF
        ldy #R_OFF
        lda sg_n                ; first term: S = R; later terms: S ^= R
        cmp #3
        bne @x
        jsr cp4
        bcs @nx                 ; always: C = 1 from the CMP, cp4 keeps it
@x:     jsr xor4
@nx:    dec sg_n
        bne @term
        rts

; ---------------------------------------------------------------------------
; rotR -- R = ROTR/ROTL/SHR of R in place, per descriptor A:
;   bit 7    SHR: bytes and bits shift toward the LSB, zeros enter at the top
;   bit 6    the bit steps rotate LEFT (ROTR n done as bytes+1, ROTL 8-r)
;   bits 5-4 whole-byte steps toward the LSB (0..3)
;   bits 2-0 bit steps (0..7)
; ---------------------------------------------------------------------------
rotR:   sta rmode
        lsr a
        lsr a
        lsr a
        lsr a
        and #3
        beq @bits
        tay
@byte:  lda ws+R_OFF+0          ; byte 0 wraps to byte 3 (ROTR) ...
        bit rmode
        bpl @keep
        lda #0                  ; ... or is dropped (SHR)
@keep:  ldx ws+R_OFF+1
        stx ws+R_OFF+0
        ldx ws+R_OFF+2
        stx ws+R_OFF+1
        ldx ws+R_OFF+3
        stx ws+R_OFF+2
        sta ws+R_OFF+3
        dey
        bne @byte
@bits:  lda rmode
        and #7
        beq @done
        tay
        bit rmode
        bvs @left
        bmi @shr
@right: lda ws+R_OFF+0          ; C = bit 0, the bit that wraps (ROTR)
        lsr a
        ror ws+R_OFF+3
        ror ws+R_OFF+2
        ror ws+R_OFF+1
        ror ws+R_OFF+0
        dey
        bne @right
        rts
@shr:   lsr ws+R_OFF+3          ; SHR: LSR puts a zero in at the top
        ror ws+R_OFF+2
        ror ws+R_OFF+1
        ror ws+R_OFF+0
        dey
        bne @shr
        rts
@left:  lda ws+R_OFF+3          ; C = bit 31, the bit that wraps (ROTL)
        asl a
        rol ws+R_OFF+0
        rol ws+R_OFF+1
        rol ws+R_OFF+2
        rol ws+R_OFF+3
        dey
        bne @left
@done:  rts

; ===========================================================================
.segment "LIB_SHA2_SHA256_RODATA"

; One rotate descriptor per sigma term (format above). ROT n is a further
; ROTR by n of the running R; SHR n is an SHR by n of a fresh copy of x.
.macro ROT n
  .if (n & 7) > 4
        .byte ((((n >> 3) + 1) & 3) << 4) | (8 - (n & 7)) | $40
  .else
        .byte ((n >> 3) << 4) | (n & 7)
  .endif
.endmacro
.macro SHR n
        .byte $80 | ((n >> 3) << 4) | (n & 7)
.endmacro

sig_desc:
        ROT 2                   ; Sigma0: ROTR 2
        ROT 11                  ;         ROTR 13 = 2 + 11
        ROT 9                   ;         ROTR 22 = 13 + 9
        ROT 6                   ; Sigma1: ROTR 6
        ROT 5                   ;         ROTR 11 = 6 + 5
        ROT 14                  ;         ROTR 25 = 11 + 14
        ROT 7                   ; sigma0: ROTR 7
        ROT 11                  ;         ROTR 18 = 7 + 11
        SHR 3                   ;         SHR 3
        ROT 17                  ; sigma1: ROTR 17
        ROT 2                   ;         ROTR 19 = 17 + 2
        SHR 10                  ;         SHR 10

        .include "sha256_consts.inc"   ; IV, then K (K is last)
sha256_k_table_end:     ; tools/measure_footprint.py measures the §8.4 row

.assert WS_SIZE <= 256, error, "SHA-256 workspace must fit an 8-bit index"
.assert S_OFF + 4 = WS_SIZE, error, "workspace layout changed: recheck offsets"
.assert R_OFF + 4 = S_OFF, error, "add_bits uses R:S as one 8-byte addend"
