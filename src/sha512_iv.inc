; sha512_iv.inc -- initial hash values, 64-bit words LE within the word;
; comments give the FIPS 180-4 big-endian form. Row order is load-bearing:
; sha512_init copies bytes 0..63, sha384_init bytes 64..127
; (src/sha512_stream.inc). Shared verbatim by both profiles.
iv_table:
        ; SHA-512, FIPS 180-4 §5.3.5
        .byte $08, $c9, $bc, $f3, $67, $e6, $09, $6a   ; 6a09e667f3bcc908
        .byte $3b, $a7, $ca, $84, $85, $ae, $67, $bb   ; bb67ae8584caa73b
        .byte $2b, $f8, $94, $fe, $72, $f3, $6e, $3c   ; 3c6ef372fe94f82b
        .byte $f1, $36, $1d, $5f, $3a, $f5, $4f, $a5   ; a54ff53a5f1d36f1
        .byte $d1, $82, $e6, $ad, $7f, $52, $0e, $51   ; 510e527fade682d1
        .byte $1f, $6c, $3e, $2b, $8c, $68, $05, $9b   ; 9b05688c2b3e6c1f
        .byte $6b, $bd, $41, $fb, $ab, $d9, $83, $1f   ; 1f83d9abfb41bd6b
        .byte $79, $21, $7e, $13, $19, $cd, $e0, $5b   ; 5be0cd19137e2179
        ; SHA-384, FIPS 180-4 §5.3.4
        .byte $d8, $9e, $05, $c1, $5d, $9d, $bb, $cb   ; cbbb9d5dc1059ed8
        .byte $07, $d5, $7c, $36, $2a, $29, $9a, $62   ; 629a292a367cd507
        .byte $17, $dd, $70, $30, $5a, $01, $59, $91   ; 9159015a3070dd17
        .byte $39, $59, $0e, $f7, $d8, $ec, $2f, $15   ; 152fecd8f70e5939
        .byte $31, $0b, $c0, $ff, $67, $26, $33, $67   ; 67332667ffc00b31
        .byte $11, $15, $58, $68, $87, $4a, $b4, $8e   ; 8eb44a8768581511
        .byte $a7, $8f, $f9, $64, $0d, $2e, $0c, $db   ; db0c2e0d64f98fa7
        .byte $a4, $4f, $fa, $be, $1d, $48, $b5, $47   ; 47b5481dbefa4fa4
