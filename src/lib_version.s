; =============================================================================
; lib_version.s - c64-sha2 library version constants (c64-lib-contract §1)
;
; Consumers import these for link-time compatibility checks. An .import'ed
; symbol has no value until link, so gate with .assert / lderror, never with
; .if / .error (which fails to assemble with "Constant expression expected"):
;
;   .import LIB_SHA2_ABI_VERSION
;   .assert LIB_SHA2_ABI_VERSION = 2, lderror, "c64-sha2 exported-surface generation changed; re-check the integration"
;
; ABI_VERSION is a generation counter for the exported surface, starting at 1
; and independent of MAJOR (§1, §7). Bump it in the commit that causes a
; break, and record the reason on a line below in the form
;   ; k -> k+1 (vX.Y.Z or issue #NNN) <reason>
;
; 1 -> 2 (issue #1) added exports sha256_ctx and SHA256_CTX_SIZE, and moved
;   sha256_block and the SHA-256 BSS layout so the stream state is one block.
;
; TU ISOLATION (§1, §6.1). This file exports the four version equates and
; nothing else, so importing any other library symbol can never drag them
; into a consumer's link.
;
; NO BARE FORMS. §1 requires the unprefixed LIB_VERSION_* / LIB_ABI_VERSION
; aliases of libraries that have released consumers, and its zero-consumer
; carve-out says a library onboarding with none SHOULD NOT export them: they
; are spelled identically in every adopter, so exporting them adds a claimant
; to four colliding names while protecting no existing consumer. c64-sha2
; starts at 0.1.0 with no released consumer, so they are omitted. A library
; that omitted them while it had no consumer need not restore them later.
; =============================================================================

.setcpu "6502"

LIB_SHA2_VERSION_MAJOR = 0
LIB_SHA2_VERSION_MINOR = 2
LIB_SHA2_VERSION_PATCH = 0
LIB_SHA2_ABI_VERSION   = 2

; `: abs` is required (§1): the values fit in a byte, so ca65 would otherwise
; infer zeropage while a consumer's .import defaults to absolute, producing an
; "Address size mismatch" warning at every import site.
.export LIB_SHA2_VERSION_MAJOR: abs
.export LIB_SHA2_VERSION_MINOR: abs
.export LIB_SHA2_VERSION_PATCH: abs
.export LIB_SHA2_ABI_VERSION:   abs
