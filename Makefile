# =============================================================================
# c64-sha2 Makefile  (ca65 / ld65 / ar65)
#
#   make                       archives + test PRGs (the default)
#   make lib                   build/lib/sha2.a                 everything, fast profile
#   make lib-sha512            build/lib/sha2-sha512.a          SHA-384/512, fast profile
#   make lib-sha512-compact    build/lib/sha2-sha512-compact.a  SHA-384/512, compact profile
#   make test-prgs             build/sha2-test-{fast,compact}.prg + labels
#   make test                  oracle suite, both profiles (VICE, needs the harness)
#   make bench                 cycles/block, both profiles (VICE, needs the harness)
#   make check-footprint       manifest figures vs measured archive spans (no VICE)
#   make clean
#
# Consumer defines (c64-lib-contract §6.2), kept in two variables:
#   CONTRACT_DEFINES     reaches EVERY translation unit of every archive
#   CONTRACT_ZP_DEFINES  reaches zp_config.s ONLY (the one TU that defines
#                        the slots); every other TU .importzp's them, and a
#                        -D of an imported name is "Symbol already defined"
# Values must be $-free: `0x50` or decimal. Through make, `$50` becomes 0.
#
# Room for SHA-256 (phase 1b): add src/sha256.s, a SHA256_MEMBERS list, a
# `sha256` variant (VDEFS -D SHA2_WITH_SHA256=1) and `lib-sha256`, and add
# sha256 + -D SHA2_WITH_SHA256=1 to the `full` variant so `make lib` stays
# "everything". Segment names LIB_SHA2_SHA256_* are reserved for it (§4
# per-variant segments).
# =============================================================================

CA65   ?= ca65
LD65   ?= ld65
AR65   ?= ar65
PYTHON ?= python3
# The test/bench tools need c64-test-harness, which bare python3 may lack:
# point this at a Python that has it (make test HARNESS_PYTHON=/path/python).
HARNESS_PYTHON ?= python3

SRC_DIR   := src
CFG_DIR   := cfg
TEST_DIR  := test
TOOLS_DIR := tools
BUILD_DIR ?= build
OBJ_DIR   := $(BUILD_DIR)/obj
LIB_DIR   := $(BUILD_DIR)/lib

CONTRACT_DEFINES    ?=
CONTRACT_ZP_DEFINES ?=

ASFLAGS := --cpu 6502 -g -I $(SRC_DIR)

# -----------------------------------------------------------------------------
# Archive variants. Each variant assembles every member it ships into its own
# object directory with its own switch set, so a manifest or zp_config object
# built for one archive can never end up in another (§6.4).
# -----------------------------------------------------------------------------
VARIANTS := full sha512 sha512-compact

VDEFS_full           := -D SHA2_WITH_SHA512=1
VDEFS_sha512         := -D SHA2_WITH_SHA512=1
VDEFS_sha512-compact := -D SHA2_WITH_SHA512=1 -D SHA2_COMPACT=1

COMMON_MEMBERS := lib_version zp_config lib_manifest precalc_manifest

MEMBERS_full           := $(COMMON_MEMBERS) sha512
MEMBERS_sha512         := $(COMMON_MEMBERS) sha512
MEMBERS_sha512-compact := $(COMMON_MEMBERS) sha512_compact

ARCHIVE_full           := $(LIB_DIR)/sha2.a
ARCHIVE_sha512         := $(LIB_DIR)/sha2-sha512.a
ARCHIVE_sha512-compact := $(LIB_DIR)/sha2-sha512-compact.a

ARCHIVES := $(foreach v,$(VARIANTS),$(ARCHIVE_$(v)))
SHIPPED  := $(LIB_DIR)/sha2-example.cfg

# -----------------------------------------------------------------------------
# Consumer-define staleness. The stamp holds the current CONTRACT_* text and
# is rewritten only when that text changes, so every object (which depends on
# it) reassembles exactly when a consumer's -D set changes and not otherwise.
# -----------------------------------------------------------------------------
FLAGS_STAMP := $(BUILD_DIR)/.contract_flags
FLAGS_TEXT  := CONTRACT_DEFINES=$(CONTRACT_DEFINES) CONTRACT_ZP_DEFINES=$(CONTRACT_ZP_DEFINES)

.PHONY: all lib lib-sha512 lib-sha512-compact test-prgs test test-fast \
        test-compact bench check-footprint clean FORCE

.DEFAULT_GOAL := all

all: $(ARCHIVES) $(SHIPPED) test-prgs

lib:                $(ARCHIVE_full) $(SHIPPED)
lib-sha512:         $(ARCHIVE_sha512) $(SHIPPED)
lib-sha512-compact: $(ARCHIVE_sha512-compact) $(SHIPPED)

$(BUILD_DIR) $(LIB_DIR) $(OBJ_DIR)/test $(foreach v,$(VARIANTS),$(OBJ_DIR)/$(v)):
	mkdir -p $@

$(FLAGS_STAMP): FORCE | $(BUILD_DIR)
	@printf '%s\n' '$(FLAGS_TEXT)' > $@.new
	@if cmp -s $@.new $@; then rm -f $@.new; else mv $@.new $@; fi

FORCE:

# Per-variant object and archive rules.
#   $(1) = variant name
define VARIANT_RULES
$(OBJ_DIR)/$(1)/%.o: $(SRC_DIR)/%.s $(FLAGS_STAMP) Makefile | $(OBJ_DIR)/$(1)
	$$(CA65) $$(ASFLAGS) $$(VDEFS_$(1)) $$(CONTRACT_DEFINES) $$(if $$(filter zp_config,$$*),$$(CONTRACT_ZP_DEFINES)) --create-dep $$@.d -o $$@ $$<

$(ARCHIVE_$(1)): $(addprefix $(OBJ_DIR)/$(1)/,$(addsuffix .o,$(MEMBERS_$(1)))) | $(LIB_DIR)
	rm -f $$@
	$$(AR65) a $$@ $$^
endef

$(foreach v,$(VARIANTS),$(eval $(call VARIANT_RULES,$(v))))

$(LIB_DIR)/sha2-example.cfg: $(CFG_DIR)/sha2-example.cfg | $(LIB_DIR)
	cp $< $@

# -----------------------------------------------------------------------------
# Test PRGs: test/test_main.s linked against a SHIPPED archive, as a consumer
# would link it. Labels are converted to VICE "al C:xxxx .name" form.
# -----------------------------------------------------------------------------
TEST_OBJ := $(OBJ_DIR)/test/test_main.o

$(TEST_OBJ): $(TEST_DIR)/test_main.s $(FLAGS_STAMP) Makefile | $(OBJ_DIR)/test
	$(CA65) $(ASFLAGS) $(CONTRACT_DEFINES) --create-dep $@.d -o $@ $<

PROFILE_ARCHIVE_fast    := $(ARCHIVE_sha512)
PROFILE_ARCHIVE_compact := $(ARCHIVE_sha512-compact)

define PRG_RULES
$(BUILD_DIR)/sha2-test-$(1).prg: $(TEST_OBJ) $(PROFILE_ARCHIVE_$(1)) $(CFG_DIR)/test.cfg
	$$(LD65) -C $(CFG_DIR)/test.cfg -o $$@ -m $(BUILD_DIR)/sha2-test-$(1).map -Ln $(BUILD_DIR)/labels-$(1)-raw.txt --dbgfile $(BUILD_DIR)/sha2-test-$(1).dbg $(TEST_OBJ) $(PROFILE_ARCHIVE_$(1))
	sed 's/^al \([0-9a-fA-F]\{2\}\)\([0-9a-fA-F]\{4\}\) /al C:\2 /' $(BUILD_DIR)/labels-$(1)-raw.txt > $(BUILD_DIR)/labels-$(1).txt
endef

$(foreach p,fast compact,$(eval $(call PRG_RULES,$(p))))

test-prgs: $(BUILD_DIR)/sha2-test-fast.prg $(BUILD_DIR)/sha2-test-compact.prg

# -----------------------------------------------------------------------------
# VICE suites (opt-in; never prerequisites of `all`).
# -----------------------------------------------------------------------------
test: test-fast test-compact

test-fast: $(BUILD_DIR)/sha2-test-fast.prg
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/test_sha512.py --profile fast

test-compact: $(BUILD_DIR)/sha2-test-compact.prg
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/test_sha512.py --profile compact

bench: test-prgs
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/bench_sha512.py --profile fast
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/bench_sha512.py --profile compact

check-footprint: $(ARCHIVES)
	$(PYTHON) $(TOOLS_DIR)/measure_footprint.py --check

clean:
	rm -rf $(OBJ_DIR) $(LIB_DIR)
	rm -f $(BUILD_DIR)/*.prg $(BUILD_DIR)/*.map $(BUILD_DIR)/*.dbg $(BUILD_DIR)/labels-*.txt
	rm -rf $(BUILD_DIR)/footprint

-include $(wildcard $(OBJ_DIR)/*/*.o.d)
