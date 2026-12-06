# =============================================================================
# c64-sha2 Makefile  (ca65 / ld65 / ar65)
#
#   make                       archives + test PRGs (the default)
#   make lib                   build/lib/sha2.a                 everything, fast profile
#   make lib-sha512            build/lib/sha2-sha512.a          SHA-384/512, fast profile
#   make lib-sha512-compact    build/lib/sha2-sha512-compact.a  SHA-384/512, compact profile
#   make lib-sha256            build/lib/sha2-sha256.a          SHA-256 (one profile)
#   make test-prgs             build/sha2-test-{fast,compact,sha256}.prg + labels
#   make test                  oracle suites, every profile (VICE, needs the harness)
#   make bench                 cycles/block, every profile (VICE, needs the harness)
#   make check-footprint       manifest figures vs measured archive spans (no VICE)
#   make clean
#
# Consumer defines (c64-lib-contract §6.2), kept in two variables:
#   CONTRACT_DEFINES     reaches EVERY translation unit of every archive
#   CONTRACT_ZP_DEFINES  reaches zp_config.s ONLY (the one TU that defines
#                        the slots); every other TU .importzp's them, and a
#                        -D of an imported name is "Symbol already defined"
# Values must be $-free: `0x80` or decimal. Through make, `$80` becomes 0.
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
VARIANTS := full sha512 sha512-compact sha256

VDEFS_full           := -D SHA2_WITH_SHA512=1 -D SHA2_WITH_SHA256=1
VDEFS_sha512         := -D SHA2_WITH_SHA512=1
# The profile is a property of the target: SHA2_COMPACT_TARGET tells the
# guard in zp_config.s / lib_manifest.s / precalc_manifest.s that SHA2_COMPACT
# came from here, so a consumer's CONTRACT_DEFINES='-D SHA2_COMPACT=1' on any
# other target fails the build instead of shipping a mislabelled archive.
VDEFS_sha512-compact := -D SHA2_WITH_SHA512=1 -D SHA2_COMPACT=1 -D SHA2_COMPACT_TARGET=1
VDEFS_sha256         := -D SHA2_WITH_SHA256=1

COMMON_MEMBERS := lib_version zp_config lib_manifest precalc_manifest

MEMBERS_full           := $(COMMON_MEMBERS) sha512 sha256
MEMBERS_sha512         := $(COMMON_MEMBERS) sha512
MEMBERS_sha512-compact := $(COMMON_MEMBERS) sha512_compact
MEMBERS_sha256         := $(COMMON_MEMBERS) sha256

ARCHIVE_full           := $(LIB_DIR)/sha2.a
ARCHIVE_sha512         := $(LIB_DIR)/sha2-sha512.a
ARCHIVE_sha512-compact := $(LIB_DIR)/sha2-sha512-compact.a
ARCHIVE_sha256         := $(LIB_DIR)/sha2-sha256.a

ARCHIVES := $(foreach v,$(VARIANTS),$(ARCHIVE_$(v)))
SHIPPED  := $(LIB_DIR)/sha2-example.cfg

# -----------------------------------------------------------------------------
# Consumer-define staleness. The stamp holds the current CONTRACT_* text and
# is rewritten only when that text changes, so every object (which depends on
# it) reassembles exactly when a consumer's -D set changes and not otherwise.
# -----------------------------------------------------------------------------
FLAGS_STAMP := $(BUILD_DIR)/.contract_flags
FLAGS_TEXT  := CONTRACT_DEFINES=$(CONTRACT_DEFINES) CONTRACT_ZP_DEFINES=$(CONTRACT_ZP_DEFINES)

.PHONY: all lib lib-sha512 lib-sha512-compact lib-sha256 test-prgs test \
        test-fast test-compact test-sha256 bench check-footprint \
        check-consts clean FORCE

.DEFAULT_GOAL := all

all: $(ARCHIVES) $(SHIPPED) test-prgs

lib:                $(ARCHIVE_full) $(SHIPPED)
lib-sha512:         $(ARCHIVE_sha512) $(SHIPPED)
lib-sha512-compact: $(ARCHIVE_sha512-compact) $(SHIPPED)
lib-sha256:         $(ARCHIVE_sha256) $(SHIPPED)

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
# test_main.s is assembled once per algorithm family: its entry-point table
# must reference only what the linked archive exports.
PROFILES := fast compact sha256

TEST_OBJ_sha512 := $(OBJ_DIR)/test/test_main.o
TEST_OBJ_sha256 := $(OBJ_DIR)/test/test_main_sha256.o

$(TEST_OBJ_sha512): $(TEST_DIR)/test_main.s $(FLAGS_STAMP) Makefile | $(OBJ_DIR)/test
	$(CA65) $(ASFLAGS) $(CONTRACT_DEFINES) --create-dep $@.d -o $@ $<

$(TEST_OBJ_sha256): $(TEST_DIR)/test_main.s $(FLAGS_STAMP) Makefile | $(OBJ_DIR)/test
	$(CA65) $(ASFLAGS) -D TEST_SHA256=1 $(CONTRACT_DEFINES) --create-dep $@.d -o $@ $<

PROFILE_ARCHIVE_fast    := $(ARCHIVE_sha512)
PROFILE_ARCHIVE_compact := $(ARCHIVE_sha512-compact)
PROFILE_ARCHIVE_sha256  := $(ARCHIVE_sha256)
PROFILE_OBJ_fast        := $(TEST_OBJ_sha512)
PROFILE_OBJ_compact     := $(TEST_OBJ_sha512)
PROFILE_OBJ_sha256      := $(TEST_OBJ_sha256)

define PRG_RULES
$(BUILD_DIR)/sha2-test-$(1).prg: $(PROFILE_OBJ_$(1)) $(PROFILE_ARCHIVE_$(1)) $(CFG_DIR)/test.cfg
	$$(LD65) -C $(CFG_DIR)/test.cfg -o $$@ -m $(BUILD_DIR)/sha2-test-$(1).map -Ln $(BUILD_DIR)/labels-$(1)-raw.txt --dbgfile $(BUILD_DIR)/sha2-test-$(1).dbg $(PROFILE_OBJ_$(1)) $(PROFILE_ARCHIVE_$(1))
	sed 's/^al \([0-9a-fA-F]\{2\}\)\([0-9a-fA-F]\{4\}\) /al C:\2 /' $(BUILD_DIR)/labels-$(1)-raw.txt > $(BUILD_DIR)/labels-$(1).txt
endef

$(foreach p,$(PROFILES),$(eval $(call PRG_RULES,$(p))))

test-prgs: $(foreach p,$(PROFILES),$(BUILD_DIR)/sha2-test-$(p).prg)

# -----------------------------------------------------------------------------
# VICE suites (opt-in; never prerequisites of `all`).
# -----------------------------------------------------------------------------
test: test-fast test-compact test-sha256

# Every tool is told which tree to examine (--build-dir): left to itself it
# reads <repo>/build, which made BUILD_DIR=X runs test a stale ./build.
test-fast: $(BUILD_DIR)/sha2-test-fast.prg
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/test_sha512.py --profile fast --build-dir $(BUILD_DIR)

test-compact: $(BUILD_DIR)/sha2-test-compact.prg
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/test_sha512.py --profile compact --build-dir $(BUILD_DIR)

test-sha256: $(BUILD_DIR)/sha2-test-sha256.prg
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/test_sha256.py --build-dir $(BUILD_DIR)

bench: test-prgs
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/bench_sha512.py --profile fast --build-dir $(BUILD_DIR)
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/bench_sha512.py --profile compact --build-dir $(BUILD_DIR)
	C64_SKIP_BUILD=1 $(HARNESS_PYTHON) $(TOOLS_DIR)/bench_sha256.py --build-dir $(BUILD_DIR)

# $(SHIPPED): the check links with the shipped example cfg, so a cfg/ edit
# must reach build/lib before it is measured.
check-footprint: $(ARCHIVES) $(SHIPPED)
	$(PYTHON) $(TOOLS_DIR)/measure_footprint.py --check --build-dir $(BUILD_DIR)

# src/sha256_consts.inc is generated; this fails if it was hand-edited.
check-consts:
	$(PYTHON) $(TOOLS_DIR)/gen_sha256_consts.py --check

clean:
	rm -rf $(OBJ_DIR) $(LIB_DIR)
	rm -f $(BUILD_DIR)/*.prg $(BUILD_DIR)/*.map $(BUILD_DIR)/*.dbg $(BUILD_DIR)/labels-*.txt
	rm -rf $(BUILD_DIR)/footprint

-include $(wildcard $(OBJ_DIR)/*/*.o.d)
