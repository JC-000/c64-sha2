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

# The library's own build switches (every SHA2_* name: SHA2_WITH_SHA512,
# SHA2_WITH_SHA256, SHA2_COMPACT, SHA2_COMPACT_TARGET, ...) select the archive
# variant, and each variant's switch set is fixed by its make target. Passed
# through CONTRACT_* they reach every TU of whatever target is built and ship
# a mislabelled archive (e.g. lib-sha256 with the SHA-512 ZP slots and
# manifest), so any SHA2_* name in either variable is refused here, whatever
# its spelling: -D NAME, -DNAME, -D NAME=v, --asm-define NAME=v. Lowercase
# sha2_* ZP slot names are the consumer knobs and are not affected.
CONTRACT_SYMS := $(subst =, ,$(patsubst -D%,%,$(CONTRACT_DEFINES) $(CONTRACT_ZP_DEFINES)))
CONTRACT_BAD  := $(sort $(filter SHA2_%,$(CONTRACT_SYMS)))
ifneq ($(CONTRACT_BAD),)
$(error CONTRACT_DEFINES/CONTRACT_ZP_DEFINES must not set the library's own switches ($(CONTRACT_BAD)): the variant is chosen by the target (make lib, lib-sha512, lib-sha512-compact, lib-sha256))
endif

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
# Consumer-define staleness. The stamp records the CONTRACT_* text the outputs
# were built with. It is COMPARED here, at parse time; on a mismatch every
# object, archive and PRG gets the phony prerequisite `flags-changed`, whose
# recipe deletes the old outputs and writes the new stamp. Staleness must not
# rest on the stamp's mtime: GNU Make 3.81 compares whole seconds, so an
# override given in the second of the previous build was dropped for good.
# Do not write the stamp or delete anything at parse time (make -n / -q would).
# $(FLAGS_FORCE) must stay a NORMAL prerequisite of every output: an order-only
# one does not force a rebuild. `make check-flags` tests all of this.
# -----------------------------------------------------------------------------
FLAGS_STAMP := $(BUILD_DIR)/.contract_flags
FLAGS_TEXT  := $(strip CONTRACT_DEFINES=$(CONTRACT_DEFINES) CONTRACT_ZP_DEFINES=$(CONTRACT_ZP_DEFINES))
FLAGS_OLD   := $(strip $(shell cat '$(FLAGS_STAMP)' 2>/dev/null))
FLAGS_FORCE :=
ifneq ($(FLAGS_OLD),$(FLAGS_TEXT))
FLAGS_FORCE := flags-changed
endif

.PHONY: all lib lib-sha512 lib-sha512-compact lib-sha256 test-prgs test \
        test-fast test-compact test-sha256 bench check-footprint \
        check-consts check-flags check-hw-offline print-variants clean flags-changed

.DEFAULT_GOAL := all

all: $(ARCHIVES) $(SHIPPED) test-prgs

lib:                $(ARCHIVE_full) $(SHIPPED)
lib-sha512:         $(ARCHIVE_sha512) $(SHIPPED)
lib-sha512-compact: $(ARCHIVE_sha512-compact) $(SHIPPED)
lib-sha256:         $(ARCHIVE_sha256) $(SHIPPED)

$(BUILD_DIR) $(LIB_DIR) $(OBJ_DIR)/test $(foreach v,$(VARIANTS),$(OBJ_DIR)/$(v)):
	mkdir -p $@

# Deletes every variant's outputs, not just the ones being built: the stamp
# speaks for the whole tree. Files only; make has already decided that the
# directories exist.
flags-changed: | $(BUILD_DIR)
	rm -f $(OBJ_DIR)/*/*.o $(OBJ_DIR)/*/*.o.d $(LIB_DIR)/*.a $(BUILD_DIR)/*.prg
	@printf '%s\n' '$(FLAGS_TEXT)' > $(FLAGS_STAMP)

# Per-variant object and archive rules.
#   $(1) = variant name
define VARIANT_RULES
$(OBJ_DIR)/$(1)/%.o: $(SRC_DIR)/%.s $(FLAGS_FORCE) Makefile | $(OBJ_DIR)/$(1)
	$$(CA65) $$(ASFLAGS) $$(VDEFS_$(1)) $$(CONTRACT_DEFINES) $$(if $$(filter zp_config,$$*),$$(CONTRACT_ZP_DEFINES)) --create-dep $$@.d -o $$@ $$<

$(ARCHIVE_$(1)): $(addprefix $(OBJ_DIR)/$(1)/,$(addsuffix .o,$(MEMBERS_$(1)))) $(FLAGS_FORCE) | $(LIB_DIR)
	rm -f $$@
	$$(AR65) a $$@ $$(filter %.o,$$^)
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

$(TEST_OBJ_sha512): $(TEST_DIR)/test_main.s $(FLAGS_FORCE) Makefile | $(OBJ_DIR)/test
	$(CA65) $(ASFLAGS) $(CONTRACT_DEFINES) --create-dep $@.d -o $@ $<

$(TEST_OBJ_sha256): $(TEST_DIR)/test_main.s $(FLAGS_FORCE) Makefile | $(OBJ_DIR)/test
	$(CA65) $(ASFLAGS) -D TEST_SHA256=1 $(CONTRACT_DEFINES) --create-dep $@.d -o $@ $<

PROFILE_ARCHIVE_fast    := $(ARCHIVE_sha512)
PROFILE_ARCHIVE_compact := $(ARCHIVE_sha512-compact)
PROFILE_ARCHIVE_sha256  := $(ARCHIVE_sha256)
PROFILE_OBJ_fast        := $(TEST_OBJ_sha512)
PROFILE_OBJ_compact     := $(TEST_OBJ_sha512)
PROFILE_OBJ_sha256      := $(TEST_OBJ_sha256)

define PRG_RULES
$(BUILD_DIR)/sha2-test-$(1).prg: $(PROFILE_OBJ_$(1)) $(PROFILE_ARCHIVE_$(1)) $(CFG_DIR)/test.cfg $(FLAGS_FORCE)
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

# One line per archive variant: "<archive file> <member> <member> ...".
# tools/measure_footprint.py takes its population from this, so a variant
# added here is checked without editing the tool.
print-variants:
	@$(foreach v,$(VARIANTS),echo '$(notdir $(ARCHIVE_$(v))) $(MEMBERS_$(v))';)

# A changed CONTRACT_* set reaches every archive. Tests the make that runs it,
# in a temp dir; run it under both GNU Make 3.81 and 4.x.
check-flags:
	$(PYTHON) $(TOOLS_DIR)/check_flags.py $(MAKE)

# src/sha256_consts.inc is generated; this fails if it was hand-edited.
check-consts:
	$(PYTHON) $(TOOLS_DIR)/gen_sha256_consts.py --check

# The --target ultimate start-up path against a fake device (no VICE, no
# device, no network). Needs the harness: pass HARNESS_PYTHON=<harness python>.
check-hw-offline:
	$(HARNESS_PYTHON) $(TOOLS_DIR)/test_sha2_hw_offline.py

clean:
	rm -rf $(OBJ_DIR) $(LIB_DIR)
	rm -f $(BUILD_DIR)/*.prg $(BUILD_DIR)/*.map $(BUILD_DIR)/*.dbg $(BUILD_DIR)/labels-*.txt
	rm -rf $(BUILD_DIR)/footprint

-include $(wildcard $(OBJ_DIR)/*/*.o.d)
