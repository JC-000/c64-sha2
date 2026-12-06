"""sha2_vice.py - shared VICE driver for the c64-sha2 test and bench tools.

Owns: profile -> PRG/labels resolution, the optional build, VICE start-up
through the harness's ViceInstanceManager (never x64sc directly), the $02A7
init-sentinel wait, and the host-side calls into the library
(init / update / final) through the harness's jsr().

Run with the harness venv's interpreter; bare python3 may not have
c64-test-harness installed.
"""

import os
import subprocess
import sys

from c64_test_harness import (
    Labels, ViceConfig, ViceInstanceManager,
    read_bytes, write_bytes, jsr, wait_for_memory,
)

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Default only. Every tool takes --build-dir (the Makefile passes its
# BUILD_DIR), so a check never examines ./build when it was asked about
# another tree.
DEFAULT_BUILD_DIR = os.path.join(PROJECT_ROOT, "build")


def add_build_dir_arg(ap):
    ap.add_argument("--build-dir", default=DEFAULT_BUILD_DIR,
                    help="build tree to test (default: <repo>/build; "
                         "the Makefile passes its BUILD_DIR)")


def resolve_build_dir(path):
    return os.path.abspath(path)

PROFILES = ("fast", "compact")          # SHA-384/512 test PRGs
ALL_PROFILES = PROFILES + ("sha256",)   # + the SHA-256 test PRG

# Size of the test PRG's staging buffer (test/test_main.s MSG_BUF_SIZE). One
# update call can take up to 65535 bytes, but the host can only stage this
# many at a time.
MSG_BUF_SIZE = 1024

SENTINEL_ADDR = 0x02A7
SENTINEL_VALUE = 0x42

DIGEST_LEN = {"sha384": 48, "sha512": 64, "sha256": 32}

_COMMON_LABELS = ["sha2_src", "sha2_len", "sha2_test_msg",
                  "bench_run", "bench_vec", "bench_cycles", "bench_rts"]
REQUIRED_LABELS = {
    "sha512": ["sha384_init", "sha512_init", "sha384_update", "sha512_update",
               "sha384_final", "sha512_final", "sha384_digest",
               "sha512_digest"] + _COMMON_LABELS,
    # sha256_h is not exported; it is in the labels because the archive is
    # assembled with -g. The compress test reads and seeds it.
    "sha256": ["sha256_init", "sha256_update", "sha256_final",
               "sha256_compress", "sha256_digest", "sha256_block",
               "sha256_h"] + _COMMON_LABELS,
}


def family(profile):
    return "sha256" if profile == "sha256" else "sha512"


def prg_paths(profile, build_dir):
    build_dir = resolve_build_dir(build_dir)
    return (os.path.join(build_dir, f"sha2-test-{profile}.prg"),
            os.path.join(build_dir, f"labels-{profile}.txt"))


def build_if_needed(profile, build_dir):
    """`make test-prgs BUILD_DIR=<build_dir>` unless C64_SKIP_BUILD is set;
    exit on failure. Prints which tree is under test."""
    build_dir = resolve_build_dir(build_dir)
    prg, labels = prg_paths(profile, build_dir)
    print(f"Build dir: {build_dir}", flush=True)
    if not os.environ.get("C64_SKIP_BUILD"):
        print("Building (make test-prgs)...", flush=True)
        res = subprocess.run(["make", "-C", PROJECT_ROOT, "test-prgs",
                              f"BUILD_DIR={build_dir}"],
                             capture_output=True, text=True)
        if res.returncode != 0:
            print(f"Build failed:\n{res.stdout}\n{res.stderr}")
            sys.exit(1)
    for p in (prg, labels):
        if not os.path.exists(p):
            print(f"FATAL: {p} not found")
            sys.exit(1)
    return prg, labels


def load_labels(labels_path, profile):
    labels = Labels.from_file(labels_path)
    missing = [n for n in REQUIRED_LABELS[family(profile)]
               if labels.address(n) is None]
    if missing:
        print(f"FATAL: labels missing from {labels_path}: {', '.join(missing)}")
        sys.exit(1)
    return labels


def vice_config(prg):
    return ViceConfig(prg_path=prg, warp=True, ntsc=True, sound=False)


def wait_ready(transport, timeout=60.0):
    got = wait_for_memory(transport, SENTINEL_ADDR, SENTINEL_VALUE,
                          timeout=timeout, poll_interval=0.2)
    if got is None:
        print("FATAL: init sentinel $02A7 never became $42")
        sys.exit(1)
    # Standard guard used across the fleet's tools: JMP $0339 at $0339.
    write_bytes(transport, 0x0339, bytes([0x4C, 0x39, 0x03]))


def le16(v):
    return bytes([v & 0xFF, (v >> 8) & 0xFF])


class Sha2Driver:
    """Host-side calls into the library on a running test PRG."""

    # Decimal-mode caller: with .decimal set, every library call goes through
    # SED / JSR target / CLD / RTS at this address, so the library runs with
    # D=1 on entry (API.md: the library clears D itself). CLD leaves C alone,
    # so sha256_compress's carry still reaches the caller.
    DECIMAL_TRAMPOLINE = 0xC000

    def __init__(self, transport, labels, update_timeout=240.0):
        self.t = transport
        self.l = labels
        self.update_timeout = update_timeout
        self.buf = labels["sha2_test_msg"]
        self.src = labels["sha2_src"]
        self.len = labels["sha2_len"]
        self.decimal = False

    def _call(self, addr, timeout):
        if self.decimal:
            write_bytes(self.t, self.DECIMAL_TRAMPOLINE,
                        bytes([0xF8, 0x20, addr & 0xFF, addr >> 8, 0xD8, 0x60]))
            addr = self.DECIMAL_TRAMPOLINE
        return jsr(self.t, addr, timeout=timeout)

    def init(self, alg):
        self._call(self.l[f"{alg}_init"], 10.0)

    def update(self, alg, chunk, check_clobber=True):
        """One update call over `chunk` (<= MSG_BUF_SIZE bytes, may be empty).

        With check_clobber, also asserts the documented post-condition:
        sha2_len == 0 and sha2_src advanced by len(chunk).
        """
        assert len(chunk) <= MSG_BUF_SIZE
        if chunk:
            write_bytes(self.t, self.buf, chunk)
        write_bytes(self.t, self.src, le16(self.buf))
        write_bytes(self.t, self.len, le16(len(chunk)))
        self._call(self.l[f"{alg}_update"], self.update_timeout)
        if check_clobber:
            zp = read_bytes(self.t, self.src, 4)
            src_after = zp[0] | (zp[1] << 8)
            len_after = zp[2] | (zp[3] << 8)
            if len_after != 0 or src_after != ((self.buf + len(chunk)) & 0xFFFF):
                raise AssertionError(
                    f"update post-condition: sha2_src=${src_after:04X} "
                    f"(want ${(self.buf + len(chunk)) & 0xFFFF:04X}), "
                    f"sha2_len={len_after} (want 0)")

    def final(self, alg):
        self._call(self.l[f"{alg}_final"], self.update_timeout)
        return read_bytes(self.t, self.l[f"{alg}_digest"], DIGEST_LEN[alg])

    # --- SHA-256 block-level entry -----------------------------------------
    def compress256(self, block):
        """Write 64 B to sha256_block, call sha256_compress; return carry."""
        assert len(block) == 64
        write_bytes(self.t, self.l["sha256_block"], block)
        regs = self._call(self.l["sha256_compress"], 30.0)
        return regs["FL"] & 1

    def read_h256(self):
        """The chaining value as 8 ints (on-chip words are little-endian)."""
        raw = read_bytes(self.t, self.l["sha256_h"], 32)
        return [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 32, 4)]

    def write_h256(self, words):
        write_bytes(self.t, self.l["sha256_h"],
                    b"".join(w.to_bytes(4, "little") for w in words))

    def hash_chunks(self, alg, chunks):
        self.init(alg)
        for c in chunks:
            self.update(alg, c)
        return self.final(alg)

    def hash(self, alg, message):
        """Hash with the fewest update calls (1 KB staging chunks)."""
        chunks = [message[i:i + MSG_BUF_SIZE]
                  for i in range(0, len(message), MSG_BUF_SIZE)]
        return self.hash_chunks(alg, chunks)


def start_manager(prg):
    return ViceInstanceManager(config=vice_config(prg))
