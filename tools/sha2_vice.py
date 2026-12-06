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
BUILD_DIR = os.path.join(PROJECT_ROOT, "build")

PROFILES = ("fast", "compact")

# Size of the test PRG's staging buffer (test/test_main.s MSG_BUF_SIZE). One
# update call can take up to 65535 bytes, but the host can only stage this
# many at a time.
MSG_BUF_SIZE = 1024

SENTINEL_ADDR = 0x02A7
SENTINEL_VALUE = 0x42

DIGEST_LEN = {"sha384": 48, "sha512": 64}

REQUIRED_LABELS = [
    "sha384_init", "sha512_init", "sha384_update", "sha512_update",
    "sha384_final", "sha512_final", "sha384_digest", "sha512_digest",
    "sha2_src", "sha2_len", "sha2_test_msg",
    "bench_run", "bench_vec", "bench_cycles", "bench_rts",
]


def prg_paths(profile):
    return (os.path.join(BUILD_DIR, f"sha2-test-{profile}.prg"),
            os.path.join(BUILD_DIR, f"labels-{profile}.txt"))


def build_if_needed(profile):
    """`make test-prgs` unless C64_SKIP_BUILD is set; exit on failure."""
    prg, labels = prg_paths(profile)
    if not os.environ.get("C64_SKIP_BUILD"):
        print("Building (make test-prgs)...", flush=True)
        res = subprocess.run(["make", "-C", PROJECT_ROOT, "test-prgs"],
                             capture_output=True, text=True)
        if res.returncode != 0:
            print(f"Build failed:\n{res.stdout}\n{res.stderr}")
            sys.exit(1)
    for p in (prg, labels):
        if not os.path.exists(p):
            print(f"FATAL: {p} not found")
            sys.exit(1)
    return prg, labels


def load_labels(labels_path):
    labels = Labels.from_file(labels_path)
    missing = [n for n in REQUIRED_LABELS if labels.address(n) is None]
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

    def __init__(self, transport, labels, update_timeout=240.0):
        self.t = transport
        self.l = labels
        self.update_timeout = update_timeout
        self.buf = labels["sha2_test_msg"]
        self.src = labels["sha2_src"]
        self.len = labels["sha2_len"]

    def init(self, alg):
        jsr(self.t, self.l[f"{alg}_init"], timeout=10.0)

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
        jsr(self.t, self.l[f"{alg}_update"], timeout=self.update_timeout)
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
        jsr(self.t, self.l[f"{alg}_final"], timeout=self.update_timeout)
        return read_bytes(self.t, self.l[f"{alg}_digest"], DIGEST_LEN[alg])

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
