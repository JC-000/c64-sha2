"""Offline test of tools/sha2_hw.py's start-up path. No VICE, no device, no network.

    <harness python> tools/test_sha2_hw_offline.py [--prg-dir build]

Drives the REAL open_ultimate() / find_spin() in sha2_hw.py. Only the device
side is faked: UnifiedManager is replaced by a fake whose "device" is a 64 KB
bytearray, and the harness's own read_bytes / write_bytes / wait_for_memory run
unchanged on top of a fake transport. Exit status is non-zero on any failure.

The two images used by the stale-program cases are different builds that, like
the real test PRGs, share the BASIC stub and `start:` (so the bytes around the
spin loop are identical) and differ only after it. With --prg-dir the real
sha2-test-{sha256,fast}.prg files from that directory are used instead of the
synthesized ones.
"""

import argparse
import os
import sys
import tempfile
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sha2_hw  # noqa: E402

LOAD = 0x0801
SPIN = 0x0813       # where test_main.s's `jmp @spin` sits in every test PRG


def synth_prg(tail_seed, tail_len, load=LOAD, spin=SPIN):
    """BASIC stub + `start:` exactly as test_main.s emits them, then a tail
    that differs per build. `spin` must be load + 12 + 6 for the stub below."""
    stub = bytes([0x0B, 0x08, 0x0A, 0x00, 0x9E]) + b"2061" + bytes([0, 0, 0])
    assert len(stub) == 12 and spin == load + 18
    start = bytes([0xD8, 0xA9, 0x42, 0x8D, 0xA7, 0x02, 0x4C,
                   spin & 0xFF, spin >> 8, 0x08])    # cld/lda/sta/jmp *, php
    tail = bytes((i * 7 + tail_seed) & 0xFF for i in range(tail_len))
    return bytes([load & 0xFF, load >> 8]) + stub + start + tail


class FakeTransport:
    halts_cpu_on_access = False     # like the Ultimate transport
    def __init__(self):
        self.mem = bytearray(0x10000)

    def read_memory(self, addr, n):
        return bytes(self.mem[addr:addr + n])

    def write_memory(self, addr, data):
        self.mem[addr:addr + len(data)] = data


class FakeClient:
    def __init__(self, dev, on_run):
        self.dev = dev
        self.on_run = on_run
        self.run_calls = 0
        self.sentinel_at_run = None

    def get_info(self):
        return {"product": "fake", "firmware_version": "0"}

    def run_prg(self, prg):
        self.run_calls += 1
        self.sentinel_at_run = self.dev.transport.mem[0x02A7]
        self.on_run(self.dev.transport, prg)


class FakeTarget:
    def __init__(self, transport, client):
        self.transport = transport
        self.client = client


class FakeDevice:
    """Shared state across the fake manager so the test can inspect it."""

    def __init__(self, on_run, acquire_exc=None, release_exc=None):
        self.transport = FakeTransport()
        self.client = FakeClient(self, on_run)
        self.acquire_exc = acquire_exc
        self.release_exc = release_exc
        self.calls = []
        self.constructed = 0


def install_fake_manager(dev):
    class FakeManager:
        def __init__(self, **kw):
            dev.constructed += 1

        def acquire(self):
            dev.calls.append("acquire")
            if dev.acquire_exc:
                raise dev.acquire_exc
            return FakeTarget(dev.transport, dev.client)

        def release(self, tgt):
            dev.calls.append("release")
            if dev.release_exc:
                raise dev.release_exc

        def shutdown(self):
            dev.calls.append("shutdown")

    sha2_hw.UnifiedManager = FakeManager


def load_image(tr, prg):
    la = prg[0] | (prg[1] << 8)
    tr.mem[la:la + len(prg) - 2] = prg[2:]


def run_open(prg_bytes, dev):
    """Run open_ultimate on prg_bytes against dev. Returns ("ok", target) or
    ("exit", message) for a SystemExit, or re-raises other exceptions."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "t.prg")
        with open(path, "wb") as f:
            f.write(prg_bytes)
        install_fake_manager(dev)
        os.environ["U64_HOST"] = "fake.invalid"
        try:
            with sha2_hw.open_ultimate(path, init_timeout=0.2) as t:
                return "ok", t
        except SystemExit as e:
            return "exit", str(e)


def first_diff(a, b):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def images(prg_dir):
    if prg_dir:
        with open(os.path.join(prg_dir, "sha2-test-sha256.prg"), "rb") as f:
            new = f.read()
        with open(os.path.join(prg_dir, "sha2-test-fast.prg"), "rb") as f:
            old = f.read()
    else:
        new = synth_prg(1, 1000)
        old = synth_prg(2, 1500)
    # Not self-comparing: the build on the device and the file must differ,
    # and must agree on the 10 bytes at spin-6 (the old check's whole view).
    assert new != old
    w = SPIN - 6 - LOAD + 2
    assert new[w:w + 10] == old[w:w + 10], "images must share the old check's window"
    d = first_diff(new[2:], old[2:])
    return new, old, d


def case1_stale_spinning_program_refused(prg_dir):
    """Device already spins a DIFFERENT build with $02A7=$42; run_prg is a
    no-op that never loads. Must be refused."""
    new, old, d = images(prg_dir)
    dev = FakeDevice(on_run=lambda tr, prg: None)
    load_image(dev.transport, old)
    dev.transport.mem[0x02A7] = 0x42
    print(f"  device image: {len(old) - 2} B, file image: {len(new) - 2} B, "
          f"first differing body offset {d} (${LOAD + d:04X})")
    kind, msg = run_open(new, dev)
    print(f"  result: {kind}: {msg if kind == 'exit' else 'ACCEPTED'}")
    assert kind == "exit", "stale spinning program was ACCEPTED"
    assert "FATAL" in msg
    assert "shutdown" in dev.calls and "release" in dev.calls


def case1b_wrong_build_started_refused(prg_dir):
    """run_prg 'runs' a different build than the file (sentinel set, window
    bytes identical). The identity check must still refuse."""
    new, old, _ = images(prg_dir)

    def on_run(tr, prg):
        load_image(tr, old)
        tr.mem[0x02A7] = 0x42

    dev = FakeDevice(on_run)
    kind, msg = run_open(new, dev)
    print(f"  result: {kind}: {msg if kind == 'exit' else 'ACCEPTED'}")
    assert kind == "exit", "wrong build was ACCEPTED"
    assert "FATAL" in msg


def case2_new_image_accepted(prg_dir):
    new, old, _ = images(prg_dir)

    def on_run(tr, prg):
        load_image(tr, prg)
        tr.mem[0x02A7] = 0x42

    dev = FakeDevice(on_run)
    # leftovers of the previous program, spinning with the sentinel set
    load_image(dev.transport, old)
    dev.transport.mem[0x02A7] = 0x42
    kind, t = run_open(new, dev)
    print(f"  result: {kind}")
    assert kind == "ok", f"correct build refused: {t}"
    assert dev.client.sentinel_at_run == 0, (
        f"$02A7 was ${dev.client.sentinel_at_run:02X} when run_prg was called; "
        "a leftover sentinel could satisfy the wait")
    assert bytes(dev.transport.mem[0x0800:0x0803]) == bytes(
        [0x4C, sha2_hw.TRAMP_ADDR & 0xFF, sha2_hw.TRAMP_ADDR >> 8]), "shim missing"
    assert dev.calls == ["acquire", "release", "shutdown"], dev.calls


def case3a_acquire_raises():
    new, _, _ = images(None)
    dev = FakeDevice(lambda tr, prg: None, acquire_exc=RuntimeError("no lock"))
    try:
        run_open(new, dev)
    except RuntimeError:
        pass
    else:
        raise AssertionError("acquire's exception did not propagate")
    print(f"  calls: {dev.calls}")
    assert dev.calls == ["acquire", "shutdown"], dev.calls


def case3b_release_raises():
    new, _, _ = images(None)

    def on_run(tr, prg):
        load_image(tr, prg)
        tr.mem[0x02A7] = 0x42

    dev = FakeDevice(on_run, release_exc=RuntimeError("release boom"))
    try:
        run_open(new, dev)
    except RuntimeError:
        pass
    else:
        raise AssertionError("release's exception did not propagate")
    print(f"  calls: {dev.calls}")
    assert dev.calls == ["acquire", "release", "shutdown"], dev.calls


def case4_spin_overlapping_shim():
    # JMP at $0802..$0804 overlaps the shim at $0800..$0802.
    bad = synth_prg(1, 50, load=0x07F0, spin=0x0802)
    try:
        sha2_hw.find_spin(bad)
    except SystemExit as e:
        print(f"  spin $0802: refused: {e}")
    else:
        raise AssertionError("spin at $0802 (overlaps the shim) was accepted")
    # Same, through open_ultimate: must be refused before any manager exists.
    dev = FakeDevice(lambda tr, prg: None)
    kind, msg = run_open(bad, dev)
    assert kind == "exit" and dev.constructed == 0, (kind, dev.constructed)
    # Boundary: $0803 clears the shim and is accepted.
    ok = synth_prg(1, 50, load=0x07F1, spin=0x0803)
    load, spin = sha2_hw.find_spin(ok)
    assert spin == 0x0803, hex(spin)
    print("  spin $0803: accepted")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prg-dir", default=None,
                    help="use the real sha2-test-{sha256,fast}.prg from here")
    args = ap.parse_args()
    cases = [
        ("1  stale spinning program, run_prg no-op -> refused",
         lambda: case1_stale_spinning_program_refused(args.prg_dir)),
        ("1b wrong build started by run_prg -> refused",
         lambda: case1b_wrong_build_started_refused(args.prg_dir)),
        ("2  new image loaded, init sets sentinel -> accepted",
         lambda: case2_new_image_accepted(args.prg_dir)),
        ("3a acquire raises -> shutdown yes, release no", case3a_acquire_raises),
        ("3b release raises -> shutdown still runs", case3b_release_raises),
        ("4  spin overlapping the shim -> refused", case4_spin_overlapping_shim),
    ]
    failed = 0
    for name, fn in cases:
        print(f"CASE {name}")
        try:
            fn()
            print("  PASS")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL: {e}")
        except Exception as e:
            failed += 1
            print(f"  ERROR: {e!r}")
            traceback.print_exc()
    print(f"{len(cases) - failed}/{len(cases)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
