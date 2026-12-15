"""sha2_hw.py - run the c64-sha2 test PRGs on a C64 Ultimate device.

The suites in test_sha256.py / test_sha512.py call the library through
Sha2Driver, which on VICE uses the harness's jsr() (a binary-monitor
breakpoint). An Ultimate has no breakpoints, and the harness's backend-agnostic
run_subroutine() types `SYS` at a BASIC prompt, which the test PRG never
returns to (it spins in `jmp *` after writing the init sentinel). So this
module supplies the same "call a subroutine and wait" primitive the way the
sibling c64-nist-curves bench tools do, with no change to the PRG:

  * the spin loop's JMP operand low byte is overwritten (ONE byte, atomic with
    respect to the CPU's operand fetch) so `jmp spin` becomes `jmp $0800`;
  * $0800 holds a shim `jmp TRAMP` (the dead BASIC-stub area, written once);
  * TRAMP is `jsr target`, then the A and status results are stored in a
    mailbox, the spin operand is restored, a done flag is set, and control
    returns to the spin.

Every byte reaches the device through the harness: UnifiedManager (which takes
the cross-process DeviceLock for the whole session), client.run_prg, and
transport read/write via the harness's write_bytes / read_bytes, which chunk
for the device themselves. Nothing here chunks, opens a socket, or sets a
harness switch.
"""

import os
import sys
import time
from contextlib import contextmanager

import c64_test_harness
from c64_test_harness import (
    UnifiedManager, read_bytes, write_bytes, wait_for_memory,
)

SHIM_ADDR = 0x0800          # JMP TRAMP; dead BASIC-stub bytes, written once
TRAMP_ADDR = 0xC040         # per-call trampoline (the decimal one is at $C000)
MB_A = 0xC0F0               # result mailbox: A after the call
MB_FL = 0xC0F1              # result mailbox: status register after the call
MB_DONE = 0xC0F2            # 0 while running, 2 when the call has returned

# The start of test_main.s's `start:`: cld / lda #$42 / sta $02a7 / jmp *.
_SPIN_PATTERN = bytes([0xD8, 0xA9, 0x42, 0x8D, 0xA7, 0x02, 0x4C])

# Lock wait budget. The device is shared and a long job may hold it; the
# harness extends the deadline for a live, progressing holder, so this bounds
# only a wedged or dead one.
LOCK_WAIT_SECONDS = 4 * 3600.0


def find_spin(prg):
    """(load_addr, spin_addr) of the PRG's final `jmp *`, from its bytes.
    Fail closed: the pattern must occur once and its operand must be itself."""
    load = prg[0] | (prg[1] << 8)
    body = prg[2:]
    if body.count(_SPIN_PATTERN) != 1:
        sys.exit("FATAL: test PRG's init-sentinel/spin sequence not found "
                 f"exactly once (found {body.count(_SPIN_PATTERN)})")
    idx = body.find(_SPIN_PATTERN)
    spin = load + idx + len(_SPIN_PATTERN) - 1
    operand = body[idx + len(_SPIN_PATTERN)] | (body[idx + len(_SPIN_PATTERN) + 1] << 8)
    if operand != spin:
        sys.exit(f"FATAL: spin at ${spin:04X} jumps to ${operand:04X}, not itself")
    if (spin >> 8) != (SHIM_ADDR >> 8):
        sys.exit(f"FATAL: spin ${spin:04X} is not in the shim's page; the "
                 "one-byte hijack cannot reach it")
    # The spin's JMP occupies spin..spin+2 and the hijack rewrites spin+1; the
    # shim occupies SHIM_ADDR..SHIM_ADDR+2. Neither may touch the other.
    if spin <= SHIM_ADDR + 2 and spin + 2 >= SHIM_ADDR:
        sys.exit(f"FATAL: spin JMP ${spin:04X}-${spin + 2:04X} overlaps the "
                 f"shim ${SHIM_ADDR:04X}-${SHIM_ADDR + 2:04X}")
    return load, spin


def build_trampoline(target, spin):
    code = bytearray()
    code += bytes([0x20, target & 0xFF, target >> 8])       # jsr target
    code += bytes([0x8D, MB_A & 0xFF, MB_A >> 8])           # sta MB_A (flags kept)
    code += bytes([0x08, 0x68])                             # php / pla
    code += bytes([0x8D, MB_FL & 0xFF, MB_FL >> 8])         # sta MB_FL
    code += bytes([0xA9, spin & 0xFF])                      # lda #<spin
    code += bytes([0x8D, (spin + 1) & 0xFF, (spin + 1) >> 8])  # sta spin+1: unhijack
    code += bytes([0xA9, 0x02])                             # lda #2
    code += bytes([0x8D, MB_DONE & 0xFF, MB_DONE >> 8])     # sta MB_DONE
    code += bytes([0x4C, spin & 0xFF, spin >> 8])           # jmp spin
    return bytes(code)


class HwCaller:
    """Callable (addr, timeout) -> {"A": .., "FL": ..}, the jsr() stand-in."""

    def __init__(self, transport, spin):
        self.t = transport
        self.spin = spin

    def install_shim(self):
        write_bytes(self.t, SHIM_ADDR,
                    bytes([0x4C, TRAMP_ADDR & 0xFF, TRAMP_ADDR >> 8]))

    def __call__(self, addr, timeout):
        t = self.t
        write_bytes(t, TRAMP_ADDR, build_trampoline(addr, self.spin))
        write_bytes(t, MB_DONE, bytes([0]))
        if read_bytes(t, MB_DONE, 1)[0] != 0:
            raise RuntimeError("done flag did not clear before the call")
        write_bytes(t, self.spin + 1, bytes([SHIM_ADDR & 0xFF]))   # hijack
        deadline = time.monotonic() + timeout
        interval = 0.02
        while True:
            if read_bytes(t, MB_DONE, 1)[0] == 2:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"routine at ${addr:04X} did not return within {timeout}s "
                    "(the device is left running it; the spin is still hijacked)")
            time.sleep(interval)
            interval = min(interval * 1.5, 0.25)
        a, fl = read_bytes(t, MB_A, 2)
        return {"A": a, "FL": fl}


def describe_device(client):
    """Device identity as the harness reports it, plus the CPU speed."""
    info = client.get_info()
    product = info.get("product", "unknown")
    fw = info.get("firmware_version", "unknown")
    try:
        mhz = c64_test_harness.get_turbo_mhz(client)
        speed = "turbo off (stock 1 MHz)" if mhz is None else f"turbo {mhz} MHz"
    except Exception as e:  # reporting only; never fail the run on it
        speed = f"unknown ({type(e).__name__})"
    return f"product={product!r} firmware_version={fw!r} cpu={speed}"


class UltimateTarget:
    """What open_ultimate() yields: the transport and the call primitive."""

    def __init__(self, transport, caller, identity):
        self.transport = transport
        self.caller = caller
        self.identity = identity


@contextmanager
def open_ultimate(prg_path, init_timeout=180.0):
    """Acquire the device (DeviceLock held until exit), load and start the test
    PRG, wait for the init sentinel, install the call shim, and yield an
    UltimateTarget."""
    if not os.environ.get("U64_HOST"):
        sys.exit("FATAL: --target ultimate needs U64_HOST in the environment")
    with open(prg_path, "rb") as f:
        prg = f.read()
    load, spin = find_spin(prg)
    body = prg[2:]

    print(f"Harness: c64-test-harness {c64_test_harness.__version__} "
          f"at {os.path.dirname(c64_test_harness.__file__)}", flush=True)
    # baseline_on_entry=False: do not reset the shared device's configuration
    # (CPU speed, REU, ...) on acquire; this run takes it as it finds it.
    mgr = UnifiedManager(backend="u64", lock_timeout=LOCK_WAIT_SECONDS,
                         baseline_on_entry=False)
    try:
        print("Waiting for the device lock...", flush=True)
        t0 = time.monotonic()
        tgt = mgr.acquire()
        try:
            print(f"Device lock held after {time.monotonic() - t0:.0f}s",
                  flush=True)
            identity = describe_device(tgt.client)
            print(f"Device: {identity}", flush=True)
            # A previous run's test PRG may still be spinning with the
            # sentinel set, and run_prg is a bare POST that does not wait for
            # the reset/load: clear the sentinel first so only the program
            # started below can satisfy the wait.
            write_bytes(tgt.transport, 0x02A7, bytes([0]))
            if read_bytes(tgt.transport, 0x02A7, 1)[0] != 0:
                sys.exit("FATAL: could not clear the init sentinel $02A7")
            # If run_prg falls back to write_mem + typing RUN (HTTP 404, see
            # Ultimate64Client.run_prg) there is no reset either, so the same
            # cleared sentinel is what makes the wait below mean something.
            tgt.client.run_prg(prg)
            print(f"PRG started ({len(prg)} bytes)", flush=True)
            got = wait_for_memory(tgt.transport, 0x02A7, 0x42,
                                  timeout=init_timeout, poll_interval=0.5)
            if got is None:
                sys.exit("FATAL: init sentinel $02A7 never became $42")
            # The sentinel proves some test PRG ran init; the three test PRGs
            # share their first bytes, so prove it is THIS build: the whole
            # file body from its load address ($0801 up to the end of the
            # last non-BSS segment) must be on the device. Nothing in that
            # range changes at run time: every non-BSS segment is `type = ro`
            # in cfg/test.cfg, the library code has no self-modifying stores,
            # and the spin hijack (spin+1) only happens later, in HwCaller.
            # BSS is not in the file and is not compared.
            have = read_bytes(tgt.transport, load, len(body))
            if have != body:
                i = first_diff(have, body)
                sys.exit(f"FATAL: device memory differs from the PRG file at "
                         f"${load + i:04X} (body offset {i} of {len(body)}): "
                         f"device {have[i:i + 8].hex()} file {body[i:i + 8].hex()}"
                         ": the test PRG is not running")
            caller = HwCaller(tgt.transport, spin)
            caller.install_shim()
            yield UltimateTarget(tgt.transport, caller, identity)
        finally:
            mgr.release(tgt)
    finally:
        mgr.shutdown()


def first_diff(a, b):
    """Index of the first byte where a and b differ (or the shorter length)."""
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))
