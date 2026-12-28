"""Hotpatch-site safety validator for ``REL::Relocation<...>::write_branch<N>`` trampolines.

A ``write_branch<N>`` patch at ``addr`` is safe iff the overwritten range
``[addr, addr + N)`` either:
  (a) lands exactly on instruction boundaries (consumes a whole number of
      complete instructions, nothing partial), or
  (b) ends INSIDE the same single instruction it starts in (never reaches a
      second distinct instruction at all).

It is UNSAFE the moment it consumes one complete instruction and partially
overwrites the start of the next instruction (which could be jumped/called to
by computed jumps or ICF without a recorded xref).

Usage inside Ghidra:
    from patch_site_check import check_write_branch
    ok, detail = check_write_branch(
        currentProgram,
        currentProgram.getAddressFactory().getAddress("1403eec8f"),
        5,
    )
    print(detail)
    assert ok, detail
"""
from __future__ import annotations

import os
import sys

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from pyghidra_result import script_program  # noqa: E402


def check_write_branch(program, addr, branch_len: int = 5):
    """Validate whether a ``write_branch<branch_len>`` splice at *addr* is safe.

    Returns ``(ok: bool, detail: str)``.
    """
    if branch_len <= 0:
        return False, "branch_len must be positive (got %r)" % (branch_len,)
    listing = program.getListing()
    first = listing.getInstructionAt(addr)
    if first is None:
        return False, "no instruction at %s (undefined bytes / mid-instruction address)" % addr

    consumed = 0
    boundaries = []
    cur = first
    while consumed < branch_len:
        if cur is None:
            return False, (
                "disassembly gap while walking from %s "
                "(ran out of instructions before covering %d bytes)"
            ) % (addr, branch_len)
        boundaries.append((cur.getAddress(), int(cur.getLength())))
        consumed += int(cur.getLength())
        cur = cur.getNext()

    if consumed == branch_len:
        return True, (
            "safe: %d bytes cover exactly %d whole instruction(s), ends on a boundary"
        ) % (branch_len, len(boundaries))

    if len(boundaries) == 1:
        return True, (
            "safe: %d bytes end inside the single %d-byte instruction at %s "
            "(never reaches a second instruction)"
        ) % (branch_len, boundaries[0][1], boundaries[0][0])

    bad_addr, bad_len = boundaries[-1]
    overwritten = branch_len - (consumed - bad_len)
    return False, (
        "UNSAFE: %d-byte patch fully consumes %d instruction(s) then partially "
        "overwrites %d of %d bytes of the instruction at %s -- that address is a "
        "real instruction boundary anything could target, not just this patch's "
        "trampoline. Relocate earlier (to a single instruction of %d+ bytes) or "
        "extend the trampoline to cover through a boundary and resume at %s."
    ) % (branch_len, len(boundaries) - 1, overwritten, bad_len, bad_addr,
         branch_len, bad_addr)


def _main():
    prog = script_program(globals())
    if prog is None:
        return
    addr_hex = os.environ.get("BGS_PATCH_ADDR", "").strip()
    branch_len = int(os.environ.get("BGS_PATCH_LEN", "5") or 5)
    if not addr_hex:
        print("patch_site_check: set BGS_PATCH_ADDR (and optional BGS_PATCH_LEN) "
              "or import check_write_branch(program, addr, branch_len).")
        return
    addr = prog.getAddressFactory().getAddress(addr_hex)
    ok, detail = check_write_branch(prog, addr, branch_len)
    print(("SAFE: " if ok else "UNSAFE: ") + detail)


if __name__ == "__main__":
    _main()
