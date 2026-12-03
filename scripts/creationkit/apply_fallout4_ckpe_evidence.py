"""Apply exact Fallout 4 Creation Kit CKPE evidence (1.11.137.0 or 1.11.246.0).

This is a convenience entry point for :mod:`apply_ckpe_evidence`; all target,
source, signature, and annotation-only safety checks remain in that shared
driver.  The lock is chosen by the Program's import-time SHA-256: 1.11.137.0
uses CKPE's own database, 1.11.246.0 the same rows remapped through CKPE's
pinned ID tables.  Dry-run remains the default and the Program is never saved
here.
"""

from __future__ import annotations

import json
import os
import sys


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from apply_ckpe_evidence import evidence, run as run_shared  # noqa: E402


LOCK_PATHS = tuple(
    os.path.join(SCRIPT_DIR, "refs", name) for name in (
        "ckpe_fo4_1_11_137_0.lock.json",
        "ckpe_fo4_1_11_246_0.lock.json",
    ))


def lock_for(program):
    """Return the lock whose exact target the Program was imported from."""
    sha256 = str(program.getExecutableSHA256() or "").strip().lower()
    for path in LOCK_PATHS:
        with open(path, "r", encoding="utf-8") as handle:
            target = json.load(handle).get("target") or {}
        if sha256 and sha256 == str(target.get("sha256") or "").lower():
            return path
    raise evidence.CKPEEvidenceError(
        "no Fallout 4 CKPE lock for Program SHA-256 " + (sha256 or "<none>"))


def run(program=None):
    program = program or currentProgram  # noqa: F821
    return run_shared(program=program, lock_path=lock_for(program))


from pyghidra_result import completion_line, script_program  # noqa: E402

if script_program(globals()) is not None:
    run(script_program(globals()))
    # Positive proof of execution; launchers fail closed without it.
    print(completion_line("apply_fallout4_ckpe_evidence"))
