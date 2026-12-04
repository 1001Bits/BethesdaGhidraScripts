# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
"""Ghidra's full auto-analysis with the pipeline's analyzer policy.

run_headless.py gives every importer target this one-time analysis before its
importer runs: Ghidra's default analyzers, with these off
(import_combined_runtime.py does the same for Combined runtimes):

* Function ID (on by default) names game functions after MFC/ConcRT/linker
  library code (reset_fid_false_names.py exists to undo hundreds of such
  names); apply_fid_names.py names the real runtime functions later instead.
* Decompiler Parameter ID decompiles every function, hours on a game
  executable.  Ghidra enables it by default only for PE files under 2 MB, so
  this only pins the default.
* Aggressive Instruction Finder (off by default) creates functions in padding
  and data; pinned off as well.

PDB Universal and Demangler Microsoft stay off too: the shipped executables
have no PDB, and the demangler only reports MFC destructor symbols it cannot
place.
"""
from __future__ import annotations

ANALYZERS_OFF = (
    "Decompiler Parameter ID",
    "Aggressive Instruction Finder",
    "Function ID",
    "PDB Universal",
    "Demangler Microsoft",
)
ANALYZED_OPTION = "Analyzed"    # Ghidra's own "this program was analyzed" flag


def set_analysis_policy(program) -> None:
    """Turn the analyzers in ``ANALYZERS_OFF`` off for *program*."""
    from ghidra.program.model.listing import Program
    options = program.getOptions(Program.ANALYSIS_PROPERTIES)
    for name in ANALYZERS_OFF:
        try:
            options.setBoolean(name, False)
        except Exception:   # an analyzer this Ghidra build does not have
            pass


def unknown_policy_analyzers() -> list:
    """Names in ``ANALYZERS_OFF`` that no analyzer of this Ghidra installation has.

    Ghidra stores an option under any name, so after an analyzer is renamed
    the policy would write a switch nothing reads and the analyzer would run."""
    from ghidra.app.services import Analyzer
    from ghidra.util.classfinder import ClassSearcher
    installed = {str(analyzer.getName()) for analyzer in ClassSearcher.getInstances(Analyzer.class_)}
    return [name for name in ANALYZERS_OFF if name not in installed]


def is_analyzed(program) -> bool:
    from ghidra.program.model.listing import Program
    return bool(program.getOptions(Program.PROGRAM_INFO).getBoolean(ANALYZED_OPTION, False))


def run_full_analysis(program, monitor, end_transaction, label: str = "full auto-analysis") -> list:
    """Run every enabled analyzer over *program* once, in one transaction.

    *end_transaction* is ``pyghidra_result.end_outer_transaction``.  The
    program is not saved here; a cancelled or failed analysis rolls back.
    Returns the names of the analyzers that ran.

    The policy is written before ``initializeOptions``: that call reads each
    analyzer's on/off option once, and a later change is not seen by the run.
    """
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    from ghidra.app.script import GhidraScriptUtil
    from ghidra.program.model.listing import Program

    manager = AutoAnalysisManager.getAnalysisManager(program)
    tx = program.startTransaction(label)
    commit = False
    # WindowsResourceReferenceAnalyzer runs a helper GhidraScript.  Without a
    # bundle host that is an NPE stack trace and no resource references.
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        set_analysis_policy(program)
        manager.initializeOptions()
        manager.reAnalyzeAll(None)
        manager.startAnalysis(monitor)
        if monitor.isCancelled():
            raise RuntimeError("analysis was cancelled")
        program.getOptions(Program.PROGRAM_INFO).setBoolean(ANALYZED_OPTION, True)
        ran = [str(name) for name in manager.getTimedTasks()]
        commit = True
    finally:
        try:
            end_transaction(program, tx, commit, label)
        finally:
            GhidraScriptUtil.releaseBundleHostReference()
    return ran
