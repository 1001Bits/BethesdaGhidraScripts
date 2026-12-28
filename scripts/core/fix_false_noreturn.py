#!/usr/bin/env python3
r"""Clear Ghidra's non-returning mark from functions that do return.

Ghidra's "Non-Returning Functions" analyzers mark a function non-returning
and give every call to it a ``CALL_RETURN`` flow override, so flow stops after
the call and the caller is cut in two (the code after the call becomes a false
function start).  When the guess is wrong, the function's own body proves it:
it holds a plain return instruction.

A non-returning function is fixed only when both hold:

* its body contains a plain return (``RET``: terminal flow that is neither a
  call nor a jump), so a path through it returns;
* a ranges table (``0xRVA|size``, bound to one executable by its
  ``# exe_sha256=`` header) shows at least one caller continuing past a call
  to it: the call and the instruction after it lie inside one listed function.

Externals, thunks and functions with a USER_DEFINED signature are left alone,
and so is any function on Ghidra's own list of PE functions that never return
(``PEFunctionsThatDoNotReturn``: ``_exit``, ``_CxxThrowException@8`` ...) or
whose body calls one: those wrappers end in a ``RET`` Ghidra can flow to only
because it does not know the Windows call before it (``ExitProcess``,
``RaiseException``) never returns.
A fix clears the mark, resets the ``CALL_RETURN`` override (or a fall-through
override to nothing) on every call to the function or to its thunks, and
re-flows each caller whose flow then enters no other function
(``CreateFunctionCmd.fixupFunctionBody``); a caller whose flow would enter
another function is left to ``merge_split_functions.py``, run afterwards.
Re-flowed bodies can reveal returns in other marked functions, so the passes
repeat until nothing changes (``--max-rounds``).

Code after a call Ghidra took for non-returning was usually never disassembled.
A last pass therefore disassembles the undefined bytes after every call that
falls through, where a listed function continues past the call and neither
data nor another instruction is there, and re-flows that caller.

Dry run by default: the program is opened read-only and the fixes really run
inside a transaction that is rolled back, so the numbers are real.  ``--apply``
commits in one transaction and saves.  Each run writes a new, never-overwritten
evidence CSV under ``build/evidence/noreturn_fixes/``.

Usage (Ghidra GUI closed)::

    py -3.13 scripts/core/fix_false_noreturn.py \
        --program-path /FalloutNV/FalloutNV_1_4_0_525.exe \
        --ranges scripts/commonlibnvse/refs/fnv_function_ranges.csv [--apply]
"""
from __future__ import annotations

import argparse
import bisect
import collections
import csv
import os
import re
import sys
from collections import namedtuple
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from apply_name_table import evidence_path  # noqa: E402
from ghidra_project import default_projects_dir, find_program, open_program, open_user_project  # noqa: E402
from merge_split_functions import iterate, read_ranges  # noqa: E402
from pyghidra_result import end_outer_transaction  # noqa: E402
from type_member_this import NO_DEADLINE, Deadline, StopRun  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
EVIDENCE_DIR = REPO / "build" / "evidence" / "noreturn_fixes"
KNOWN_NORETURN_LIST = GHIDRA_DIR / "Ghidra" / "Features" / "Base" / "data" / "PEFunctionsThatDoNotReturn"

Row = namedtuple("Row", "round rva name decision sites continuing cleared")
GhidraApi = namedtuple("GhidraApi",
                       "call_return no_override user_defined flow_body fixup disassemble",
                       defaults=(None,))


class RangeIndex:
    """Which listed function holds an RVA."""

    def __init__(self, ranges):
        self.ranges = sorted(ranges)
        self.starts = [start for start, _size in self.ranges]

    def holding(self, rva):
        index = bisect.bisect_right(self.starts, rva) - 1
        if index >= 0:
            start, size = self.ranges[index]
            if rva < start + size:
                return start, size
        return None

    def continues(self, call_rva, next_rva):
        """True when the call and the instruction after it share one listed function."""
        listed = self.holding(call_rva)
        return listed is not None and next_rva < listed[0] + listed[1]


def read_known_noreturn(path=KNOWN_NORETURN_LIST):
    """Ghidra's names of PE functions that never return, one per line, ``#`` comments."""
    with open(path, encoding="utf-8") as handle:
        return frozenset(line.strip() for line in handle
                         if line.strip() and not line.lstrip().startswith("#"))


def is_known_noreturn(name, known):
    """True when ``name`` (leading underscores and an ``@N`` suffix aside) is listed."""
    bare = str(name).lstrip("_")
    return bare in known or bare.split("@", 1)[0] in known


def calls_known_noreturn(function, program, known):
    """True when the body calls a listed function, directly or through a thunk."""
    functions = program.getFunctionManager()
    for instruction in iterate(program.getListing().getInstructions(function.getBody(), True)):
        if not instruction.getFlowType().isCall():
            continue
        for reference in instruction.getReferencesFrom():
            if not reference.getReferenceType().isCall():
                continue
            callee = functions.getFunctionAt(reference.getToAddress())
            seen = set()
            while callee is not None:
                entry = callee.getEntryPoint()
                key = entry.getOffset() if hasattr(entry, "getOffset") else entry
                if key in seen:
                    break
                seen.add(key)
                if is_known_noreturn(callee.getName(), known):
                    return True
                callee = callee.getThunkedFunction(False) if callee.isThunk() else None
    return False


def is_plain_return(flow):
    """``RET``: terminal flow that is neither a call nor a jump."""
    return flow.isTerminal() and not flow.isCall() and not flow.isJump()


def has_return(function, listing):
    return any(is_plain_return(instruction.getFlowType())
               for instruction in iterate(listing.getInstructions(function.getBody(), True)))


def call_sites(function, references, listing):
    """Call instructions reaching ``function`` directly or through its thunks, thunks of thunks included."""
    entries = [function.getEntryPoint()] + list(function.getFunctionThunkAddresses(True) or ())
    sites = []
    for entry in entries:
        for reference in references.getReferencesTo(entry):
            if not reference.getReferenceType().isCall():
                continue
            instruction = listing.getInstructionAt(reference.getFromAddress())
            if instruction is not None:
                sites.append(instruction)
    return sites


def judge(function, program, index, api, known=frozenset(), keep_name=None):
    """``(decision, sites, continuing)`` for one non-returning function."""
    if function.isExternal():
        return "kept:external", [], 0
    if function.isThunk():
        return "kept:thunk", [], 0
    if function.getSignatureSource() == api.user_defined:
        return "kept:user-signature", [], 0
    if is_known_noreturn(function.getName(), known):
        return "kept:known-noreturn", [], 0
    if keep_name is not None and keep_name.search(str(function.getName(True))):
        return "kept:by-name", [], 0
    listing = program.getListing()
    if not has_return(function, listing):
        return "kept:no-return-instruction", [], 0
    if calls_known_noreturn(function, program, known):
        return "kept:calls-known-noreturn", [], 0
    base_offset = program.getImageBase().getOffset()
    sites = call_sites(function, program.getReferenceManager(), listing)
    continuing = sum(1 for site in sites if index.continues(
        site.getMinAddress().getOffset() - base_offset,
        site.getMaxAddress().getOffset() - base_offset + 1))
    if not continuing:
        return "kept:no-listed-continuation", sites, 0
    return "fix", sites, continuing


def clear_site(instruction, api):
    """Let a call fall through again; True when something changed."""
    if instruction.getFlowOverride() == api.call_return:
        instruction.setFlowOverride(api.no_override)
        return True
    if instruction.isFallThroughOverridden() and instruction.getFallThrough() is None:
        instruction.clearFallThroughOverride()
        return True
    return False


def reflow_callers(program, sites, monitor, api, counts, key="caller"):
    """Re-flow each calling function whose flow now enters no other function."""
    functions = program.getFunctionManager()
    seen = set()
    for site in sites:
        caller = functions.getFunctionContaining(site.getMinAddress())
        if caller is None or caller.isThunk():
            counts[key + "-missing"] += 1
            continue
        entry = caller.getEntryPoint()
        if entry in seen:
            continue
        seen.add(entry)
        flow = api.flow_body(program, entry, monitor)
        if any(other.getEntryPoint() != entry
               for other in iterate(functions.getFunctionsOverlapping(flow))):
            counts[key + "-left-to-merge"] += 1
            continue
        api.fixup(program, caller, monitor)
        counts[key + "-reflowed"] += 1


def fill_gaps(program, index, monitor, api, counts):
    """Disassemble the undefined bytes after calls that fall through, inside a
    listed function that continues past the call; re-flow those callers."""
    listing = program.getListing()
    base_offset = program.getImageBase().getOffset()
    filled = []
    for instruction in iterate(listing.getInstructions(True)):
        if not instruction.getFlowType().isCall():
            continue
        after = instruction.getFallThrough()
        if after is None or listing.getInstructionAt(after) is not None:
            continue
        if listing.getDefinedDataContaining(after) is not None:
            counts["gap-data"] += 1
            continue
        if listing.getInstructionContaining(after) is not None:
            counts["gap-mid-instruction"] += 1
            continue
        if not index.continues(instruction.getMinAddress().getOffset() - base_offset,
                               after.getOffset() - base_offset):
            counts["gap-unlisted"] += 1
            continue
        filled.append((instruction, after))
    for instruction, after in filled:
        if listing.getInstructionAt(after) is None:   # an earlier fill may have reached it
            api.disassemble(program, after, monitor)
        counts["gap-disassembled"] += 1
    reflow_callers(program, [instruction for instruction, _after in filled], monitor, api,
                   counts, "gap-caller")


def run(program, index, monitor, api, rows, counts, max_rounds=4, deadline=NO_DEADLINE,
        known=frozenset(), keep_name=None):
    """Fix rounds until nothing changes; one row per judged function and round."""
    functions = program.getFunctionManager()
    fixed = set()
    for round_no in range(1, max_rounds + 1):
        deadline.check("round {}".format(round_no))
        marked = [f for f in functions.getFunctions(True)
                  if f.hasNoReturn() and f.getEntryPoint() not in fixed]
        changed = False
        for function in marked:
            decision, sites, continuing = judge(function, program, index, api, known, keep_name)
            cleared = 0
            if decision == "fix":
                function.setNoReturn(False)
                cleared = sum(1 for site in sites if clear_site(site, api))
                reflow_callers(program, sites, monitor, api, counts)
                fixed.add(function.getEntryPoint())
                changed = True
            if decision == "fix" or round_no == 1:
                rows.append(Row(round_no, function.getEntryPoint().getOffset()
                                - program.getImageBase().getOffset(),
                                str(function.getName(True)), decision, len(sites),
                                continuing, cleared))
        if not changed:
            break
    deadline.check("gaps")
    fill_gaps(program, index, monitor, api, counts)
    return fixed


def ghidra_api():
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.program.model.listing import FlowOverride
    from ghidra.program.model.symbol import SourceType
    # Only compared against (an analyst's signature is never touched); this
    # module never writes USER_DEFINED.
    analyst_source = SourceType.USER_DEFINED
    return GhidraApi(
        call_return=FlowOverride.CALL_RETURN,
        no_override=FlowOverride.NONE,
        user_defined=analyst_source,
        flow_body=lambda program, entry, monitor: CreateFunctionCmd.getFunctionBody(
            program, entry, False, monitor),
        fixup=CreateFunctionCmd.fixupFunctionBody,
        disassemble=lambda program, address, monitor: DisassembleCommand(
            address, None, True).applyTo(program, monitor))


def write_evidence(path, mode, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["mode", "round", "rva", "name", "decision", "call_sites",
                         "listed_continuations", "sites_cleared"])
        for row in sorted(rows, key=lambda r: (r.round, r.rva)):
            writer.writerow([mode, row.round, "0x{:08X}".format(row.rva), row.name, row.decision,
                             row.sites, row.continuing, row.cleared])


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--ranges", required=True, help="0xRVA|size table naming the program's exe")
    ap.add_argument("--project-dir", default=str(default_projects_dir()))
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--evidence-dir", help="default build/evidence/noreturn_fixes")
    ap.add_argument("--max-rounds", type=int, default=4)
    ap.add_argument("--keep-name", metavar="REGEX",
                    help="keep the mark on functions whose qualified name matches (e.g. "
                         "assertion or error reporters that may end the program)")
    ap.add_argument("--time-limit", type=float, default=60,
                    help="minutes before the run stops cleanly with nothing kept; "
                         "0 = no limit (default %(default)s)")
    ap.add_argument("--max-heap", default="4g", help="JVM heap (default %(default)s)")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    table_sha, ranges = read_ranges(args.ranges)
    index = RangeIndex(ranges)
    known = read_known_noreturn()
    keep_name = re.compile(args.keep_name) if args.keep_name else None
    print("ranges: {} for exe {}; {} known non-returning names".format(
        len(ranges), table_sha[:12], len(known)))
    deadline = Deadline(args.time_limit)

    from runtime_guard import start_pyghidra
    start_pyghidra(GHIDRA_DIR, max_heap=args.max_heap)
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

    monitor = ConsoleTaskMonitor()
    api = ghidra_api()
    evidence = evidence_path(args.program_path, args.evidence_dir or EVIDENCE_DIR)
    mode = "apply" if args.apply else "dry-run"
    rows, counts, failure, stopped = [], collections.Counter(), None, None
    try:
        with open_user_project(args.project_dir, args.project_name) as project:
            domain_file = find_program(project.getProjectData().getRootFolder(), args.program_path)
            if domain_file is None:
                raise SystemExit("{} is not in the project".format(args.program_path))
            consumer = java.lang.Object()
            program = open_program(domain_file, consumer, monitor, write=args.apply)
            try:
                program_sha = str(program.getExecutableSHA256() or "").lower()
                if program_sha != table_sha:
                    raise SystemExit("{} was imported from {}, but the ranges name {}".format(
                        args.program_path, program_sha[:12] or "an unknown exe", table_sha[:12]))
                tx = program.startTransaction("Clear false non-returning marks ({})".format(mode))
                commit = False
                try:
                    run(program, index, monitor, api, rows, counts, args.max_rounds, deadline,
                        known, keep_name)
                    commit = bool(args.apply)
                except StopRun:
                    raise
                except Exception as error:  # noqa: BLE001 -- rolled back, evidence kept
                    failure = str(error)
                    print("ROLLED BACK: " + failure)
                finally:
                    end_outer_transaction(program, tx, commit, "clear false non-returning marks")
                if commit:
                    program.save("Cleared false non-returning marks", monitor)
            finally:
                program.release(consumer)
    except StopRun as stop:
        stopped = str(stop)
        print("STOPPED, nothing kept: {}".format(stopped))

    write_evidence(evidence, "stopped" if stopped else "failed" if failure else mode, rows)
    print("{} {}:".format("APPLIED" if args.apply and not (failure or stopped) else "DRY-RUN"
                          if not args.apply else "NOT APPLIED", args.program_path))
    first = collections.Counter(r.decision for r in rows if r.round == 1)
    for decision, count in sorted(first.items(), key=lambda i: -i[1]):
        print("  round 1  {:<30} {}".format(decision, count))
    later = collections.Counter(r.round for r in rows if r.round > 1)
    for round_no in sorted(later):
        print("  round {}  fix                            {}".format(round_no, later[round_no]))
    print("  call sites cleared: {}".format(sum(r.cleared for r in rows)))
    for key in ("caller-reflowed", "caller-left-to-merge", "caller-missing", "gap-disassembled",
                "gap-data", "gap-mid-instruction", "gap-unlisted", "gap-caller-reflowed",
                "gap-caller-left-to-merge", "gap-caller-missing"):
        print("  {:<24} {}".format(key, counts[key]))
    if failure:
        print("  FAILED, nothing kept: {}".format(failure))
    print("  evidence -> {}".format(evidence))
    return 1 if failure else 3 if stopped else 0


if __name__ == "__main__":
    sys.exit(main())
