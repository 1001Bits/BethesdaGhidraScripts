#!/usr/bin/env python3
r"""Recover the jump tables Ghidra left unresolved inside listed functions.

``merge_split_functions.py`` rolls a parent back as ``uncovered`` when, after
its rebuild, part of the listed range is reached by no function body.  Code
that only a computed jump reaches -- the case blocks of an x86 jump table,
``jmp dword ptr [reg*4 + table]`` -- looks exactly like that while Ghidra has
not recovered the table: the jump carries no flow references, so flow stops.

This runs Ghidra's own decompiler-based switch recovery, the per-function step
of the "Decompiler Switch Analysis" analyzer: every function that holds an
unresolved computed jump (one without a computed reference) of a target range
is decompiled with the analyzer's settings (``SwitchAnalysisDecompileConfigurer``)
and ``DecompilerSwitchAnalysisCmd`` adds the case references, labels the switch
and its table, disassembles the cases and re-flows that function.

Targets are the parents a merge run rolled back (``--merge-evidence``, for the
``--reason`` kinds, default ``uncovered``) or, without it, every listed range
that holds an unresolved computed jump and whose flow from the listed start
leaves a gap of those kinds.  A function is decompiled only when its entry lies
inside the listed range (or no function holds the jump: Ghidra's undefined
function); thunks are skipped and no function is decompiled twice.  Its tables
are applied only when every one is sane: each case inside the listed range, on
an instruction start or bytes not typed as data (never mid-instruction), and the
table entries neither on code nor inside other typed data, which the command
would clear.  Otherwise that function is refused and nothing of it is applied.

Reported per parent: its computed jumps and how many gained references, the
bytes of the listed range that flow from the listed start reaches (through the
fragments, as a merge would) before and after, the first gap before and after
with the kind of instruction in front of it (a ``computed-jump`` there is the
switch hypothesis), and growth of a recovered function outside the listed range.

Dry run by default: the program is opened read-only and the recovery really
runs inside a transaction that is rolled back, so the numbers are real.
``--apply`` commits in one transaction and saves.  ``--time-limit`` stops
cleanly with nothing kept.  Each run writes a new, never-overwritten evidence
CSV under ``build/evidence/switch_tables/``.  Run ``merge_split_functions.py``
again afterwards: it merges the parents whose ranges are now covered.

Usage (Ghidra GUI closed)::

    py -3.13 scripts/core/recover_switch_tables.py \
        --program-path /FalloutNV/FalloutNV_1_4_0_525.exe \
        --ranges scripts/commonlibnvse/refs/fnv_function_ranges.csv \
        --merge-evidence build/evidence/function_merges/<newest FalloutNV_*.csv> [--apply]
"""
from __future__ import annotations

import argparse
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
from fix_false_noreturn import RangeIndex  # noqa: E402
from ghidra_project import find_program, open_program, open_user_project  # noqa: E402
from merge_split_functions import (FUNCLET_RE, body_ranges, gap_problem, iterate,  # noqa: E402
                                   read_bytes, read_ranges)
from pyghidra_result import end_outer_transaction  # noqa: E402
from type_member_this import NO_DEADLINE, Deadline, StopRun  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
EVIDENCE_DIR = REPO / "build" / "evidence" / "switch_tables"
GAP_KINDS = ("uncovered", "call-without-fallthrough", "flow-overlaps-function")

Target = namedtuple("Target", "start size reason")
Row = namedtuple("Row", "parent name decision jumps unresolved resolved cases owners reach_before "
                 "reach_after gap_before before_gap gap_after after_gap outside detail",
                 defaults=(0, 0, 0, 0, "", 0, 0, "", "", "", "", 0, ""))
GhidraApi = namedtuple("GhidraApi", "default_source span_set reach open_decompiler decompile "
                       "switch_cmd undefined_function is_undefined")


class EvidenceError(ValueError):
    """A merge evidence CSV that is malformed or written for another program."""


def evidence_stem(program_path):
    """The file-name stem ``evidence_path`` gives a program's evidence."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", program_path.strip("/"))


def read_merge_evidence(path, program_path, reasons=("uncovered",)):
    """``{parent RVA: reason}`` of the parents a merge run rolled back for one of
    ``reasons`` (None: any reason)."""
    if not Path(path).name.startswith(evidence_stem(program_path) + "."):
        raise EvidenceError("{} is not merge evidence of {}".format(Path(path).name, program_path))
    parents = {}
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        missing = {"parent", "fragment", "action", "reason"} - set(reader.fieldnames or ())
        if missing:
            raise EvidenceError("{}: missing columns {}".format(path, sorted(missing)))
        for row in reader:
            if row["action"] != "rolled-back":
                continue
            if reasons is None or row["reason"].split("@")[0] in reasons:
                parents.setdefault(int(row["parent"], 16), row["reason"])
    return parents


def is_computed_jump(instruction):
    flow = instruction.getFlowType()
    return flow.isJump() and flow.isComputed()


def resolved(instruction):
    """True once a computed jump has a computed reference (the analyzer's own test)."""
    return any(reference.getReferenceType().isComputed()
               for reference in instruction.getReferencesFrom())


def computed_jumps(program, ranges, api):
    """``{listed start: [computed jump]}`` for the jumps inside the given listed ranges."""
    base = program.getImageBase()
    index = RangeIndex(ranges)
    view = api.span_set([(base.add(start), base.add(start + size - 1)) for start, size in ranges])
    found = collections.defaultdict(list)
    for instruction in iterate(program.getListing().getInstructions(view, True)):
        if is_computed_jump(instruction):
            listed = index.holding(instruction.getMinAddress().getOffset() - base.getOffset())
            if listed is not None:
                found[listed[0]].append(instruction)
    return found


def clipped(spans, start, end):
    """Inclusive RVA ``spans`` clipped to ``[start, end)``."""
    return [(max(lo, start), min(hi, end - 1)) for lo, hi in spans if lo < end and hi >= start]


def outside_bytes(function, start, end, base_offset):
    """Bytes of ``function``'s body outside ``[start, end)``."""
    spans = body_ranges(function.getBody(), base_offset)
    return (sum(hi - lo + 1 for lo, hi in spans)
            - sum(hi - lo + 1 for lo, hi in clipped(spans, start, end)))


def kept_spans(program, start, size, api):
    """Body spans of the functions in the range a merge keeps: thunks, funclets, named
    (not the parent: the merge rebuilds it from flow)."""
    base = program.getImageBase()
    overlapping = program.getFunctionManager().getFunctionsOverlapping(
        api.span_set([(base.add(start), base.add(start + size - 1))]))
    spans = []
    for function in iterate(overlapping):
        if function.getEntryPoint().getOffset() - base.getOffset() == start:
            continue
        if (function.isThunk() or FUNCLET_RE.search(str(function.getName(True)))
                or function.getSymbol().getSource() != api.default_source):
            spans.extend(body_ranges(function.getBody(), base.getOffset()))
    return spans


def flow_kind(instruction):
    """The kind of instruction that ends right before a gap."""
    if instruction is None:
        return "no-instruction"
    flow = instruction.getFlowType()
    if flow.isCall():
        return "call" if instruction.getFallThrough() is not None else "call-no-fallthrough"
    if flow.isJump():
        if flow.isComputed():
            return "computed-jump"
        return "conditional-jump" if flow.isConditional() else "jump"
    if flow.isTerminal():
        return "return"
    return "fallthrough"


def measure(program, start, size, api, read, monitor):
    """``(bytes reached, first gap, kind before it)`` for one listed range.

    Flow runs from the listed start through other functions (``getFunctionBody``
    with ``includeOtherFunctions``), as it will once a merge removes the
    fragments; the gap test is the merge's own (padding and data are fine).
    The kind is the instruction in front of the gap, ``/no-code`` when no
    instruction starts the gap (dead filler, or bytes never disassembled).
    """
    base = program.getImageBase()
    reach = clipped(body_ranges(api.reach(program, base.add(start), monitor), base.getOffset()),
                    start, start + size)
    gap = gap_problem(program, start, size, reach + kept_spans(program, start, size, api), read)
    kind = ""
    if gap is not None:
        lo = int(gap.split("@")[1].split(":")[0], 16)
        listing = program.getListing()
        kind = flow_kind(listing.getInstructionContaining(base.add(lo - 1)))
        if listing.getInstructionAt(base.add(lo)) is None:
            kind += "/no-code"
    return sum(hi - lo + 1 for lo, hi in reach), gap, kind


def owners_of(program, start, end, jumps, monitor, api):
    """``([(function, kind)], refusals)``: the functions holding ``jumps``."""
    functions = program.getFunctionManager()
    base_offset = program.getImageBase().getOffset()
    owners, refusals, seen = [], [], set()
    for jump in jumps:
        where = "@0x{:X}".format(jump.getMinAddress().getOffset() - base_offset)
        owner = functions.getFunctionContaining(jump.getMinAddress())
        if owner is None:
            owner, kind = api.undefined_function(program, jump.getMinAddress(), monitor), "undefined"
            if owner is None:
                refusals.append("no-owner" + where)
                continue
        elif owner.isThunk():
            refusals.append("owner-thunk" + where)
            continue
        else:
            entry = owner.getEntryPoint().getOffset() - base_offset
            if not start <= entry < end:
                refusals.append("owner-outside-range" + where)
                continue
            kind = "parent" if entry == start else "inside"
        key = owner.getEntryPoint().getOffset()
        if key not in seen:
            seen.add(key)
            owners.append((owner, kind))
    return owners, refusals


def table_problem(table, start, end, listing, base_offset, api):
    """Why applying one recovered table would be unsafe, or None."""
    for case in table.getCases():
        rva = case.getOffset() - base_offset
        if not start <= rva < end:
            return "case-outside-range@0x{:X}".format(rva)
        instruction = listing.getInstructionContaining(case)
        if instruction is not None and instruction.getMinAddress() != case:
            return "case-offcut@0x{:X}".format(rva)
        data = listing.getDefinedDataContaining(case)
        if data is not None and not api.is_undefined(data):
            return "case-on-data@0x{:X}".format(rva)
    for load in table.getLoadTables() or ():
        first, size = load.getAddress(), load.getSize()
        for index in range(load.getNum()):
            entry = first.add(index * size)
            where = "@0x{:X}".format(entry.getOffset() - base_offset)
            if any(listing.getInstructionContaining(entry.add(k)) is not None for k in range(size)):
                return "table-over-code" + where
            data = listing.getDefinedDataContaining(entry)
            if data is not None and data.getMinAddress() != entry and not api.is_undefined(data):
                # CreateDataCmd(force) would clear the data that holds this entry.
                return "table-over-data" + where
    return None


def recover_owner(program, owner, start, end, monitor, api, decompiler):
    """``(tables applied, problem)``: decompile one function and apply its new tables."""
    results = api.decompile(decompiler, owner, monitor)
    if results is None or not results.decompileCompleted():
        message = " ".join(str((results.getErrorMessage() if results is not None else "")
                               or "no result").split())
        return 0, "decompile-failed:" + message[:80]
    listing = program.getListing()
    functions = program.getFunctionManager()
    cmd = api.switch_cmd(results)
    pending = []
    for table in results.getHighFunction().getJumpTables() or ():
        switch = table.getSwitchAddress()
        instruction = listing.getInstructionAt(switch)
        if instruction is None:
            continue
        holder = functions.getFunctionContaining(switch)
        if holder is not None and holder.getEntryPoint() != owner.getEntryPoint():
            continue                    # the command skips a switch another function owns
        if cmd.hasAllReferences(monitor, table, instruction, holder):
            continue
        pending.append(table)
    if not pending:
        return 0, "no-table"
    base_offset = program.getImageBase().getOffset()
    for table in pending:
        problem = table_problem(table, start, end, listing, base_offset, api)
        if problem:
            return 0, problem
    cmd.applyTo(program, monitor)
    status = cmd.getStatusMsg()
    return len(pending), ("status:" + " ".join(str(status).split())[:80]) if status else None


def recover_parent(program, target, jumps, monitor, api, decompiler, read, done):
    """The evidence row of one target parent; recovers its tables in place."""
    start, size = target.start, target.size
    end = start + size
    base_offset = program.getImageBase().getOffset()
    parent = program.getFunctionManager().getFunctionAt(program.getImageBase().add(start))
    if parent is None:
        return Row(start, "", "parent-missing", len(jumps), gap_before=target.reason)
    name = str(parent.getName(True))
    if parent.isThunk():
        return Row(start, name, "parent-thunk", len(jumps), gap_before=target.reason)
    reach_before, gap_before, before_gap = measure(program, start, size, api, read, monitor)
    pending = [jump for jump in jumps if not resolved(jump)]
    common = dict(jumps=len(jumps), unresolved=len(pending), reach_before=reach_before,
                  reach_after=reach_before, gap_before=gap_before or "", before_gap=before_gap,
                  gap_after=gap_before or "", after_gap=before_gap)
    if not jumps:
        return Row(start, name, "no-computed-jump", **common)
    if not pending:
        return Row(start, name, "resolved-already", **common)
    owners, problems = owners_of(program, start, end, pending, monitor, api)
    outside, kinds = 0, []
    for owner, kind in owners:
        key = owner.getEntryPoint().getOffset()
        if key in done:
            problems.append("owner-done@0x{:X}".format(key - base_offset))
            continue
        done.add(key)
        kinds.append(kind)
        before = outside_bytes(owner, start, end, base_offset) if kind != "undefined" else 0
        tables, problem = recover_owner(program, owner, start, end, monitor, api, decompiler)
        if problem:
            problems.append(problem)
        if tables and kind != "undefined":
            outside += outside_bytes(owner, start, end, base_offset) - before
    gained = [jump for jump in pending if resolved(jump)]
    cases = sum(1 for jump in gained for reference in jump.getReferencesFrom()
                if reference.getReferenceType().isComputed())
    reach_after, gap_after, after_gap = measure(program, start, size, api, read, monitor)
    if gained:
        decision = "covered" if gap_after is None else "partial"
    else:
        decision = re.split(r"[@:]", problems[0])[0] if problems else "no-table"
    common.update(reach_after=reach_after, gap_after=gap_after or "", after_gap=after_gap)
    return Row(start, name, decision, resolved=len(gained), cases=cases,
               owners="+".join(kinds), outside=outside, detail="; ".join(problems), **common)


def evidence_targets(parents, ranges):
    """``(targets, unlisted parents)`` for the parents read from merge evidence."""
    size_of = dict(ranges)
    targets = [Target(p, size_of[p], reason) for p, reason in sorted(parents.items()) if p in size_of]
    return targets, sorted(p for p in parents if p not in size_of)


def gap_targets(program, ranges, jumps_by_start, reasons, monitor, api, read):
    """Listed ranges with an unresolved computed jump whose flow leaves a gap of ``reasons``."""
    size_of = dict(ranges)
    base = program.getImageBase()
    functions = program.getFunctionManager()
    targets = []
    for start in sorted(jumps_by_start):
        if all(resolved(jump) for jump in jumps_by_start[start]):
            continue
        if functions.getFunctionAt(base.add(start)) is None:
            continue
        _reach, gap, _kind = measure(program, start, size_of[start], api, read, monitor)
        if gap is None or (reasons is not None and gap.split("@")[0] not in reasons):
            continue
        targets.append(Target(start, size_of[start], gap))
    return targets


def sample(targets, count):
    """``count`` targets spread evenly over the list (all of them when fewer)."""
    if count <= 0 or count >= len(targets):
        return list(targets)
    return [targets[i * len(targets) // count] for i in range(count)]


def run(program, targets, jumps_by_start, monitor, api, decompiler, read, rows,
        deadline=NO_DEADLINE):
    """One row per target; a stop raises after the rows so far."""
    done = set()
    for index, target in enumerate(targets):
        deadline.check("parent {} of {}".format(index, len(targets)))
        if index and index % 250 == 0:
            print("  {} of {} parents, {} recovered".format(
                index, len(targets), sum(1 for r in rows if r.resolved)), flush=True)
        rows.append(recover_parent(program, target, jumps_by_start.get(target.start, []),
                                   monitor, api, decompiler, read, done))


def ghidra_api(timeout=60):
    from ghidra.app.cmd.function import CreateFunctionCmd, DecompilerSwitchAnalysisCmd
    from ghidra.app.decompiler import DecompInterface
    from ghidra.app.plugin.core.analysis import SwitchAnalysisDecompileConfigurer
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.data import Undefined
    from ghidra.program.model.symbol import SourceType
    from ghidra.util import UndefinedFunction

    def span_set(pairs):
        view = AddressSet()
        for lo, hi in pairs:
            view.addRange(lo, hi)
        return view

    def open_decompiler(program):
        decompiler = DecompInterface()
        SwitchAnalysisDecompileConfigurer(program).configure(decompiler)
        if not decompiler.openProgram(program):
            message = decompiler.getLastMessage()
            decompiler.dispose()
            raise RuntimeError("the decompiler did not open the program: {}".format(message))
        return decompiler

    return GhidraApi(
        default_source=SourceType.DEFAULT,
        span_set=span_set,
        reach=lambda program, entry, monitor: CreateFunctionCmd.getFunctionBody(
            program, entry, True, monitor),
        open_decompiler=open_decompiler,
        decompile=lambda decompiler, function, monitor: decompiler.decompileFunction(
            function, timeout, monitor),
        switch_cmd=DecompilerSwitchAnalysisCmd,
        undefined_function=UndefinedFunction.findFunctionUsingSimpleBlockModel,
        is_undefined=lambda data: Undefined.isUndefined(data.getDataType()))


HEADER = ["mode", "parent", "parent_name", "decision", "computed_jumps", "unresolved", "resolved",
          "cases_added", "owners", "reach_before", "reach_after", "gap_before", "before_gap",
          "gap_after", "after_gap", "outside_growth", "detail"]


def write_evidence(path, mode, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(HEADER)
        for row in sorted(rows, key=lambda r: r.parent):
            writer.writerow([mode, "0x{:08X}".format(row.parent)] + list(row[1:]))


def summary(rows):
    """``(decisions, kinds before the first gap, totals)`` of a run's rows."""
    decisions = collections.Counter(row.decision for row in rows)
    before = collections.Counter(row.before_gap or "-" for row in rows if row.gap_before)
    totals = {"parents with new jump-table references": sum(1 for r in rows if r.resolved),
              "jumps resolved": sum(r.resolved for r in rows),
              "case references added": sum(r.cases for r in rows),
              "newly reachable bytes": sum(r.reach_after - r.reach_before for r in rows),
              "parents now covered": decisions["covered"],
              "bytes grown outside listed ranges": sum(r.outside for r in rows)}
    return decisions, before, totals


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--ranges", required=True, help="0xRVA|size table naming the program's exe")
    ap.add_argument("--merge-evidence", help="merge_split_functions evidence CSV: target the "
                    "parents it rolled back (default: compute them from the ranges table)")
    ap.add_argument("--reason", action="append", choices=GAP_KINDS + ("all",),
                    help="rolled-back reason to target (repeatable; default uncovered)")
    ap.add_argument("--limit", type=int, default=0,
                    help="an evenly spaced sample of N targets, for a quick look (0: all)")
    ap.add_argument("--decompile-timeout", type=int, default=60,
                    help="seconds per decompiled function (default %(default)s, the analyzer's)")
    ap.add_argument("--project-dir", default="C:/GhidraProjects")
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--evidence-dir", help="default build/evidence/switch_tables")
    ap.add_argument("--time-limit", type=float, default=60,
                    help="minutes before the run stops cleanly with nothing kept; "
                         "0 = no limit (default %(default)s)")
    ap.add_argument("--max-heap", default="4g", help="JVM heap (default %(default)s)")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    reasons = None if "all" in (args.reason or ()) else tuple(args.reason or ("uncovered",))
    table_sha, ranges = read_ranges(args.ranges)
    parents = (read_merge_evidence(args.merge_evidence, args.program_path, reasons)
               if args.merge_evidence else None)
    print("ranges: {} for exe {}; targets: {}".format(
        len(ranges), table_sha[:12], "{} parents from {}".format(len(parents), Path(
            args.merge_evidence).name) if parents is not None else "computed from the ranges"))
    deadline = Deadline(args.time_limit)

    os.environ.setdefault("GHIDRA_INSTALL_DIR", str(GHIDRA_DIR))
    from pyghidra.launcher import HeadlessPyGhidraLauncher
    launcher = HeadlessPyGhidraLauncher(install_dir=GHIDRA_DIR)
    launcher.add_vmargs("-Xmx" + args.max_heap)
    launcher.start()
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

    monitor = ConsoleTaskMonitor()
    api = ghidra_api(args.decompile_timeout)
    evidence = evidence_path(args.program_path, args.evidence_dir or EVIDENCE_DIR)
    mode = "apply" if args.apply else "dry-run"
    rows, failure, stopped = [], None, None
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
                if parents is not None:
                    targets, unlisted = evidence_targets(parents, ranges)
                    rows.extend(Row(p, "", "not-listed") for p in unlisted)
                    jumps = computed_jumps(program, [(t.start, t.size) for t in targets], api)
                else:
                    jumps = computed_jumps(program, ranges, api)
                    targets = gap_targets(program, ranges, jumps, reasons, monitor, api, read_bytes)
                if args.limit:
                    targets = sample(targets, args.limit)
                print("targets: {} parents, {} computed jumps in their ranges".format(
                    len(targets), sum(len(jumps.get(t.start, ())) for t in targets)))
                tx = program.startTransaction("Recover switch tables ({})".format(mode))
                commit, decompiler = False, None
                try:
                    decompiler = api.open_decompiler(program)
                    run(program, targets, jumps, monitor, api, decompiler, read_bytes, rows,
                        deadline)
                    commit = bool(args.apply)
                except StopRun:
                    raise
                except Exception as error:  # noqa: BLE001 -- rolled back, evidence kept
                    failure = str(error)
                    print("ROLLED BACK: " + failure)
                finally:
                    if decompiler is not None:
                        decompiler.dispose()
                    end_outer_transaction(program, tx, commit, "recover switch tables")
                if commit:
                    program.save("Recovered switch tables", monitor)
            finally:
                program.release(consumer)
    except StopRun as stop:
        stopped = str(stop)
        print("STOPPED, nothing kept: {}".format(stopped))

    write_evidence(evidence, "stopped" if stopped else "failed" if failure else mode, rows)
    print("{} {}:".format("APPLIED" if args.apply and not (failure or stopped) else "DRY-RUN"
                          if not args.apply else "NOT APPLIED", args.program_path))
    decisions, before, totals = summary(rows)
    for decision, count in decisions.most_common():
        print("  {:<28} {}".format(decision, count))
    print("  instruction before the first gap (before recovery):")
    for kind, count in before.most_common():
        print("    {:<26} {}".format(kind, count))
    for label, value in totals.items():
        print("  {:<38} {}".format(label, value))
    if failure:
        print("  FAILED, nothing kept: {}".format(failure))
    print("  evidence -> {}".format(evidence))
    return 1 if failure else 3 if stopped else 0


if __name__ == "__main__":
    sys.exit(main())
