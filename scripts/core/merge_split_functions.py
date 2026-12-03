#!/usr/bin/env python3
r"""Merge false mid-function starts back into the function they split.

A ranges table (``0xRVA|size``, one row per listed function, bound to one
executable by a ``# exe_sha256=`` header) says where each function starts and
ends.  A Ghidra function whose entry is strictly inside a listed range is a
false split of that range's parent.

Only fragments with a DEFAULT ``FUN_`` name are merged.  Named functions,
thunks and ``Unwind@``/``Catch@`` funclets are kept and reported.  A fragment
is refused when anything outside the parent range calls, jumps to or points at
it, when thunks target it, when its signature is USER_DEFINED, when its body
leaves the range, or when the parent has no Ghidra function at the listed start
(or is a thunk).

For each parent the fragments' function objects are removed and the parent's
body is rebuilt from flow (``CreateFunctionCmd.fixupFunctionBody``).  The listed
range must then be covered: every byte belongs to the parent or to a function
that was deliberately kept, or is padding or defined data (switch tables).  A
parent whose flow would enter another function, or which fails that check, has
its own merge undone (fragments come back as default functions) and is
reported.

Dry run by default: the program is opened read-only and the merge really runs
inside a transaction that is rolled back, so the numbers are real.  ``--apply``
commits in one transaction and saves.  ``--time-limit`` stops cleanly with
nothing kept.  Each run writes a new, never-overwritten evidence CSV under
``build/evidence/function_merges/``.

Usage (Ghidra GUI closed)::

    py -3.13 scripts/core/merge_split_functions.py \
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
from apply_name_table import SHA256_RE, evidence_path  # noqa: E402
from ghidra_project import find_program, open_program, open_user_project  # noqa: E402
from pyghidra_result import end_outer_transaction  # noqa: E402
from type_member_this import NO_DEADLINE, Deadline, StopRun  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
EVIDENCE_DIR = REPO / "build" / "evidence" / "function_merges"
FUNCLET_RE = re.compile(r"(?:Unwind|Catch_All|Catch|Finally)@")
# Alignment filler: int3, nop, zero fill and the compiler's multi-byte no-ops.
PADDING_SEQUENCES = (b"\x8d\xa4\x24\x00\x00\x00\x00", b"\x8d\x9b\x00\x00\x00\x00",
                     b"\x05\x00\x00\x00\x00", b"\x8d\x64\x24\x00", b"\x8d\x49\x00",
                     b"\x8b\xff", b"\x90", b"\xcc", b"\x00")

Fragment = namedtuple("Fragment", "rva function name")
Group = namedtuple("Group", "start size parent parent_name fragments")
Row = namedtuple("Row", "parent fragment action reason parent_name fragment_name")
GhidraApi = namedtuple("GhidraApi", "default_source copy_set address_set flow_body thunk_target fixup")


class RangeTableError(ValueError):
    """A ranges table that is malformed or not bound to an executable."""


class MergeAbort(Exception):
    """A state the per-parent undo cannot restore: roll the whole run back."""


def read_ranges(path):
    """``(exe_sha256, [(rva, size)])`` of a ``0xRVA|size`` table, sorted by RVA."""
    meta, ranges = {}, []
    with open(path, encoding="utf-8-sig") as handle:
        for line in handle.read().splitlines():
            if line.startswith("#"):
                key, _, value = line[1:].strip().partition("=")
                if value:
                    meta[key.strip()] = value.strip()
            elif line.strip():
                try:
                    rva, size = (int(part, 16 if i == 0 else 10)
                                 for i, part in enumerate(line.split("|")))
                except ValueError as error:
                    raise RangeTableError("{}: bad row {!r}".format(path, line)) from error
                if size <= 0:
                    raise RangeTableError("{}: empty range {!r}".format(path, line))
                ranges.append((rva, size))
    sha = meta.get("exe_sha256", "").lower()
    if not SHA256_RE.match(sha):
        raise RangeTableError("{}: exe_sha256 is not a verified SHA-256 ({!r})".format(
            path, meta.get("exe_sha256")))
    if meta.get("ADDRESS_COORDINATE") != "RVA":
        raise RangeTableError("{}: ADDRESS_COORDINATE must be RVA".format(path))
    ranges.sort()
    for (first, size), (second, _next) in zip(ranges, ranges[1:]):
        if first + size > second:
            raise RangeTableError("{}: ranges overlap at 0x{:X}".format(path, second))
    return sha, ranges


def is_padding(data):
    """True when ``data`` is nothing but alignment filler."""
    if not data:
        return False
    at = 0
    while at < len(data):
        for sequence in PADDING_SEQUENCES:
            if data.startswith(sequence, at):
                at += len(sequence)
                break
        else:
            return False
    return True


def uncovered_runs(start, end, covered):
    """Maximal inclusive ``(lo, hi)`` runs of ``[start, end)`` outside ``covered``."""
    runs, cursor = [], start
    for lo, hi in sorted(covered):
        if lo >= end:
            break
        if hi < cursor:
            continue
        if lo > cursor:
            runs.append((cursor, lo - 1))
        cursor = max(cursor, hi + 1)
    if cursor < end:
        runs.append((cursor, end - 1))
    return runs


def iterate(java_iterator):
    while java_iterator.hasNext():
        yield java_iterator.next()


def body_ranges(view, base_offset):
    return [(r.getMinAddress().getOffset() - base_offset, r.getMaxAddress().getOffset() - base_offset)
            for r in view.getAddressRanges()]


def outside_reference(function, start, end, references, base_offset):
    """Why something outside ``[start, end)`` reaches ``function``, or None."""
    kinds = set()
    for reference in references.getReferencesTo(function.getEntryPoint()):
        if start <= reference.getFromAddress().getOffset() - base_offset < end:
            continue
        flow = reference.getReferenceType()
        kinds.add("called" if flow.isCall() else "jumped" if flow.isJump() else "data-ref")
    for kind in ("called", "jumped", "data-ref"):
        if kind in kinds:
            return kind + "-from-outside"
    return None


def classify(function, name, start, end, parent, references, base_offset, api, listing=None):
    """``(action, reason)`` of a function inside a listed range; ``(None, None)``: mergeable."""
    if FUNCLET_RE.search(name):
        return "kept", "funclet"
    if function.isThunk():
        return "kept", "thunk"
    source = function.getSymbol().getSource()
    if source != api.default_source:
        return "kept", "named:{}".format(source)
    if not split_qualified(name)[-1].startswith("FUN_"):
        return "kept", "not-fun"
    if parent is None:
        return "refused", "parent-missing"
    if parent.isThunk():
        return "refused", "parent-thunk"
    if str(function.getSignatureSource()) == "USER_DEFINED":
        return "refused", "user-signature"
    if function.getFunctionThunkAddresses():
        return "refused", "thunks-target-it"
    if listing is not None and listing.getDefinedDataContaining(function.getEntryPoint()) is not None:
        # Data typed over the entry later: Ghidra could not re-create the
        # function there, so a merge of this parent could not be undone.
        return "refused", "entry-on-data"
    reason = outside_reference(function, start, end, references, base_offset)
    if reason:
        return "refused", reason
    body = function.getBody()
    if (body.getMinAddress().getOffset() - base_offset < start
            or body.getMaxAddress().getOffset() - base_offset >= end):
        return "refused", "body-outside-range"
    return None, None


def plan(program, ranges, api, deadline=NO_DEADLINE):
    """``(groups, rows)``: what can merge per parent, and every fragment that cannot."""
    base_offset = program.getImageBase().getOffset()
    functions = program.getFunctionManager()
    references = program.getReferenceManager()
    listing = program.getListing()
    by_rva = {f.getEntryPoint().getOffset() - base_offset: f
              for f in functions.getFunctions(True) if not f.isExternal()}
    entries = sorted(by_rva)
    groups, rows = [], []
    for index, (start, size) in enumerate(ranges):
        if index % 1000 == 0:
            deadline.check("plan ({} of {})".format(index, len(ranges)))
        end = start + size
        lo, hi = bisect.bisect_right(entries, start), bisect.bisect_left(entries, end)
        if lo == hi:
            continue
        parent = by_rva.get(start)
        parent_name = str(parent.getName(True)) if parent is not None else ""
        mergeable = []
        for rva in entries[lo:hi]:
            function = by_rva[rva]
            name = str(function.getName(True))
            action, reason = classify(function, name, start, end, parent, references,
                                      base_offset, api, listing)
            if action is None:
                mergeable.append(Fragment(rva, function, name))
            else:
                rows.append(Row(start, rva, action, reason, parent_name, name))
        if mergeable:
            groups.append(Group(start, size, parent, parent_name, mergeable))
    return groups, rows


def read_bytes(program, address, count):
    """``count`` bytes at ``address``, or None when they cannot be read."""
    import jpype
    buffer = jpype.JArray(jpype.JByte)(count)
    try:
        program.getMemory().getBytes(address, buffer, 0, count)
    except Exception:  # noqa: BLE001 -- unreadable bytes are not padding
        return None
    return bytes(b & 0xFF for b in buffer)


def defined_data_covers(listing, base, base_offset, lo, hi):
    cursor = lo
    while cursor <= hi:
        data = listing.getDefinedDataContaining(base.add(cursor))
        if data is None:
            return False
        cursor = data.getMaxAddress().getOffset() - base_offset + 1
    return True


def padding_and_data_cover(program, listing, base, base_offset, lo, hi, read):
    """True when ``[lo, hi]`` is alignment filler and defined data in any order,
    such as the filler between a function's last instruction and its jump table."""
    raw = read(program, base.add(lo), hi - lo + 1)
    cursor = lo
    while cursor <= hi:
        data = listing.getDefinedDataContaining(base.add(cursor))
        if data is not None:
            cursor = data.getMaxAddress().getOffset() - base_offset + 1
            continue
        step = next((len(sequence) for sequence in PADDING_SEQUENCES
                     if raw is not None and raw.startswith(sequence, cursor - lo)), 0)
        if not step:
            return False
        cursor += step
    return True


def coverage_problem(program, start, size, api, read):
    """Why the listed range is not covered after a rebuild, or None when it is."""
    base = program.getImageBase()
    owners = program.getFunctionManager().getFunctionsOverlapping(
        api.address_set(base.add(start), base.add(start + size - 1)))
    covered = [span for owner in iterate(owners)
               for span in body_ranges(owner.getBody(), base.getOffset())]
    return gap_problem(program, start, size, covered, read)


def gap_problem(program, start, size, covered, read):
    """Why ``[start, start + size)`` holds bytes outside the inclusive RVA spans
    ``covered`` that are neither padding nor defined data, or None."""
    base = program.getImageBase()
    base_offset = base.getOffset()
    listing = program.getListing()
    for lo, hi in uncovered_runs(start, start + size, covered):
        if (is_padding(read(program, base.add(lo), hi - lo + 1))
                or defined_data_covers(listing, base, base_offset, lo, hi)
                or padding_and_data_cover(program, listing, base, base_offset, lo, hi, read)):
            continue
        before = listing.getInstructionContaining(base.add(lo - 1))
        if before is not None and before.getFlowType().isCall() and before.getFallThrough() is None:
            # Name the callee: one function wrongly taken for non-returning
            # usually accounts for many of these.
            callees = ",".join("0x{:X}".format(flow.getOffset() - base_offset)
                               for flow in (before.getFlows() or ()))
            return "call-without-fallthrough@0x{:X}:{}".format(lo, callees or "indirect")
        return "uncovered@0x{:X}".format(lo)
    return None


def rebuild_problem(program, group, monitor, api, read):
    """Rebuild the parent's body; why that cannot stand, or None."""
    parent = group.parent
    entry = parent.getEntryPoint()
    base_offset = program.getImageBase().getOffset()
    flow = api.flow_body(program, entry, monitor)
    for other in iterate(program.getFunctionManager().getFunctionsOverlapping(flow)):
        if other.getEntryPoint() != entry:
            # fixupFunctionBody would carve this code out of the other function.
            return "flow-overlaps-function@0x{:X}".format(
                other.getEntryPoint().getOffset() - base_offset)
    target = api.thunk_target(program, entry)
    if target is not None and target != entry and parent.getSignatureSource() == api.default_source:
        return "parent-would-become-thunk"
    api.fixup(program, parent, monitor)
    if parent.isThunk():
        raise MergeAbort("{} became a thunk during its rebuild".format(group.parent_name))
    return coverage_problem(program, group.start, group.size, api, read)


def merge_group(program, group, monitor, api, read):
    """Merge one parent's fragments; the failure reason (undone), or None (kept)."""
    functions = program.getFunctionManager()
    parent_body = api.copy_set(group.parent.getBody())
    saved = [(f.function.getEntryPoint(), api.copy_set(f.function.getBody()),
              f.function.getParentNamespace()) for f in group.fragments]
    removed = []
    try:
        for entry, body, namespace in saved:
            if not functions.removeFunction(entry):
                raise RuntimeError("could not remove the function at {}".format(entry))
            removed.append((entry, body, namespace))
        reason = rebuild_problem(program, group, monitor, api, read)
    except MergeAbort:
        raise
    except Exception as error:  # noqa: BLE001 -- undone below and reported for this parent
        reason = "error: {}".format(error)
    if reason is None:
        return None
    # A failure here propagates: the whole transaction is rolled back instead.
    group.parent.setBody(parent_body)
    for entry, body, namespace in removed:
        functions.createFunction(None, namespace, entry, body, api.default_source)
    return reason


def merge(program, groups, monitor, api, read, rows, deadline=NO_DEADLINE):
    """Run every group, appending one row per fragment; stop raises after the rows so far."""
    for index, group in enumerate(groups):
        if index % 100 == 0:
            deadline.check("merge ({} of {})".format(index, len(groups)))
        reason = merge_group(program, group, monitor, api, read)
        action = "merged" if reason is None else "rolled-back"
        for fragment in group.fragments:
            rows.append(Row(group.start, fragment.rva, action, reason or "verified",
                            group.parent_name, fragment.name))


def ghidra_api():
    from ghidra.app.cmd.function import CreateFunctionCmd, CreateThunkFunctionCmd
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    return GhidraApi(
        default_source=SourceType.DEFAULT,
        copy_set=AddressSet,
        address_set=AddressSet,
        flow_body=lambda program, entry, monitor: CreateFunctionCmd.getFunctionBody(
            program, entry, False, monitor),
        thunk_target=CreateThunkFunctionCmd.getThunkedAddr,
        fixup=CreateFunctionCmd.fixupFunctionBody)


def write_evidence(path, mode, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["mode", "parent", "fragment", "action", "reason", "parent_name",
                         "fragment_name"])
        for row in sorted(rows, key=lambda r: (r.parent, r.fragment)):
            writer.writerow([mode, "0x{:08X}".format(row.parent), "0x{:08X}".format(row.fragment),
                             row.action, row.reason, row.parent_name, row.fragment_name])


def summary(rows):
    """Per ``(action, reason)`` counts, addresses stripped from the reasons."""
    return collections.Counter((r.action, r.reason.split("@")[0]) for r in rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--ranges", required=True, help="0xRVA|size table naming the program's exe")
    ap.add_argument("--project-dir", default="C:/GhidraProjects")
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--evidence-dir", help="default build/evidence/function_merges")
    ap.add_argument("--time-limit", type=float, default=30,
                    help="minutes before the run stops cleanly with nothing kept; "
                         "0 = no limit (default %(default)s)")
    ap.add_argument("--max-heap", default="4g", help="JVM heap (default %(default)s)")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    table_sha, ranges = read_ranges(args.ranges)
    print("ranges: {} for exe {}".format(len(ranges), table_sha[:12]))
    deadline = Deadline(args.time_limit)

    os.environ.setdefault("GHIDRA_INSTALL_DIR", str(GHIDRA_DIR))
    from pyghidra.launcher import HeadlessPyGhidraLauncher
    launcher = HeadlessPyGhidraLauncher(install_dir=GHIDRA_DIR)
    launcher.add_vmargs("-Xmx" + args.max_heap)
    launcher.start()
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

    monitor = ConsoleTaskMonitor()
    api = ghidra_api()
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
                groups, rows = plan(program, ranges, api, deadline)
                print("planned: {} parents, {} fragments to merge".format(
                    len(groups), sum(len(g.fragments) for g in groups)))
                if groups:
                    tx = program.startTransaction("Merge split functions ({})".format(mode))
                    commit = False
                    try:
                        merge(program, groups, monitor, api, read_bytes, rows, deadline)
                        commit = bool(args.apply)
                    except StopRun:
                        raise
                    except Exception as error:  # noqa: BLE001 -- rolled back, evidence kept
                        failure = str(error)
                        print("ROLLED BACK: " + failure)
                    finally:
                        end_outer_transaction(program, tx, commit, "merge split functions")
                    if commit:
                        program.save("Merged false mid-function starts", monitor)
            finally:
                program.release(consumer)
    except StopRun as stop:
        stopped = str(stop)
        print("STOPPED, nothing kept: {}".format(stopped))

    write_evidence(evidence, "stopped" if stopped else "failed" if failure else mode, rows)
    print("{} {}:".format("APPLIED" if args.apply and not (failure or stopped) else "DRY-RUN"
                          if not args.apply else "NOT APPLIED", args.program_path))
    for (action, reason), count in sorted(summary(rows).items(), key=lambda i: (i[0][0], -i[1])):
        print("  {:<12} {:<34} {}".format(action, reason, count))
    print("  parents merged: {}, rolled back: {}".format(
        len({r.parent for r in rows if r.action == "merged"}),
        len({r.parent for r in rows if r.action == "rolled-back"})))
    if failure:
        print("  FAILED, nothing kept: {}".format(failure))
    print("  evidence -> {}".format(evidence))
    return 1 if failure else 3 if stopped else 0


if __name__ == "__main__":
    sys.exit(main())
