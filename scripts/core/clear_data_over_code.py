#!/usr/bin/env python3
r"""Clear clearly wrong data from listed function starts, then create the functions.

``apply_name_table.py --create-listed`` reports a listed function start as
``no-function`` when no function exists there and none can be created: the
bytes are defined data or the middle of an instruction.  This classifies every
listed start without a function -- the ``func`` rows of the ``--table`` name
tables, or every start of the ranges table -- by what sits there:

* ``data``: its type with the type's path and source archive (where it came
  from), its kind (``undefined``, ``byte-array``, ``string``, ``pointer``,
  ``pointer-array``, ``scalar``, ``scalar-array``, ``structure``,
  ``structure-with-pointers``, ...), size and offset, the labels at it with
  their sources, the references into it, and how the bytes decode;
* ``mid-instruction``: the instruction running through the start;
* ``code`` (an instruction but no function), ``no-data``, ``inside-function``,
  ``not-executable``: reported and left to ``apply_name_table.py``.

Data is cleared only when every rule holds:

* the ranges table (``0xRVA|size``, bound to the executable by
  ``# exe_sha256=``) lists a function starting exactly there;
* the data is undefined (``undefined4``, ``undefined1[n]``) or a byte array, or
  data our importers typed from a label table: a scalar, scalar array or
  pointer-free structure whose start carries an IMPORTED or ANALYSIS label that
  is not one of Ghidra's own analysis labels, and that ends inside the listed
  range;
* it starts at the listed start, or (undefined data and byte arrays only) in
  alignment filler just before it;
* nothing outside it reads or writes it, and nothing refers into it except at
  listed starts (a call or a pointer to a function start is how code is
  referenced);
* linear decoding from the start gives instructions up to a return or jump,
  existing code or 16 instructions, never meeting other data, the middle of an
  existing instruction, zero bytes or int3 filler.

Strings, pointers and pointer tables, structures holding pointers, data under
an analyst's (USER_DEFINED) label and data read or written from elsewhere are
never cleared.

Each cleared item is replaced by code, top down: every listed start inside it
is disassembled, restricted to its listed range, and gets a function with a
default name (a label there stays a label, it never names the function).  Run
``apply_name_table.py`` afterwards to name them.

Dry run by default: the program is opened read-only and the clearing really
runs inside a transaction that is rolled back, so the numbers are real.
``--apply`` commits in one transaction and saves.  ``--time-limit`` stops
cleanly with nothing kept.  Each run writes a new, never-overwritten evidence
CSV under ``build/evidence/data_over_code/``.

Usage (Ghidra GUI closed)::

    py -3.13 scripts/core/clear_data_over_code.py \
        --program-path /FalloutNV/FalloutNV_1_4_0_525.exe \
        --ranges scripts/commonlibnvse/refs/fnv_function_ranges.csv \
        --table build/name_tables/89e7020487e8/function_table_v2.csv [--apply]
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
from apply_name_table import NameTableError, evidence_path, read_table  # noqa: E402
from ghidra_project import default_projects_dir, find_program, open_program, open_user_project  # noqa: E402
from merge_split_functions import is_padding, iterate, read_bytes, read_ranges  # noqa: E402
from pyghidra_result import end_outer_transaction  # noqa: E402
from type_member_this import NO_DEADLINE, Deadline, StopRun  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
EVIDENCE_DIR = REPO / "build" / "evidence" / "data_over_code"
DECODE_LIMIT = 16
CLEARABLE = ("undefined", "byte-array")
IMPORTER_TYPED = ("scalar", "scalar-array", "structure")
# Labels Ghidra's own analyzers place (switch recovery, address tables, the
# exception-handling and string analyzers, default names): not a label table.
GHIDRA_LABEL_RE = re.compile(r"^(?:switchD|switchdataD_|caseD_|default$|Addr|DAT_|PTR_|LAB_|"
                             r"SUB_|FUN_|OFF_|UNK_|EXT_|BYTE_|WORD_|DWORD_|QWORD_|FLOAT_|"
                             r"DOUBLE_|s_|u_|thunk_|Catch@|Catch_All@|Unwind@|Finally@)")

Row = namedtuple("Row", "rva name listed range_size situation data_start data_size offset "
                 "data_type type_source kind labels refs decode decision outcome detail",
                 defaults=("", "", "", "", "", "", "", "", "", "", "", "", "", ""))
GhidraApi = namedtuple("GhidraApi", "function_type span_set decoder data_kind type_info "
                       "ref_destinations clear disassemble create_function")


class ListedStarts:
    """The ranges table as listed function starts."""

    def __init__(self, ranges):
        self.size_of = dict(ranges)
        self.starts = sorted(self.size_of)

    def size(self, rva):
        return self.size_of.get(rva)

    def holding(self, rva):
        """The listed start whose range holds ``rva``, or None."""
        index = bisect.bisect_right(self.starts, rva) - 1
        if index >= 0 and rva < self.starts[index] + self.size_of[self.starts[index]]:
            return self.starts[index]
        return None

    def within(self, lo, hi):
        """Listed starts in ``[lo, hi]``, ascending."""
        return self.starts[bisect.bisect_left(self.starts, lo):bisect.bisect_right(self.starts, hi)]


def read_names(paths, sha):
    """``{rva: name}`` of the ``func`` rows of name tables bound to ``sha``."""
    names = {}
    for path in paths:
        meta, rows = read_table(path)
        if meta["exe_sha256"] != sha:
            raise NameTableError("{} names exe {}, the ranges name {}".format(
                path, meta["exe_sha256"][:12], sha[:12]))
        for rva, name, kind, _evidence in rows:
            if kind == "func":
                names.setdefault(rva, name)
    return names


def candidates(program, names, listed):
    """``[(rva, name)]``: listed starts without a function (named rows, or every range)."""
    functions = program.getFunctionManager()
    base = program.getImageBase()
    rvas = sorted(names) if names is not None else listed.starts
    return [(rva, (names or {}).get(rva, "")) for rva in rvas
            if functions.getFunctionAt(base.add(rva)) is None]


def labels_at(program, address, api):
    """``[(name, source)]`` of the labels (not functions) at ``address``."""
    return [(str(symbol.getName(True)), str(symbol.getSource()))
            for symbol in program.getSymbolTable().getSymbols(address)
            if symbol.getSymbolType() != api.function_type]


def labels_in_range(program, lo, hi, api):
    """Every non-function label inside ``[lo, hi]`` (inclusive).

    Clearing a multi-byte data item removes every interior label too, so a
    USER_DEFINED label anywhere inside ``[lo, hi]`` must protect the item.
    """
    st = program.getSymbolTable()
    lo_off, hi_off = lo.getOffset(), hi.getOffset()
    if hasattr(st, "getSymbolIterator") and hi_off > lo_off:
        from ghidra.program.model.address import AddressSet
        out = []
        it = st.getSymbolIterator(AddressSet(lo, hi), True)
        while it.hasNext():
            symbol = it.next()
            if symbol.getSymbolType() != api.function_type:
                out.append((str(symbol.getName(True)), str(symbol.getSource())))
        return out
    span = hi_off - lo_off + 1
    if span <= 4096:
        out = []
        for delta in range(span):
            out.extend(labels_at(program, lo.add(delta), api))
        return out
    return labels_at(program, lo, api)


def importer_label(labels):
    """True when a label table of ours put a label there (IMPORTED or ANALYSIS,
    not one of Ghidra's own analysis labels)."""
    return any(source in ("IMPORTED", "ANALYSIS")
               and not GHIDRA_LABEL_RE.match(split_qualified(name)[-1])
               for name, source in labels)


def reference_counts(program, lo, hi, start, listed, api):
    """Counter of the references into ``[lo, hi]`` from outside it: ``read-write``
    (used as data), ``interior`` (to an address that starts no listed function),
    ``flow`` and ``pointer`` (to a listed start)."""
    base_offset = program.getImageBase().getOffset()
    references = program.getReferenceManager()
    counts = collections.Counter()
    for target in iterate(api.ref_destinations(program, lo, hi)):
        rva = target.getOffset() - base_offset
        for reference in references.getReferencesTo(target):
            if lo.getOffset() <= reference.getFromAddress().getOffset() <= hi.getOffset():
                continue
            kind = reference.getReferenceType()
            if kind.isRead() or kind.isWrite():
                counts["read-write"] += 1
            elif rva != start and listed.size(rva) is None:
                counts["interior"] += 1
            elif kind.isFlow():
                counts["flow"] += 1
            else:
                counts["pointer"] += 1
    return counts


def decode_from(program, start, decode, read, own=None, end=None, limit=DECODE_LIMIT):
    """How linear decoding from ``start`` ends: ``ends:N`` (a return or jump),
    ``joins-code:N`` (an existing instruction), ``ok:N`` (the limit or the end
    of the listed range, the absolute offset ``end``) or ``bad:<why>``.
    ``own``: the data item that may be cleared."""
    listing = program.getListing()
    head = read(program, start, 2)
    if head is None:
        return "bad:unreadable"
    if head == b"\x00\x00":
        return "bad:zero-bytes"
    if head[:1] == b"\xcc":
        return "bad:int3"
    own_start = own.getMinAddress() if own is not None else None
    at, count = start, 0
    while count < limit and (end is None or at.getOffset() < end):
        if count and listing.getInstructionAt(at) is not None:
            return "joins-code:{}".format(count)
        offset = at.getOffset() - start.getOffset()
        decoded = decode(at)
        if decoded is None:
            return "bad:undecodable@+{}".format(offset)
        length, falls_through = decoded
        for k in range(length):
            probe = at.add(k)
            if listing.getInstructionContaining(probe) is not None:
                return "bad:overlaps-code@+{}".format(offset + k)
            data = listing.getDefinedDataContaining(probe)
            if data is not None and (own_start is None or data.getMinAddress() != own_start):
                return "bad:runs-into-data@+{}".format(offset + k)
        count += 1
        if not falls_through:
            return "ends:{}".format(count)
        at = at.add(length)
    return "ok:{}".format(count)


def clear_decision(listed_size, kind, offset, filler_before, labels, refs, decoded, ends_inside):
    """``clear`` or ``kept:<reason>`` for data over one listed start."""
    if listed_size is None:
        return "kept:not-listed"
    if kind == "string":
        return "kept:string"
    if kind in ("pointer", "pointer-array"):
        return "kept:pointer"
    if any(source == "USER_DEFINED" for _name, source in labels):
        return "kept:user-defined-label"
    if kind not in CLEARABLE:
        if kind not in IMPORTER_TYPED:
            return "kept:" + kind
        if not importer_label(labels):
            return "kept:{}-unlabelled".format(kind)
        if not ends_inside:
            return "kept:beyond-range"
    if offset and (kind not in CLEARABLE or not filler_before):
        return "kept:offcut"
    if refs.get("read-write"):
        return "kept:read-as-data"
    if refs.get("interior"):
        return "kept:interior-reference"
    if decoded.startswith("bad:"):
        return "kept:not-code"
    return "clear"


def classify(program, rva, name, listed, api, decode, read):
    """The evidence row of one listed start without a function."""
    base = program.getImageBase()
    base_offset = base.getOffset()
    address = base.add(rva)
    size = listed.size(rva)
    row = Row(rva, name, "yes" if size else "no", size or "")
    functions = program.getFunctionManager()
    listing = program.getListing()
    holder = functions.getFunctionContaining(address)
    if holder is not None:
        return row._replace(situation="inside-function", decision="kept:inside-function",
                            detail=str(holder.getName(True)))
    block = program.getMemory().getBlock(address)
    if block is None or not block.isExecute() or not block.isInitialized():
        return row._replace(situation="not-executable", decision="kept:not-executable")
    instruction = listing.getInstructionContaining(address)
    if instruction is not None:
        if instruction.getMinAddress() == address:
            return row._replace(situation="code", decision="kept:code-without-function")
        at = instruction.getMinAddress().getOffset() - base_offset
        owner = listed.holding(at)
        return row._replace(situation="mid-instruction", decision="kept:mid-instruction",
                            detail="instruction 0x{:X} ({} bytes), {}".format(
                                at, instruction.getLength(),
                                "in listed range 0x{:X}".format(owner) if owner is not None
                                else "outside listed ranges"))
    end = address.getOffset() + size if size else None
    data = listing.getDefinedDataContaining(address)
    if data is None:
        return row._replace(situation="no-data", decision="kept:no-data",
                            decode=decode_from(program, address, decode, read, end=end))
    lo, hi = data.getMinAddress(), data.getMaxAddress()
    data_start = lo.getOffset() - base_offset
    offset = rva - data_start
    kind = api.data_kind(data)
    type_name, type_source = api.type_info(data)
    labels = labels_in_range(program, lo, hi, api)
    refs = reference_counts(program, lo, hi, rva, listed, api)
    decoded = decode_from(program, address, decode, read, own=data, end=end)
    filler = bool(offset) and is_padding(read(program, lo, offset))
    ends_inside = size is not None and hi.getOffset() - base_offset < rva + size
    return row._replace(
        situation="data", data_start=data_start, data_size=data.getLength(), offset=offset,
        data_type=type_name, type_source=type_source, kind=kind,
        labels=";".join("{}@{}".format(n, s) for n, s in labels),
        refs=";".join("{}={}".format(k, v) for k, v in sorted(refs.items())), decode=decoded,
        decision=clear_decision(size, kind, offset, filler, labels, refs, decoded, ends_inside))


def plan(program, starts, listed, api, decode, read, deadline=NO_DEADLINE):
    rows = []
    for index, (rva, name) in enumerate(starts):
        if index % 100 == 0:
            deadline.check("classify ({} of {})".format(index, len(starts)))
        rows.append(classify(program, rva, name, listed, api, decode, read))
    return rows


def create_at(program, start, size, monitor, api, decode, read):
    """Disassemble one listed start inside its listed range and create its function."""
    base = program.getImageBase()
    address = base.add(start)
    functions = program.getFunctionManager()
    listing = program.getListing()
    if functions.getFunctionAt(address) is not None:
        return "function-exists"
    if functions.getFunctionContaining(address) is not None:
        return "inside-function"
    if listing.getInstructionAt(address) is None:
        decoded = decode_from(program, address, decode, read, end=address.getOffset() + size)
        if decoded.startswith("bad:"):
            return "not-code:" + decoded[4:]
        api.disassemble(program, address, api.span_set([(address, base.add(start + size - 1))]),
                        monitor)
        if listing.getInstructionAt(address) is None:
            return "no-instruction"
    if not api.create_function(program, address, monitor) or functions.getFunctionAt(address) is None:
        return "no-function"
    return "created"


def apply(program, rows, listed, monitor, api, decode, read, deadline=NO_DEADLINE):
    """Clear the data every ``clear`` row sits on, top down, and create the
    functions listed inside it; the rows with outcomes (plus one per extra
    listed start inside a cleared item)."""
    base = program.getImageBase()
    base_offset = base.getOffset()
    listing = program.getListing()
    items = sorted({(r.data_start, r.data_start + r.data_size - 1)
                    for r in rows if r.decision == "clear"}, reverse=True)
    outcomes = {}
    for index, (lo, hi) in enumerate(items):
        if index % 50 == 0:
            deadline.check("clear ({} of {})".format(index, len(items)))
        data = listing.getDefinedDataAt(base.add(lo))
        if data is None or data.getMaxAddress().getOffset() - base_offset != hi:
            for start in listed.within(lo, hi):
                outcomes.setdefault(start, "item-changed")
            continue
        api.clear(program, base.add(lo), base.add(hi))
        for start in reversed(listed.within(lo, hi)):
            outcomes[start] = create_at(program, start, listed.size(start), monitor, api,
                                        decode, read)
    known = {row.rva for row in rows}
    done = [row._replace(outcome=outcomes[row.rva]) if row.rva in outcomes else row for row in rows]
    done += [Row(start, "", "yes", listed.size(start), "in-cleared-item", decision="-",
                 outcome=outcome) for start, outcome in sorted(outcomes.items())
             if start not in known]
    failed = [r for r in done if r.decision == "clear" and r.outcome != "created"]
    budget = max(10, len(items) // 10)
    if len(failed) > budget:
        raise RuntimeError("{} cleared starts got no function (budget {}): {}".format(
            len(failed), budget, ", ".join("0x{:X} {}".format(r.rva, r.outcome)
                                           for r in failed[:10])))
    return done


def ghidra_api():
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.app.util import PseudoDisassembler
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.data import (AbstractFloatDataType, AbstractIntegerDataType,
                                           AbstractStringDataType, Array, BooleanDataType,
                                           ByteDataType, Composite, Enum, Pointer, TypeDef,
                                           Undefined)
    from ghidra.program.model.symbol import SourceType, SymbolType, SymbolUtilities

    def base_type(data_type):
        while isinstance(data_type, TypeDef):
            data_type = data_type.getBaseDataType()
        return data_type

    def is_scalar(data_type):
        return isinstance(data_type, (AbstractIntegerDataType, AbstractFloatDataType, Enum,
                                      BooleanDataType))

    def has_pointer(data_type, depth=0):
        data_type = base_type(data_type)
        if isinstance(data_type, Pointer):
            return True
        if isinstance(data_type, Array):
            return has_pointer(data_type.getDataType(), depth + 1)
        if isinstance(data_type, Composite) and depth < 8:
            return any(has_pointer(c.getDataType(), depth + 1) for c in data_type.getComponents())
        return False

    def data_kind(data):
        data_type = base_type(data.getDataType())
        if data.hasStringValue() or isinstance(data_type, AbstractStringDataType):
            return "string"
        if Undefined.isUndefined(data_type):
            return "undefined"
        if isinstance(data_type, Pointer):
            return "pointer"
        if isinstance(data_type, Array):
            element = base_type(data_type.getDataType())
            if isinstance(element, ByteDataType) or Undefined.isUndefined(element):
                return "byte-array"
            if has_pointer(element):
                return "pointer-array"
            return "scalar-array" if is_scalar(element) else "array"
        if isinstance(data_type, Composite):
            return "structure-with-pointers" if has_pointer(data_type) else "structure"
        return "scalar" if is_scalar(data_type) else "other"

    def type_info(data):
        data_type = data.getDataType()
        archive = data_type.getSourceArchive()
        return str(data_type.getDataTypePath()), str(archive.getName()) if archive is not None else ""

    def decoder(program):
        pseudo = PseudoDisassembler(program)

        def decode(address):
            try:
                instruction = pseudo.disassemble(address)
            except Exception:  # noqa: BLE001 -- undecodable bytes are an answer, not an error
                return None
            if instruction is None:
                return None
            return instruction.getLength(), bool(instruction.hasFallthrough())
        return decode

    def span_set(pairs):
        view = AddressSet()
        for lo, hi in pairs:
            view.addRange(lo, hi)
        return view

    def create_function(program, address, monitor):
        # Ghidra turns the primary label into the new function's name; a data
        # label must not name code.  Keep the label, give the function a default
        # name: apply_name_table.py names it from the table afterwards.
        table = program.getSymbolTable()
        primary = table.getPrimarySymbol(address)
        label = None
        if (primary is not None and not primary.isDynamic()
                and primary.getSource() != SourceType.DEFAULT):
            label = (primary.getName(), primary.getParentNamespace(), primary.getSource())
        if not CreateFunctionCmd(SymbolUtilities.getDefaultFunctionName(address), address, None,
                                 SourceType.DEFAULT).applyTo(program, monitor):
            return False
        function = program.getFunctionManager().getFunctionAt(address)
        if function is None:
            return False
        if label is not None and function.getSymbol().getSource() != SourceType.DEFAULT:
            function.getSymbol().setNameAndNamespace("", program.getGlobalNamespace(),
                                                     SourceType.DEFAULT)
            table.createLabel(address, label[0], label[1], label[2])
        return True

    return GhidraApi(
        function_type=SymbolType.FUNCTION,
        span_set=span_set,
        decoder=decoder,
        data_kind=data_kind,
        type_info=type_info,
        ref_destinations=lambda program, lo, hi: program.getReferenceManager()
        .getReferenceDestinationIterator(AddressSet(lo, hi), True),
        clear=lambda program, lo, hi: program.getListing().clearCodeUnits(lo, hi, False),
        disassemble=lambda program, address, restricted, monitor: DisassembleCommand(
            address, restricted, True).applyTo(program, monitor),
        create_function=create_function)


HEADER = ["mode", "rva", "name", "listed", "range_size", "situation", "data_start", "data_size",
          "offset", "data_type", "type_source", "kind", "labels", "refs", "decode", "decision",
          "outcome", "detail"]


def write_evidence(path, mode, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(HEADER)
        for row in sorted(rows, key=lambda r: r.rva):
            writer.writerow([mode, "0x{:08X}".format(row.rva), row.name, row.listed,
                             row.range_size, row.situation,
                             "0x{:08X}".format(row.data_start) if row.data_start != "" else "",
                             *row[6:]])


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--ranges", required=True, help="0xRVA|size table naming the program's exe")
    ap.add_argument("--table", action="append",
                    help="name table whose func rows are the starts to check (repeatable; "
                         "default: every start of the ranges table)")
    ap.add_argument("--project-dir", default=str(default_projects_dir()))
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--evidence-dir", help="default build/evidence/data_over_code")
    ap.add_argument("--time-limit", type=float, default=30,
                    help="minutes before the run stops cleanly with nothing kept; "
                         "0 = no limit (default %(default)s)")
    ap.add_argument("--max-heap", default="4g", help="JVM heap (default %(default)s)")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    table_sha, ranges = read_ranges(args.ranges)
    listed = ListedStarts(ranges)
    names = read_names(args.table, table_sha) if args.table else None
    print("ranges: {} for exe {}; starts to check: {}".format(
        len(ranges), table_sha[:12], "{} named".format(len(names)) if names is not None
        else "every listed start"))
    deadline = Deadline(args.time_limit)

    from runtime_guard import start_pyghidra
    start_pyghidra(GHIDRA_DIR, max_heap=args.max_heap)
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
                decode = api.decoder(program)
                starts = candidates(program, names, listed)
                rows = plan(program, starts, listed, api, decode, read_bytes, deadline)
                print("classified: {} starts without a function, {} to clear".format(
                    len(rows), sum(1 for r in rows if r.decision == "clear")))
                if any(r.decision == "clear" for r in rows):
                    tx = program.startTransaction("Clear data over code ({})".format(mode))
                    commit = False
                    try:
                        rows = apply(program, rows, listed, monitor, api, decode, read_bytes,
                                     deadline)
                        commit = bool(args.apply)
                    except StopRun:
                        raise
                    except Exception as error:  # noqa: BLE001 -- rolled back, evidence kept
                        failure = str(error)
                        print("ROLLED BACK: " + failure)
                    finally:
                        end_outer_transaction(program, tx, commit, "clear data over code")
                    if commit:
                        program.save("Cleared data over listed function starts", monitor)
            finally:
                program.release(consumer)
    except StopRun as stop:
        stopped = str(stop)
        print("STOPPED, nothing kept: {}".format(stopped))

    write_evidence(evidence, "stopped" if stopped else "failed" if failure else mode, rows)
    print("{} {}:".format("APPLIED" if args.apply and not (failure or stopped) else "DRY-RUN"
                          if not args.apply else "NOT APPLIED", args.program_path))
    for title, key in (("situation", lambda r: r.situation),
                       ("data kind -> decision", lambda r: "{} -> {}".format(r.kind, r.decision)
                        if r.situation == "data" else None),
                       ("decision", lambda r: r.decision), ("outcome", lambda r: r.outcome)):
        counts = collections.Counter(key(r) for r in rows)
        counts.pop(None, None)
        counts.pop("", None)
        print("  {}:".format(title))
        for value, count in counts.most_common():
            print("    {:<44} {}".format(value, count))
    if failure:
        print("  FAILED, nothing kept: {}".format(failure))
    print("  evidence -> {}".format(evidence))
    return 1 if failure else 3 if stopped else 0


if __name__ == "__main__":
    sys.exit(main())
