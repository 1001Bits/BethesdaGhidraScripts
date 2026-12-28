#!/usr/bin/env python3
r"""Apply RVA-keyed name tables (``bgs-name-table v1``) to one Ghidra program.

Name sources that read a PC executable directly -- binary ctor/dtor roles,
script-extender addresses, self-naming strings, the Fallout 4 VR port --
each write a CSV per executable::

    # bgs-name-table v1
    # exe_sha256=<64 hex>
    # source=<tag>
    # generator=<script> <details>
    rva,name,kind,evidence
    0x01A2B3C0,Actor::~Actor,func,deleting_dtor vtbl=0x18E1F00

Every table must name the exact executable the program was imported from
(its SHA-256 is compared with the program's own import hash; a mismatch is
refused).  A table computed from a Steamless-unpacked artifact is accepted
for the program imported from the packed original only with
``--lineage-source <packed exe> --target-pe <unpacked exe>`` and a fresh
lineage sidecar proving the pair (Steamless keeps every RVA).  Several tables are merged per address: rows that agree are
combined, two different function names for one address are both refused --
unless exactly one comes from a ``--prefer`` source, which then wins.

Existing names are never replaced unless they are placeholders --
``FUN_``/``sub_`` leaves, or a vtable-walk ``Class::FuncN`` slot whose class
matches the table's -- and never when the symbol is USER_DEFINED unless the
owner opts in with ``--upgrade-user-defined`` (placeholders only, still).  A
missing function is created only at a linker ``.pdata`` start of the exact
target PE (``--target-pe``), or, opt-in with ``--create-listed`` (x86 has no
``.pdata``), at a table row whose address no function contains and whose bytes
disassemble.  Owner-approved corrections use ``--replace-expected``: a row
replaces a real name, USER_DEFINED included, only when its evidence ends in
``expect=<current full name>`` and the program's current name is exactly that;
anything else is reported and left alone.  Names are applied with source
ANALYSIS.  Dry run by default; every decision, with the old and new name, is
written to a new, never-overwritten evidence CSV under
``build/evidence/name_tables/``.

Usage (Ghidra GUI closed)::

    python scripts/core/apply_name_table.py --program-path /Skyrim/SkyrimSE_1_5_97.exe \
        --table build/name_tables/5666e1bddd01/binary_roles.csv \
        --table build/name_tables/5666e1bddd01/self_naming.csv \
        --target-pe exes/skyrim/se/SkyrimSE.exe [--apply]
"""
from __future__ import annotations

import argparse
import collections
import csv
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from ghidra_project import default_projects_dir, find_program, open_program, open_user_project  # noqa: E402
from pyghidra_result import end_outer_transaction  # noqa: E402
from symbol_normalize import clean_ported_symbol_name  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
MAGIC = "# bgs-name-table v1"
PLACEHOLDER_RE = re.compile(r"^(?:FUN_|sub_|thunk_FUN_|thunk_sub_)[0-9A-Fa-f]+$")
# Vtable-walk placeholders (``Class::Func12``, ``Class::Func3_v8``),
# CommonLib's ``Class::Unk_A3`` / VR ``Class::Unk_VR_0D1`` and the older F4VR
# passes' ``Class::vf028`` / ``Class::vFunc_28``: a slot number, not a name.
# ``Class::sub`` / ``Class::FUN`` / ``Class::func_2`` are placeholders with the
# address stripped: they know the class only.
SLOT_PLACEHOLDER_RE = re.compile(
    r"^(?:Func\d+(?:_v\d+)?|Unk_(?:VR_)?[0-9A-Fa-f]+|vf[0-9A-Fa-f]{3}|vFunc_\d+"
    r"|sub|FUN|func_\d+)$")
# Ghidra's demangler/FID name for any deleting destructor body; it carries no
# class, or a library class matched on identical code.
GENERIC_DTOR_RE = re.compile(r"^`(?:scalar|vector)_deleting_destructor'$")
# Older FNV passes: ``TESKey_vf067`` is a slot of the vtable it was walked from
# (the body may be inherited, so its class proves nothing) and ``ADDR_X`` a raw
# address label.  Neither is a name.
LEGACY_LABEL_RE = re.compile(r"^(?:\w+_vf\d+|ADDR_\w+)$")
# Importers that could not create template or nested namespaces wrote the
# class flat (``A__B::Func0`` for ``A::B``, ``T_A_B_C_::Func0`` for ``T<A::B,C>``).
SEPARATOR_RUN_RE = re.compile(r"[^0-9A-Za-z]+")
# ``expect=`` is the last evidence key, so a name may hold any character.
EXPECT_RE = re.compile(r"(?:^|;)expect=(.*)$", re.DOTALL)
RENAME_ACTIONS = ("rename", "upgrade-placeholder", "upgrade-generic-dtor", "replace-expected")
WRITE_ACTIONS = RENAME_ACTIONS + ("create", "create-listed", "label", "revert")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class NameTableError(ValueError):
    """A table that is malformed or bound to another executable."""


def read_table(path):
    """``(meta, rows)`` of one name table; ``rows`` = [(rva, name, kind, evidence)]."""
    meta = {}
    body = []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        lines = handle.read().splitlines()
    if not lines or lines[0].strip() != MAGIC:
        raise NameTableError("{}: not a bgs-name-table v1 file".format(path))
    for line in lines:
        if line.startswith("#"):
            key, _, value = line[1:].strip().partition("=")
            if value:
                meta[key.strip()] = value.strip()
        elif line.strip():
            body.append(line)
    sha = meta.get("exe_sha256", "").lower()
    if not SHA256_RE.match(sha):
        raise NameTableError("{}: exe_sha256 is not a verified SHA-256 ({!r})".format(
            path, meta.get("exe_sha256")))
    meta["exe_sha256"] = sha
    rows = []
    for row in csv.DictReader(body):
        kind = (row.get("kind") or "").strip()
        # Ghidra symbol names cannot hold whitespace; its own demangler
        # writes ``unsigned int`` template arguments as ``unsigned_int``.
        # Also clean harmless export/import artifacts (leading ``::``,
        # XML ``&apos;``, duplicated ``Class::Class::Method`` prefixes).
        name = clean_ported_symbol_name(
            re.sub(r"\s+", "_", (row.get("name") or "").strip()))
        if kind not in ("func", "label") or not name:
            raise NameTableError("{}: bad row {}".format(path, row))
        rows.append((int(row["rva"], 16), name, kind, (row.get("evidence") or "").strip()))
    return meta, rows


def write_table(path, sha256, source, generator, rows):
    """Write ``rows`` = ``[(rva, name, kind, evidence)]`` as one table, atomically.

    UTF-8 with LF line ends; a line break in the evidence is written as
    ``\\n`` so that ``read_table`` (which reads line by line) reads it back.
    """
    sha256 = (sha256 or "").lower()
    if not SHA256_RE.match(sha256):
        raise NameTableError("exe_sha256 is not a verified SHA-256 ({!r})".format(sha256))
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    import tempfile
    fd, temp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                                dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as handle:
            handle.write("{}\n# exe_sha256={}\n# source={}\n# generator={}\n".format(
                MAGIC, sha256, source, generator))
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["rva", "name", "kind", "evidence"])
            for rva, name, kind, evidence in sorted(rows):
                writer.writerow(["0x{:08X}".format(rva), name, kind,
                                 str(evidence).replace("\r", "\\r").replace("\n", "\\n")])
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return str(path)


def merge_tables(tables, equivalent=None, prefer=()):
    """Merge ``[(meta, rows)]`` into per-address entries.

    Returns ``(exe_sha256s, entries, refused)``: ``entries`` is a list of
    ``(rva, name, kind, sources, evidence)``; two different function names
    for one address refuse that address (counted per reason in ``refused``),
    unless exactly one of them comes from a ``prefer`` source (a byte-exact
    library match outranks a name inferred from strings).
    Tables must all name one executable, or executables inside the proven
    ``equivalent`` set (a packed original and its Steamless artifact).
    """
    shas = {meta["exe_sha256"] for meta, _rows in tables}
    if len(shas) != 1 and not (equivalent and shas <= set(equivalent)):
        raise NameTableError("tables are bound to different executables: {}".format(
            sorted(sha[:12] for sha in shas)))
    funcs = collections.defaultdict(dict)       # rva -> name -> [(source, evidence)]
    labels = collections.defaultdict(dict)
    for meta, rows in tables:
        source = meta.get("source", "?")
        for rva, name, kind, evidence in rows:
            bucket = funcs if kind == "func" else labels
            bucket[rva].setdefault(name, []).append((source, evidence))
    refused = collections.Counter()
    entries = []
    for rva, names in sorted(funcs.items()):
        if len(names) > 1:
            preferred = [name for name, hits in names.items()
                         if any(source in prefer for source, _e in hits)]
            if len(preferred) != 1:
                refused["func-sources-disagree"] += 1
                continue
            refused["func-overruled-by-preferred"] += len(names) - 1
            names = {preferred[0]: names[preferred[0]]}
        (name, hits), = names.items()
        entries.append((rva, name, "func", "+".join(sorted({s for s, _e in hits})),
                        hits[0][1]))
    for rva, names in sorted(labels.items()):
        if rva in funcs:
            refused["label-on-function-address"] += len(names)
            continue
        for name, hits in sorted(names.items()):
            entries.append((rva, name, "label", "+".join(sorted({s for s, _e in hits})),
                            hits[0][1]))
    return frozenset(shas), entries, refused


def same_class(current_path, table_path):
    """True when two class paths name one class, also when ``current_path`` is
    an importer's flattened spelling of ``table_path``: every run of separator
    or template punctuation collapses to one ``_``."""
    if current_path == table_path:
        return True
    current = SEPARATOR_RUN_RE.sub("_", "::".join(current_path)).strip("_")
    return bool(current) and current == SEPARATOR_RUN_RE.sub(
        "_", "::".join(table_path)).strip("_")


def name_action(current, name, is_default, is_user_defined, upgrade_user_defined=False,
                is_analysis=False):
    """Decision for a table name against a function's current full name."""
    if current == name:
        return "already-same"
    if is_default:
        return "rename"
    current_leaf, table_leaf = split_qualified(current)[-1], split_qualified(name)[-1]
    placeholder = None
    if PLACEHOLDER_RE.match(current_leaf) or LEGACY_LABEL_RE.match(current):
        placeholder = "rename"
    elif is_analysis and table_leaf == "dtor" and GENERIC_DTOR_RE.match(current_leaf):
        # A ``Class::dtor`` row is slot 0 of exactly one vtable (binary_roles
        # refuses folded bodies), so the vtable names the class, not FID.
        placeholder = "upgrade-generic-dtor"
    elif current_leaf == table_leaf:
        return "agrees-other-namespace"
    elif (SLOT_PLACEHOLDER_RE.match(current_leaf) and not SLOT_PLACEHOLDER_RE.match(table_leaf)
          and same_class(split_qualified(current)[:-1], split_qualified(name)[:-1])):
        # Our vtable walk named this slot ``Class::FuncN``; the table knows
        # the method's real name in the same class (perhaps spelled flat).
        placeholder = "upgrade-placeholder"
    if placeholder is None:
        return "differs-kept"
    if is_user_defined and not upgrade_user_defined:
        return "placeholder-user-defined"
    return placeholder


def replace_action(current, name, evidence):
    """``--replace-expected``: replace only the exact name the row expects to find."""
    if current == name:
        return "already-same"
    match = EXPECT_RE.search(evidence)
    if match is None:
        return "expect-missing"
    return "replace-expected" if current == match.group(1) else "expect-mismatch"


def pdata_function_starts(target_pe):
    from pe_unwind import extract_runtime_functions, is_function_start
    return {int(r["begin_rva"]) for r in
            extract_runtime_functions(str(target_pe))["runtime_functions"]
            if is_function_start(r)}


def listed_start_disassembles(program, address):
    """True when a listed entry can start a function: the x86 stand-in for ``.pdata``.

    The address must hold initialized executable bytes that are neither defined
    data nor the middle of an existing instruction, and one instruction must
    decode there.
    """
    from ghidra.app.util import PseudoDisassembler
    listing = program.getListing()
    if listing.getInstructionAt(address) is not None:
        return True
    if (listing.getInstructionContaining(address) is not None
            or listing.getDefinedDataContaining(address) is not None):
        return False
    block = program.getMemory().getBlock(address)
    if block is None or not block.isExecute() or not block.isInitialized():
        return False
    try:
        return PseudoDisassembler(program).disassemble(address) is not None
    except Exception:  # noqa: BLE001 -- undecodable bytes are a refusal, not an error
        return False


def revert_action(current, name, is_analysis):
    """``--revert``: undo a name this applier set -- same full name, source ANALYSIS."""
    if current != name:
        return "revert-name-differs"
    return "revert" if is_analysis else "revert-not-analysis"


def plan(program, entries, pdata_starts, upgrade_user_defined=False, revert=False,
         create_listed=False, replace_expected=False):
    from ghidra.program.model.symbol import SourceType
    base = program.getImageBase()
    functions = program.getFunctionManager()
    table = program.getSymbolTable()
    decisions = []
    for rva, name, kind, sources, evidence in entries:
        address = base.add(rva)
        if revert:
            function = functions.getFunctionAt(address) if kind == "func" else None
            if function is None:
                decisions.append((rva, name, kind, sources, evidence, "revert-absent",
                                  "", "", None))
                continue
            current = str(function.getName(True))
            source = function.getSymbol().getSource()
            action = revert_action(current, name, source == SourceType.ANALYSIS)
            decisions.append((rva, name, kind, sources, evidence, action, current, str(source),
                              function if action == "revert" else None))
            continue
        if kind == "label":
            existing = [str(s.getName(True)) for s in table.getSymbols(address)]
            action = "already-same" if name in existing else "label"
            decisions.append((rva, name, kind, sources, evidence, action, "", "", None))
            continue
        function = functions.getFunctionAt(address)
        if function is None:
            containing = functions.getFunctionContaining(address)
            if containing is not None:
                decisions.append((rva, name, kind, sources, evidence, "inside-function",
                                  str(containing.getName(True)), "", None))
            elif replace_expected:
                decisions.append((rva, name, kind, sources, evidence, "no-function", "", "", None))
            elif rva in pdata_starts:
                decisions.append((rva, name, kind, sources, evidence, "create", "", "", None))
            elif create_listed and listed_start_disassembles(program, address):
                decisions.append((rva, name, kind, sources, evidence, "create-listed",
                                  "", "", None))
            else:
                decisions.append((rva, name, kind, sources, evidence, "no-function", "", "", None))
            continue
        # Older passes stored ``Class::Func2`` as one literal Global name, so
        # judge the full path string, never the bare symbol name.
        current = str(function.getName(True))
        source = function.getSymbol().getSource()
        if replace_expected:
            action = replace_action(current, name, evidence)
        else:
            action = name_action(current, name, source == SourceType.DEFAULT,
                                 source == SourceType.USER_DEFINED, upgrade_user_defined,
                                 is_analysis=source == SourceType.ANALYSIS)
        decisions.append((rva, name, kind, sources, evidence, action, current, str(source),
                          function if action in RENAME_ACTIONS else None))
    return decisions


def _namespace(program, parts):
    from ghidra.program.model.symbol import SourceType
    table = program.getSymbolTable()
    namespace = program.getGlobalNamespace()
    for part in parts:
        child = table.getNamespace(part, namespace)
        if child is None:
            child = table.createNameSpace(namespace, part, SourceType.ANALYSIS)
        namespace = child
    return namespace


def _drop_twin_label(table, address, leaf, namespace):
    """Delete a plain label at ``address`` already spelled ``namespace::leaf``.

    Ghidra refuses a function name that a label at the same address already
    has (DuplicateNameException); once the function carries the name, the
    label says nothing more.  Returns the number deleted.
    """
    from ghidra.program.model.symbol import SymbolType
    wanted = namespace.getID() if namespace is not None else None
    dropped = 0
    for symbol in list(table.getSymbols(address)):
        if (symbol.getSymbolType() == SymbolType.LABEL and str(symbol.getName()) == leaf
                and (wanted is None or symbol.getParentNamespace().getID() == wanted)):
            dropped += 1 if symbol.delete() else 0
    return dropped


def apply(program, decisions, monitor):
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.program.model.symbol import SourceType
    base = program.getImageBase()
    functions = program.getFunctionManager()
    listing = program.getListing()
    table = program.getSymbolTable()
    done = collections.Counter()
    errors = []
    # Create functions from the top down so a lower function's flow cannot
    # swallow an adjacent higher entry before it exists.
    ordered = (
        [d for d in decisions if d[5] not in ("create", "create-listed")]
        + sorted((d for d in decisions if d[5] == "create"), key=lambda d: -d[0])
        + sorted((d for d in decisions if d[5] == "create-listed"), key=lambda d: -d[0])
    )
    for rva, name, kind, _sources, _evidence, action, _current, _source, target in ordered:
        if action not in WRITE_ACTIONS:
            continue
        address = base.add(rva)
        try:
            if action == "revert":
                target.getSymbol().setNameAndNamespace(
                    "", program.getGlobalNamespace(), SourceType.DEFAULT)
                done[action] += 1
                continue
            parts = split_qualified(name)
            namespace = _namespace(program, parts[:-1])
            if action in ("create", "create-listed"):
                if functions.getFunctionContaining(address) is not None:
                    done["create-skipped-now-inside"] += 1
                    continue
                if listing.getInstructionAt(address) is None:
                    DisassembleCommand(address, None, True).applyTo(program, monitor)
                if action == "create-listed" and listing.getInstructionAt(address) is None:
                    done["create-listed-no-code"] += 1
                    continue
                if not CreateFunctionCmd(address).applyTo(program, monitor):
                    raise RuntimeError("CreateFunctionCmd failed")
                target = functions.getFunctionAt(address)
            if action == "label":
                symbol = table.createLabel(address, parts[-1], namespace, SourceType.ANALYSIS)
                primary = table.getPrimarySymbol(address)
                if primary is not None and primary.getSource() == SourceType.DEFAULT:
                    symbol.setPrimary()
            else:
                done["twin-label-dropped"] += _drop_twin_label(table, address, parts[-1], namespace)
                target.getSymbol().setNameAndNamespace(parts[-1], namespace, SourceType.ANALYSIS)
            done[action] += 1
        except Exception as error:  # noqa: BLE001 -- counted, budgeted
            done["error"] += 1
            if len(errors) < 10:
                errors.append("{} {} @0x{:X}: {}".format(action, name, rva, error))
    budget = max(25, sum(done.values()) // 100)
    if done["error"] > budget:
        raise RuntimeError("{} applications failed (budget {}): {}".format(
            done["error"], budget, "; ".join(errors)))
    return done, errors


def evidence_path(program_path, directory=None):
    """A new, never-overwritten evidence CSV path for one run."""
    directory = Path(directory) if directory else REPO / "build" / "evidence" / "name_tables"
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", program_path.strip("/"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = directory / "{}.{}.csv".format(stem, stamp)
    suffix = 2
    while path.exists():
        path = directory / "{}.{}-{}.csv".format(stem, stamp, suffix)
        suffix += 1
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--table", action="append", required=True,
                    help="name table CSV (repeatable; all must name the same exe)")
    ap.add_argument("--prefer", action="append", default=[], metavar="SOURCE",
                    help="when tables disagree on a function, the name from this table source "
                         "wins (repeatable; e.g. byte-exact library matches)")
    ap.add_argument("--target-pe", help="exact target PE: required to create functions "
                    "at its .pdata starts; its SHA-256 must match the tables")
    ap.add_argument("--lineage-source", help="packed original the program was imported "
                    "from, when --target-pe is its Steamless-unpacked artifact")
    ap.add_argument("--create-listed", action="store_true",
                    help="create a function at a table row with no function when no function "
                         "contains the address and its bytes disassemble (x86 has no .pdata)")
    ap.add_argument("--replace-expected", action="store_true",
                    help="owner-approved: replace a function's name, USER_DEFINED included, only "
                         "when the row's evidence ends in expect=<its exact current name>")
    ap.add_argument("--upgrade-user-defined", action="store_true",
                    help="owner-approved: also replace USER_DEFINED placeholder names")
    ap.add_argument("--project-dir", default=str(default_projects_dir()))
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--evidence-dir", help="default build/evidence/name_tables")
    ap.add_argument("--revert", action="store_true",
                    help="undo: reset each func row whose current name is exactly the table's"
                         " and has source ANALYSIS back to its default name")
    ap.add_argument("--max-heap", default="4g",
                    help="JVM heap, e.g. 12g for a 100+ MB executable (default %(default)s)")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    if args.replace_expected and (args.revert or args.create_listed or args.upgrade_user_defined):
        ap.error("--replace-expected runs alone: not with --revert, --create-listed or "
                 "--upgrade-user-defined")

    from binary_identity import inspect_pe, load_fresh_lineage
    lineage = ()
    if args.lineage_source:
        if not args.target_pe:
            raise SystemExit("--lineage-source needs --target-pe (the unpacked artifact)")
        if load_fresh_lineage(args.lineage_source, args.target_pe) is None:
            raise SystemExit("no fresh lineage sidecar proves {} is the Steamless artifact "
                             "of {}".format(args.target_pe, args.lineage_source))
        lineage = (inspect_pe(args.lineage_source)["sha256"].lower(),
                   inspect_pe(args.target_pe)["sha256"].lower())
    tables = [read_table(path) for path in args.table]
    exe_shas, entries, refused = merge_tables(tables, lineage, args.prefer)
    accepted = set(exe_shas) | set(lineage)
    print("tables: {} rows for exe {} (refused: {})".format(
        len(entries), "/".join(sorted(sha[:12] for sha in exe_shas)), dict(refused)))

    pdata_starts = set()
    if args.target_pe:
        if inspect_pe(args.target_pe)["sha256"].lower() not in accepted:
            raise SystemExit("--target-pe is not the executable the tables name")
        pdata_starts = pdata_function_starts(args.target_pe)

    from runtime_guard import start_pyghidra
    start_pyghidra(GHIDRA_DIR, max_heap=args.max_heap)
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

    monitor = ConsoleTaskMonitor()
    evidence = evidence_path(args.program_path, args.evidence_dir)
    done = collections.Counter()
    with open_user_project(args.project_dir, args.project_name) as project:
        domain_file = find_program(project.getProjectData().getRootFolder(), args.program_path)
        if domain_file is None:
            raise SystemExit("{} is not in the project".format(args.program_path))
        consumer = java.lang.Object()
        program = open_program(domain_file, consumer, monitor, write=args.apply)
        try:
            program_sha = str(program.getExecutableSHA256() or "").lower()
            if program_sha not in accepted:
                raise SystemExit("{} was imported from {}, but the tables name {}".format(
                    args.program_path, program_sha[:12] or "an unknown exe",
                    "/".join(sorted(sha[:12] for sha in exe_shas))))
            decisions = plan(program, entries, pdata_starts, args.upgrade_user_defined,
                             revert=args.revert, create_listed=args.create_listed,
                             replace_expected=args.replace_expected)
            counts = collections.Counter(d[5] for d in decisions)
            if args.apply and any(counts[a] for a in WRITE_ACTIONS):
                tx = program.startTransaction("Apply name tables")
                commit = False
                try:
                    done, errors = apply(program, decisions, monitor)
                    for line in errors:
                        print("  FAILED " + line)
                    commit = True
                finally:
                    end_outer_transaction(program, tx, commit, "name tables")
                program.save("Name tables ({})".format(
                    ", ".join(sorted({m.get("source", "?") for m, _r in tables}))), monitor)
        finally:
            program.release(consumer)

    evidence.parent.mkdir(parents=True, exist_ok=True)
    with open(evidence, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["mode", "rva", "name", "kind", "sources", "decision",
                         "current", "current_source", "evidence"])
        for rva, name, kind, sources, ev, action, current, source, _t in sorted(
                decisions, key=lambda d: (d[5], d[1])):
            writer.writerow(["apply" if args.apply else "dry-run", "0x%X" % rva, name, kind,
                             sources, action, current, source, ev])
    judged = counts["already-same"] + counts["agrees-other-namespace"] + counts["differs-kept"]
    print("{} {}:".format("APPLIED" if args.apply else "DRY-RUN", args.program_path))
    for action, count in counts.most_common():
        print("  {:<28} {}".format(action, count))
    if judged:
        print("  agreement with existing names: {:.1%} ({} of {})".format(
            (judged - counts["differs-kept"]) / judged, judged - counts["differs-kept"], judged))
    if args.apply:
        print("  applied: " + (", ".join("{}={}".format(k, v)
                                         for k, v in sorted(done.items())) or "nothing"))
    print("  evidence -> {}".format(evidence))
    return 0


if __name__ == "__main__":
    sys.exit(main())
