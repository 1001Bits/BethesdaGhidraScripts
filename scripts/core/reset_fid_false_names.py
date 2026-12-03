#!/usr/bin/env python3
r"""Reset false library names left by Ghidra's import-time Function ID pass.

When the Combined programs were imported, Ghidra's FidAnalyzer named every
function whose hash matched a Visual Studio library record -- also game code
whose body happens to equal a generic library body (deleting destructors,
copy constructors) -- and stamped those names ANALYSIS with a ``Library
Function - ...`` plate comment and a ``Function ID Analyzer`` bookmark.  Such
a name blocks every later pass (name tables, binary roles, apply_fid_names),
because they never replace a real-looking name.

A function is a candidate only when its name provably came from that pass:
source ANALYSIS (never USER_DEFINED, IMPORTED or DEFAULT), not a thunk, and the
current name is one of the names its FID plate comment or bookmark lists
(a name whose leaf alone occurs there is reported, never reset, and
``FID_conflict:`` labels are reported apart and only touched with
``--include-conflicts``).  A candidate is reset when an enabled criterion shows
the name is wrong:

``not-linked``   every library record behind the name comes from a library the
                 executable does not link (MFC/ATL always, ConcRT unless the
                 program imports ``CONCRT140.DLL``) and the name's class has no
                 RTTI in the program (no vtable label, no ``.?AV...@@`` type
                 descriptor: Skyrim SE has its own ``CXMLParserRoot``);
``generic-fid``  the same specific FID name (with a class, or applied as a
                 "Single Match") sits on ``--generic-min`` (3) or more FID-named
                 functions -- one library function, many identical game bodies
                 (two can both be real).  A classless base name FID chose from
                 "Multiple Matches With Same Base Name" (`` `scalar_deleting_
                 destructor' ``, ``dtor$1``, ``deallocate``) names the kind of
                 body correctly and is never generic;
``generic-any``  the name sits on that many functions of any source;
``refuted``      re-scoring the body against all attached databases (default:
                 Ghidra's own x64 databases, the import-time set) finds no
                 candidate with that name at or above FidAnalyzer's threshold;
``vtable-contradicts``  a destructor name whose class owns none of the RTTI
                 vtables the function sits in (other virtuals are inherited).

A reset restores the default ``FUN_`` name in the global namespace, removes the
FID block from the plate comment, the FID bookmark, and FID's own ANALYSIS
labels at the entry.  Dry run by default; every candidate is written to a new,
never-overwritten evidence CSV under ``build/evidence/fid/``.

Usage (Ghidra GUI closed)::

    python scripts/core/reset_fid_false_names.py --program-path /Skyrim/SkyrimAE_1_7_104.exe \
        [--fidb extra.fidb] [--criteria not-linked,generic-fid] [--apply]
"""
from __future__ import annotations

import argparse
import collections
import csv
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from apply_fid_names import (  # noqa: E402
    EXCLUDED_LIBRARIES, FID_CONFLICT, FID_PLATE_PREFIX, SCORE_THRESHOLD, Hashes, Names,
    attach_databases, check_ghidra_constants, database_identity, library_file, norm_name,
    score_record)
from apply_name_table import evidence_path  # noqa: E402
from ghidra_project import find_program, open_program, open_user_project  # noqa: E402
from pyghidra_result import end_outer_transaction  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
EVIDENCE_DIR = REPO / "build" / "evidence" / "fid"
FID_DATA_DIR = Path("Ghidra") / "Features" / "FunctionID" / "data"
CRITERIA = ("not-linked", "generic-fid", "generic-any", "refuted", "vtable-contradicts")
# Measured against Fallout 4 OG's own PDB (+0x10 build shift): not-linked 19 wrong
# / 0 correct, generic-fid 27 / 0.  refuted and vtable-contradicts never fire
# there, so they are opt-in.
DEFAULT_CRITERIA = ("not-linked", "generic-fid")
# A library function may legitimately occur twice (the CRT copy and one linked
# into a third-party library: OG's two std::_Fac_tidy_reg_t::~_Fac_tidy_reg_t,
# SE's two LZ4_compress_fast); three or more is FID matching game bodies.
GENERIC_MIN = 3
FID_BOOKMARK_CATEGORIES = ("Function ID Analyzer", "Function ID Conflict")
CONCRT_LIBRARIES = r"(?:^|/)(?:lib)?concrt[^/]*\.lib(?:/|$)"
CONCRT_DLL = "CONCRT140.DLL"
# ApplyFidEntriesCommand's plate: a "Library Function - ..." header, up to
# four names, then a "Library: ..." / "Libraries: ..." line.
LIBRARY_LINE_RE = re.compile(r"^Librar(?:y|ies): ")
SAME_BASE_NAME = FID_PLATE_PREFIX + " - Multiple Matches With Same Base Name"
VTABLE_LABEL_RE = re.compile(r"vf?table|vtbl", re.I)
VTABLE_PREFIX_RE = re.compile(r"^(?:VTABLE|vtbl)_(.+)$", re.I)
VTABLE_WALK_SLOTS = 1024


def compact(text):
    """``text`` without spacing, quoting and underscores, for containment tests
    between Ghidra symbol names and the demangled signatures FID printed."""
    return re.sub(r"[\s`'_]", "", text or "")


def same_name(name, other):
    """True when two spellings name the same function: equal after
    ``norm_name``, or equal leaf (leading underscores aside) in an equal or
    unstated class."""
    if not name or not other:
        return False
    if norm_name(name) == norm_name(other):
        return True
    a, b = split_qualified(norm_name(name)), split_qualified(norm_name(other))
    if compact(a[-1]).lstrip("_") != compact(b[-1]).lstrip("_") or not compact(a[-1]):
        return False
    if len(a) > 1 and len(b) > 1:
        return compact(a[-2]) == compact(b[-2])
    return True


def fid_origin(current, source, plate, bookmark_names=()):
    """How the current name is proven to be the import-time FID pass's, or None.

    ``plate``: the full name occurs in the FID plate comment; ``plate-leaf``:
    only its leaf does; ``bookmark``: it equals a name in the FID bookmark;
    ``conflict``: a ``FID_conflict:`` label.  Anything but source ANALYSIS is
    never FID's.
    """
    if source != "ANALYSIS":
        return None
    if current.startswith(FID_CONFLICT):
        return "conflict"
    leaf = compact(split_qualified(norm_name(current))[-1])
    if plate and plate.startswith(FID_PLATE_PREFIX) and len(leaf) >= 3:
        body = compact(plate)
        if compact(current) in body:
            return "plate"
        if leaf in body:
            return "plate-leaf"
    if any(same_name(current, name) for name in bookmark_names):
        return "bookmark"
    return None


def strip_fid_plate(text):
    """``text`` without its FID block; None when nothing else is left.

    Returns ``text`` unchanged when the block is not the shape FID writes.
    """
    lines = (text or "").splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith(FID_PLATE_PREFIX)), None)
    if start is None:
        return text
    end = next((i for i in range(start, len(lines)) if LIBRARY_LINE_RE.match(lines[i])), None)
    if end is None:
        return text
    rest = lines[:start] + lines[end + 1:]
    while rest and not rest[0].strip():
        rest.pop(0)
    while rest and not rest[-1].strip():
        rest.pop()
    return "\n".join(rest) or None


def not_linked_pattern(imports_concrt):
    parts = [EXCLUDED_LIBRARIES] + ([] if imports_concrt else [CONCRT_LIBRARIES])
    return re.compile("|".join("(?:{})".format(p) for p in parts), re.I)


def name_class(name):
    """The class (last namespace) of a qualified name, or None."""
    parts = split_qualified(norm_name(name))
    return parts[-2] if len(parts) > 1 else None


def rtti_type_names(cls):
    """MSVC RTTI type-descriptor strings for a class path: ``.?AVLeaf@Ns@@``
    (class) and ``.?AU...`` (struct); none for templates or odd names."""
    parts = split_qualified(norm_name(cls))
    if not parts or any(not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", p) for p in parts):
        return []
    body = "@".join(reversed(parts)) + "@@"
    return [".?AV" + body, ".?AU" + body]


def is_destructor(name):
    leaf = compact(split_qualified(norm_name(name))[-1]).lower()
    return leaf.startswith("~") or leaf in ("scalardeletingdestructor", "vectordeletingdestructor")


def vtable_contradicts(current, owners):
    """A FID destructor whose class owns none of the vtables holding it.

    Destructors only: every class with a virtual destructor gets its own, while
    other virtual methods are inherited into derived classes' vtables.
    """
    cls = name_class(current)
    if not cls or not owners or not is_destructor(current):
        return False
    return not any(compact(split_qualified(norm_name(o))[-1]) == compact(cls) for o in owners)


def specific_claim(current, plate):
    """FID claimed one library function: the name has a class, or FID did not
    fall back to a shared base name."""
    return bool(name_class(current)) or not (plate or "").startswith(SAME_BASE_NAME)


def criteria_for(row, generic_min=GENERIC_MIN):
    """The criteria that call ``row``'s name wrong (independent of enablement)."""
    fired = []
    if row["libs"] and row["libs_not_linked"] and not row.get("class_has_rtti"):
        fired.append("not-linked")
    specific = row["origin"] == "conflict" or specific_claim(row["current"], row.get("plate"))
    if row["fid_holders"] >= generic_min and specific:
        fired.append("generic-fid")
    if row["holders"] >= generic_min and specific:
        fired.append("generic-any")
    if row["scored"] and not row["support"]:
        fired.append("refuted")
    if row["origin"] != "conflict" and vtable_contradicts(row["current"], row.get("vtables")):
        fired.append("vtable-contradicts")
    return fired


def decide(row, enabled, include_conflicts=False):
    fired = [c for c in row["fired"] if c in enabled]
    if not fired:
        return "keep"
    if row["origin"] == "plate-leaf":
        # only the leaf is FID's: a later pass may have chosen the class
        return "unproven-report"
    if row["origin"] == "conflict" and not include_conflicts:
        return "conflict-report"
    return "reset"


# --------------------------------------------------------------- Ghidra side
def bundled_databases(ghidra_dir=GHIDRA_DIR):
    """Ghidra's own x64 FID databases: what the import-time pass matched with."""
    return sorted(str(p) for p in (Path(ghidra_dir) / FID_DATA_DIR).glob("*_x64.fidbf"))


def _source(symbol):
    from ghidra.program.model.symbol import SourceType
    source = symbol.getSource()
    return "DEFAULT" if source == SourceType.DEFAULT else str(source)


def _bookmark_names(program, address):
    """Names in the FID bookmarks at ``address``: text after the last ", "."""
    from ghidra.program.model.listing import BookmarkType
    names = []
    for category in FID_BOOKMARK_CATEGORIES:
        mark = program.getBookmarkManager().getBookmark(address, BookmarkType.ANALYSIS, category)
        if mark is not None and ", " in str(mark.getComment()):
            names.append(str(mark.getComment()).rsplit(", ", 1)[1].strip())
    return names


def has_rtti_string(program, cls):
    """The image holds ``cls``'s RTTI type descriptor: the class is linked."""
    from ghidra.util.task import TaskMonitor
    memory = program.getMemory()
    for text in rtti_type_names(cls):
        found = memory.findBytes(memory.getMinAddress(), memory.getMaxAddress(),
                                 text.encode("ascii"), None, True, TaskMonitor.DUMMY)
        if found is not None:
            return True
    return False


def rtti_classes(program):
    """Compacted names of every class with a vtable label in the program."""
    found = set()
    table = program.getSymbolTable()
    for pattern in ("*vftable*", "VTABLE_*"):
        for symbol in table.getSymbolIterator(pattern, True):
            name = str(symbol.getName())
            prefixed = VTABLE_PREFIX_RE.match(name)
            parent = symbol.getParentNamespace()
            owner = (prefixed.group(1) if prefixed else
                     None if parent.isGlobal() else str(parent.getName(True)))
            if owner:
                found.add(compact(split_qualified(norm_name(owner))[-1]))
    return found


def survey(program, names, monitor):
    """FID-origin candidates plus the name census the generic criteria need
    (thunks excluded: a thunk shows its target's name)."""
    base = program.getImageBase().getOffset()
    holders = collections.Counter()
    for function in program.getFunctionManager().getFunctions(True):
        monitor.checkCancelled()
        if not function.isThunk():
            holders[norm_name(str(function.getName(True)))] += 1
    candidates = []
    for function in program.getFunctionManager().getFunctions(True):
        monitor.checkCancelled()
        if function.isThunk():
            continue
        symbol = function.getSymbol()
        source = _source(symbol)
        if source != "ANALYSIS":
            continue
        current = str(function.getName(True))
        entry = function.getEntryPoint()
        plate = function.getComment()
        plate = None if plate is None else str(plate)
        marks = []
        origin = fid_origin(current, source, plate)
        if origin in (None, "plate-leaf"):
            marks = _bookmark_names(program, entry)
            origin = fid_origin(current, source, plate,
                                [names.name(raw) for raw in marks]) if marks else origin
        if origin is None:
            continue
        candidates.append({
            "rva": entry.getOffset() - base, "function": function, "current": current,
            "source": source, "origin": origin, "plate": plate, "bookmarks": marks,
            "holders": holders[norm_name(current)]})
    fid_holders = collections.Counter(norm_name(c["current"]) for c in candidates)
    for row in candidates:
        row["fid_holders"] = fid_holders[norm_name(row["current"])]
    return candidates


def vtable_owners(program, function):
    """Classes whose RTTI vtables hold ``function``: each data reference is
    walked back, slot by slot, to the first label, kept when it is a vtable."""
    table = program.getSymbolTable()
    listing = program.getListing()
    size = program.getDefaultPointerSize()
    owners = set()
    for ref in program.getReferenceManager().getReferencesTo(function.getEntryPoint()):
        kind = ref.getReferenceType()
        if kind.isCall() or kind.isJump() or kind.isFlow():
            continue
        probe = ref.getFromAddress()
        if listing.getInstructionContaining(probe) is not None:
            continue
        for _ in range(VTABLE_WALK_SLOTS):
            symbol = table.getPrimarySymbol(probe)
            if symbol is not None:
                name = str(symbol.getName())
                if VTABLE_LABEL_RE.search(name):
                    prefixed = VTABLE_PREFIX_RE.match(name)
                    parent = symbol.getParentNamespace()
                    owners.add(prefixed.group(1) if prefixed else
                               str(parent.getName(True)) if not parent.isGlobal() else name)
                break
            try:
                probe = probe.subtract(size)
            except Exception:  # noqa: BLE001 -- ran off the block start
                break
    return sorted(owners)


def conflict_names(program, row, names):
    """Every library name a ``FID_conflict:`` function was offered."""
    found = {row["current"][len(FID_CONFLICT):]}
    for symbol in program.getSymbolTable().getSymbols(row["function"].getEntryPoint()):
        name = str(symbol.getName())
        if _source(symbol) == "ANALYSIS" and not name.startswith(FID_CONFLICT):
            found.add(names.name(name))
    return sorted(found)


def assess(program, rows, query, hashes, names, threshold, not_linked, monitor,
           classes=frozenset(), generic_min=GENERIC_MIN):
    """Score each candidate's body; fill support, libraries and criteria."""
    def superior(record, child):
        return bool(query.getSuperiorFullRelation(record, child))

    def inferior(parent, record):
        return bool(query.getInferiorFullRelation(parent, record))

    for row in rows:
        monitor.checkCancelled()
        function = row["function"]
        wanted = (conflict_names(program, row, names) if row["origin"] == "conflict"
                  else [row["current"]])
        row["wanted"] = wanted
        quad = hashes.quad(function)
        row["scored"] = quad is not None
        support, others = [], []
        if quad is not None:
            records = query.findFunctionsByFullHash(quad.getFullHash())
            if not records.isEmpty():
                children, parents = hashes.family(function)
                for record in records:
                    scored = score_record(record, quad, children, parents, superior, inferior,
                                          threshold)
                    if scored is None:
                        continue
                    name = names.name(str(record.getName()))
                    entry = (scored[0], name, str(record.getDomainPath()))
                    (support if any(same_name(name, w) for w in wanted) else others).append(entry)
        row["vtables"] = vtable_owners(program, function)
        row["support"] = len(support)
        row["best_support"] = max((s[0] for s in support), default=0.0)
        row["best_other"] = max(others, default=(0.0, "", ""))[:2]
        domains = [s[2] for s in support]
        if not domains and row["origin"] != "conflict":
            # refuted or unhashable: the libraries that define the name at all
            for wanted_name in wanted:
                for raw in _raw_names(program, function, wanted_name, names):
                    for record in query.findFunctionsByNameSubstring(raw):
                        if str(record.getName()) == raw:
                            domains.append(str(record.getDomainPath()))
        row["libs"] = sorted({library_file(d) or d.split("/")[1] if "/" in d else d
                              for d in domains})
        row["libs_not_linked"] = bool(domains) and all(not_linked.search(d) for d in domains)
        cls = name_class(row["current"]) if row["origin"] != "conflict" else None
        row["class_has_rtti"] = bool(cls) and compact(cls) in classes
        if cls and row["libs_not_linked"] and not row["class_has_rtti"]:
            # vtable labels can be missing: the type descriptor string cannot
            qualified = "::".join(split_qualified(norm_name(row["current"]))[:-1])
            row["class_has_rtti"] = has_rtti_string(program, qualified)
        row["fired"] = criteria_for(row, generic_min)
    return rows


def _raw_names(program, function, wanted, names):
    """Library symbols that spell ``wanted``: itself when it is a C or mangled
    name, and FID's mangled labels at the entry that demangle to it."""
    raws = {wanted} if "::" not in wanted else set()
    for symbol in program.getSymbolTable().getSymbols(function.getEntryPoint()):
        name = str(symbol.getName())
        if name.startswith("?") and same_name(names.name(name), wanted):
            raws.add(name)
    return sorted(raws)


def fid_labels(program, row, names):
    """FID's ANALYSIS labels at the entry naming the reset name (not the function)."""
    from ghidra.program.model.symbol import SymbolType
    out = []
    for symbol in program.getSymbolTable().getSymbols(row["function"].getEntryPoint()):
        if symbol.getSymbolType() != SymbolType.LABEL or _source(symbol) != "ANALYSIS":
            continue
        name = str(symbol.getName())
        if any(same_name(names.name(name), w) for w in row["wanted"]):
            out.append(symbol)
    return out


def apply(program, rows, names, monitor):
    from ghidra.program.model.listing import BookmarkType
    from ghidra.program.model.symbol import SourceType
    done = collections.Counter()
    errors = []
    marks = program.getBookmarkManager()
    for row in rows:
        if row["decision"] != "reset":
            continue
        try:
            function = row["function"]
            symbol = function.getSymbol()
            if (_source(symbol) != "ANALYSIS" or function.isThunk()
                    or str(function.getName(True)) != row["current"]):
                done["skipped-name-changed"] += 1
                continue
            for label in fid_labels(program, row, names):
                label.delete()
                done["label-deleted"] += 1
            symbol.setNameAndNamespace("", program.getGlobalNamespace(), SourceType.DEFAULT)
            plate = function.getComment()
            if plate is not None:
                stripped = strip_fid_plate(str(plate))
                if stripped != str(plate):
                    function.setComment(stripped)
                    done["plate-stripped"] += 1
            for category in FID_BOOKMARK_CATEGORIES:
                mark = marks.getBookmark(function.getEntryPoint(), BookmarkType.ANALYSIS,
                                         category)
                if mark is not None:
                    marks.removeBookmark(mark)
                    done["bookmark-removed"] += 1
            done["reset"] += 1
        except Exception as error:  # noqa: BLE001 -- counted, budgeted
            done["error"] += 1
            if len(errors) < 10:
                errors.append("{} @0x{:X}: {}".format(row["current"], row["rva"], error))
    budget = max(25, sum(done.values()) // 100)
    if done["error"] > budget:
        raise RuntimeError("{} resets failed (budget {}): {}".format(
            done["error"], budget, "; ".join(errors)))
    return done, errors


# --------------------------------------------------------------------- report
EVIDENCE_COLUMNS = ["mode", "rva", "decision", "fired", "origin", "current", "holders",
                    "fid_holders", "support", "best_support", "best_other_score",
                    "best_other_name", "libs", "libs_not_linked", "class_has_rtti", "vtables",
                    "wanted", "plate_head"]


def write_evidence(path, header, rows, applied):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        for line in header:
            handle.write("# " + line + "\n")
        writer = csv.writer(handle)
        writer.writerow(EVIDENCE_COLUMNS)
        for row in sorted(rows, key=lambda r: (r["decision"], r["current"], r["rva"])):
            plate = (row["plate"] or "").splitlines()
            writer.writerow([
                "apply" if applied else "dry-run", "0x%X" % row["rva"], row["decision"],
                "|".join(row["fired"]), row["origin"], row["current"], row["holders"],
                row["fid_holders"], row["support"], "%.2f" % row["best_support"],
                "%.2f" % row["best_other"][0], row["best_other"][1], " / ".join(row["libs"]),
                int(row["libs_not_linked"]), int(row.get("class_has_rtti", False)),
                " | ".join(row.get("vtables", [])[:6]),
                " | ".join(row["wanted"]),
                plate[0] if plate else ""])


def summarize(program_path, rows, enabled, imports_concrt):
    print("{}: {} FID-origin names (plate {}, plate-leaf {}, bookmark {}, FID_conflict {}); "
          "ConcRT {}".format(
              program_path, len(rows),
              *(sum(1 for r in rows if r["origin"] == o)
                for o in ("plate", "plate-leaf", "bookmark", "conflict")),
              "imported" if imports_concrt else "not imported"))
    for kind, select in (("names", lambda r: r["origin"] != "conflict"),
                         ("FID_conflict", lambda r: r["origin"] == "conflict")):
        subset = [r for r in rows if select(r)]
        if not subset:
            continue
        per = collections.Counter(c for r in subset for c in r["fired"])
        only = collections.Counter(r["fired"][0] for r in subset if len(r["fired"]) == 1)
        print("  {}: {} -- criteria fired: {} (sole: {}); none fired {}".format(
            kind, len(subset), ", ".join("{} {}".format(c, per[c]) for c in CRITERIA),
            ", ".join("{} {}".format(c, only[c]) for c in CRITERIA),
            sum(1 for r in subset if not r["fired"])))
    decisions = collections.Counter(r["decision"] for r in rows)
    print("  decisions with {}: {}".format(",".join(enabled), dict(sorted(decisions.items()))))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--fidb", action="append", default=[],
                    help="extra FID database for the refuted criterion (repeatable; "
                    "Ghidra's own x64 databases are always attached)")
    ap.add_argument("--criteria", default=",".join(DEFAULT_CRITERIA),
                    help="comma list of {} (default %(default)s)".format(", ".join(CRITERIA)))
    ap.add_argument("--generic-min", type=int, default=GENERIC_MIN,
                    help="holders that make a FID name generic (default %(default)s)")
    ap.add_argument("--include-conflicts", action="store_true",
                    help="also reset FID_conflict: names the criteria refute")
    ap.add_argument("--project-dir", default="C:/GhidraProjects")
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--evidence-dir", help="default build/evidence/fid")
    ap.add_argument("--max-heap", default="4g",
                    help="JVM heap, e.g. 12g for a 100+ MB executable (default %(default)s)")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    enabled = tuple(c.strip() for c in args.criteria.split(",") if c.strip())
    unknown = set(enabled) - set(CRITERIA)
    if unknown or not enabled:
        raise SystemExit("unknown --criteria {}".format(sorted(unknown) or "(empty)"))
    databases = bundled_databases() + list(args.fidb)
    if not databases:
        raise SystemExit("no FID databases found under {}".format(GHIDRA_DIR / FID_DATA_DIR))
    header = ["fid-reset v1", "program={}".format(args.program_path),
              "criteria={} include_conflicts={} threshold={} generic_min={}".format(
                  ",".join(enabled), args.include_conflicts, SCORE_THRESHOLD,
                  args.generic_min)]
    if args.generic_min < 2:
        raise SystemExit("--generic-min below 2 would call every name generic")
    header += ["database {} sha256={}".format(name, sha)
               for name, sha, _raw in (database_identity(p) for p in databases)]

    os.environ.setdefault("GHIDRA_INSTALL_DIR", str(GHIDRA_DIR))
    from pyghidra.launcher import HeadlessPyGhidraLauncher
    launcher = HeadlessPyGhidraLauncher(install_dir=GHIDRA_DIR)
    launcher.add_vmargs("-Xmx" + args.max_heap)
    launcher.start()
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

    monitor = ConsoleTaskMonitor()
    evidence = evidence_path(args.program_path, args.evidence_dir or EVIDENCE_DIR)
    evidence = evidence.with_name(evidence.stem + ".reset.csv")
    done = collections.Counter()
    with open_user_project(args.project_dir, args.project_name) as project:
        domain_file = find_program(project.getProjectData().getRootFolder(), args.program_path)
        if domain_file is None:
            raise SystemExit("{} is not in the project".format(args.program_path))
        consumer = java.lang.Object()
        program = open_program(domain_file, consumer, monitor, write=args.apply)
        try:
            check_ghidra_constants(program)
            header.append("exe_sha256={}".format(str(program.getExecutableSHA256() or "")))
            imports_concrt = any(str(n).upper() == CONCRT_DLL for n in
                                 program.getExternalManager().getExternalLibraryNames())
            names = Names(program)
            rows = survey(program, names, monitor)
            query = attach_databases(databases, program.getLanguage())
            try:
                assess(program, rows, query, Hashes(program), names, SCORE_THRESHOLD,
                       not_linked_pattern(imports_concrt), monitor, rtti_classes(program),
                       args.generic_min)
            finally:
                query.close()
            for row in rows:
                row["decision"] = decide(row, enabled, args.include_conflicts)
            if args.apply and any(r["decision"] == "reset" for r in rows):
                tx = program.startTransaction("Reset false FID names")
                commit = False
                try:
                    done, errors = apply(program, rows, names, monitor)
                    for line in errors:
                        print("  FAILED " + line)
                    commit = True
                finally:
                    end_outer_transaction(program, tx, commit, "FID reset")
                program.save("Reset false FID names ({})".format(",".join(enabled)), monitor)
        finally:
            program.release(consumer)

    write_evidence(evidence, header, rows, args.apply)
    print("{} ".format("APPLIED" if args.apply else "DRY-RUN"), end="")
    summarize(args.program_path, rows, enabled, imports_concrt)
    if args.apply:
        print("  applied: " + (", ".join("{}={}".format(k, v)
                                         for k, v in sorted(done.items())) or "nothing"))
    print("  evidence -> {}".format(evidence))
    return 0


if __name__ == "__main__":
    sys.exit(main())
