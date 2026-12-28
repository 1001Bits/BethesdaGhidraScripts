#!/usr/bin/env python3
r"""Name Microsoft C/C++ runtime and STL functions from Function ID databases.

Ghidra's Function ID (FID) databases hold hashes of every function in the
Visual Studio runtime libraries (NSA ``ghidra-data`` ``vs2015/vs2017/vs2019``,
shipped with Ghidra as ``.fidbf``; Trellix ``msvc-empty``).  Ghidra's own
FidAnalyzer labels every hit -- named functions included -- and adds
``FID_conflict`` labels and bookmarks, so this tool never runs it.  It attaches
exactly the given ``.fidb`` (packed) / ``.fidbf`` (raw) files without touching
Ghidra's preferences, hashes every function once, scores every database record
the way ``FidProgramSeeker.scoreMatch`` does, and renames a function only when:

* its name is a placeholder: source DEFAULT, or a global ``FUN_``/``sub_`` name
  with source ANALYSIS -- never USER_DEFINED or IMPORTED, never a thunk;
* every candidate above the threshold, across ALL attached databases, resolves
  to one library name (``--allow-dominant`` accepts agreement among the
  best-scoring candidates only);
* its score reaches Ghidra's FidAnalyzer default (``FidService.SCORE_THRESHOLD``
  = 14.6 code units; a higher ``--score-threshold`` is allowed, a lower one is
  not) and its own body scores at least ``--min-body-units``;
* the best candidates are not all from an excluded library (``--exclude-library``,
  default MFC/ATL: the games never link them, yet their generic bodies match),
  and the name is not a printf/scanf variant (inline wrappers FID cannot tell
  apart);
* no other function already has that name, and the library symbol is not also
  the best match of another function, named or not (generic code).

Ghidra already ran its FidAnalyzer when these programs were imported, so names
it gave (plate comment ``Library Function ...``) and its ``FID_conflict:``
labels are reported apart: agreeing with them proves nothing.

Ghidra's short-function rules hold throughout: bodies under
``SHORT_HASH_CODE_UNIT_LENGTH`` (4) code units are never hashed, and the
databases' auto-fail / force-specific / force-relation flags are honoured.
Names are applied with source ANALYSIS (demangled, in their namespaces) and the
library is noted in the plate comment.  Dry run by default; every candidate is
written to a new, never-overwritten evidence CSV under ``build/evidence/fid/``.
``--compare-set`` scores other database sets in the same run (never applied).

Usage (Ghidra GUI closed)::

    python scripts/core/apply_fid_names.py --program-path /Skyrim/SkyrimAE_1_7_104.exe \
        --fidb fid/vs2015_x64.fidb --fidb fid/vs2017_x64.fidb --fidb fid/vs2019_x64.fidb \
        --fidb fid/msvc-empty_x64.fidb \
        --compare-set vs2017=fid/vs2017_x64.fidb [--verify-seeker] [--apply]
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from apply_name_table import SLOT_PLACEHOLDER_RE, _namespace, evidence_path  # noqa: E402
from ghidra_project import default_projects_dir, find_program, open_program, open_user_project  # noqa: E402
from pyghidra_result import end_outer_transaction  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
EVIDENCE_DIR = REPO / "build" / "evidence" / "fid"
# Ghidra 12.0.4 FidService / FidProgramSeeker constants; main() checks the
# FidService ones against the running Ghidra.
SCORE_THRESHOLD = 14.6      # FidService.SCORE_THRESHOLD: FidAnalyzer's default
SHORT_HASH_UNITS = 4        # FidService.SHORT_HASH_CODE_UNIT_LENGTH: never hashed below
MEDIUM_HASH_UNITS = 24      # FidService.MEDIUM_HASH_CODE_UNIT_LENGTH: auto-pass floor
MAX_PARENTS = 500           # FidProgramSeeker.MAX_NUM_PARENTS_FOR_SCORE
FUN_PLACEHOLDER_RE = re.compile(r"^(?:FUN_|sub_)[0-9A-Fa-f]+$")
# What Ghidra's own FidAnalyzer leaves behind (ApplyFidEntriesCommand): a
# conflict label, and a plate comment on every function it named.
FID_CONFLICT = "FID_conflict:"
FID_PLATE_PREFIX = "Library Function"
FID_EXTENSIONS = {".fidb": False, ".fidbf": True}    # suffix -> raw (unpacked) database
# Since VS2015 every printf/scanf variant is an inline header wrapper around a
# UCRT ``__stdio_common_*`` call: the bodies differ only in that (masked) call
# target, so FID cannot tell ``printf`` from ``_vsnwprintf``.
INLINE_STDIO_RE = re.compile(r"printf|scanf")

Candidate = collections.namedtuple(
    "Candidate", "name raw library database overall body child parent mode domain")
# The games link the C/C++ runtime as DLLs and never MFC/ATL, yet those
# libraries' small generic bodies (copy constructors, ``operator=``) match game
# code: a rename whose best candidates all come from them is refused.  Every
# MFC/ATL library in the NSA databases lives under ``VC/.../atlmfc/`` (vs2015
# is mostly MFC: nafxcw, uafxcw, mfcs140, atls).
EXCLUDED_LIBRARIES = r"/atlmfc/"


def f32(value):
    """``value`` rounded to a Java float, as FidProgramSeeker's scores are."""
    return struct.unpack("<f", struct.pack("<f", value))[0]


def score_record(record, quad, children, parents, superior, inferior, threshold):
    """``FidProgramSeeker.scoreMatch`` for one database record, or None.

    ``record`` is a FID ``FunctionRecord`` sharing ``quad``'s full hash;
    ``children`` / ``parents`` are the hash quads of the function's callees /
    callers (``parents`` is None when there are ``MAX_PARENTS`` or more, which
    Ghidra then ignores); ``superior(record, child)`` and
    ``inferior(parent, record)`` are the databases' call-graph relations.
    Returns ``(overall, body, child, parent, mode)``.
    """
    if record.autoFail():
        return None
    units = int(record.getCodeUnitSize())
    specific, mode = 0, "FULL"
    if record.getSpecificHash() == quad.getSpecificHash():
        specific, mode = int(record.getSpecificHashAdditionalSize()), "SPECIFIC"
    if record.isForceSpecific() and mode != "SPECIFIC":
        return None
    if record.autoPass() and units < MEDIUM_HASH_UNITS:
        units = MEDIUM_HASH_UNITS
    child = sum(int(c.getCodeUnitSize()) for c in children if superior(record, c))
    if record.isForceRelation() and child == 0:
        return None
    parent = 0
    if parents is not None:
        parent = sum(int(p.getCodeUnitSize()) for p in parents if inferior(p, record))
    body, child, parent = f32(units + 0.67 * specific), f32(child), f32(parent)
    overall = f32(f32(body + child) + parent)
    if overall < f32(threshold):
        return None
    return overall, body, child, parent, mode


def classify(candidates):
    """``(status, best)`` for one function's scored candidates.

    ``unique``: every candidate names one function; ``dominant``: the
    best-scoring candidates agree but weaker ones name others; ``ambiguous``:
    the best-scoring candidates disagree.  ``best`` keeps score ties.
    """
    top = max(c.overall for c in candidates)
    best = [c for c in candidates if c.overall == top]
    if len({c.name for c in candidates}) == 1:
        return "unique", best
    if len({c.name for c in best}) == 1:
        return "dominant", best
    return "ambiguous", best


def placeholder_kind(name, is_global, source):
    """``"rename"`` for a replaceable placeholder, ``"kept"`` for one this tool
    must not touch (USER_DEFINED, IMPORTED or inside a namespace), None for a
    real name."""
    if source == "DEFAULT":
        return "rename" if is_global else "kept"
    if not FUN_PLACEHOLDER_RE.match(name):
        return None
    return "rename" if source == "ANALYSIS" and is_global else "kept"


def norm_name(name):
    """One spelling for names Ghidra's demangler and our importers write
    differently: `` `scalar_deleting_destructor' `` vs ``_scalar_deleting_destructor_``."""
    return re.sub(r"[\s`']", "_", name)


def _leaf(name):
    return split_qualified(norm_name(name))[-1]


def agreement(current, name):
    """How an existing name compares with a FID name: same, same-leaf, differs."""
    if norm_name(current) == norm_name(name):
        return "same"
    if _leaf(current).lstrip("_") == _leaf(name).lstrip("_"):
        return "same-leaf"
    return "differs"


def library_file(domain):
    """The ``.lib`` a FID record was built from, from its domain path."""
    match = re.search(r"([^/]+\.lib)(?:/|$)", str(domain).replace("\\", "/"), re.I)
    return match.group(1).lower() if match else ""


def decide(status, kind, current, name, body, min_body, allow_dominant=False,
           excluded=False):
    """The action for one matched function (only ``rename`` is ever applied)."""
    if kind is None:
        if SLOT_PLACEHOLDER_RE.match(_leaf(current)):
            return "named-slot-placeholder"
        if current.startswith(FID_CONFLICT):
            return "named-fid-conflict"
        if status == "ambiguous":
            return "named-ambiguous"
        return "named-" + agreement(current, name)
    if kind == "kept":
        return "placeholder-kept"
    if status == "ambiguous":
        return "ambiguous"
    if status == "dominant" and not allow_dominant:
        return "dominant"
    if excluded:
        return "excluded-library"
    if INLINE_STDIO_RE.search(_leaf(name)):
        return "inline-stdio"
    if body < min_body:
        return "small-body"
    return "rename"


def mark_collisions(rows, existing):
    """Refuse renames whose name is taken (``name-exists``) or whose library
    symbol was also the best match of another function, named or not
    (``duplicate-in-run``): a symbol that fits several bodies is generic code.

    ``existing`` maps a current function name (``norm_name``) to the set of
    its entry RVAs.  Both ``decision`` and ``rule`` (the decision had the name been a
    placeholder) are refused alike.
    """
    by_raw = collections.defaultdict(set)
    for row in rows:
        if row["status"] != "ambiguous":
            for raw in row["raws"]:
                by_raw[raw].add(row["rva"])
    for row in rows:
        for field in ("decision", "rule"):
            if row.get(field) != "rename":
                continue
            if existing.get(norm_name(row["name"]), set()) - {row["rva"]}:
                row[field] = "name-exists"
            elif any(len(by_raw[raw]) > 1 for raw in row["raws"]):
                row[field] = "duplicate-in-run"
    return rows


def parse_set(text):
    """``LABEL=PATH[,PATH...]`` -> ``(label, [paths])``."""
    label, sep, paths = text.partition("=")
    if not sep or not label.strip() or not paths.strip():
        raise argparse.ArgumentTypeError("expected LABEL=PATH[,PATH...], got {!r}".format(text))
    return label.strip(), [p.strip() for p in paths.split(",") if p.strip()]


def database_identity(path):
    """``(name, sha256, raw)`` of one FID database file; refuses anything else."""
    path = Path(path)
    if path.suffix.lower() not in FID_EXTENSIONS:
        raise SystemExit("{}: not a .fidb or .fidbf file".format(path))
    if not path.is_file():
        raise SystemExit("{}: no such file".format(path))
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return path.name, digest.hexdigest(), FID_EXTENSIONS[path.suffix.lower()]


def plate_comment(row):
    lines = ["FID: {} ({}, {}, score {:.1f})".format(
        row["name"], row["library"], row["database"], row["overall"])]
    if row["raws"] != [row["name"]]:
        lines.append("FID symbol: " + " | ".join(row["raws"][:3]))
    return "\n".join(lines)


# --------------------------------------------------------------- Ghidra side
def attach_databases(paths, language):
    """A read-only ``FidQueryService`` over exactly ``paths``.

    ``FidFileManager.addUserFidFile`` would store the files in the user's
    Ghidra preferences and the query service would then also attach every
    database Ghidra ships, so both objects are built through their
    package-private constructors instead.
    """
    import java.io
    import java.lang
    import java.util
    from ghidra.feature.fid.db import FidFile, FidFileManager, FidQueryService
    from ghidra.program.model.lang import Language

    try:
        file_ctor = FidFile.class_.getDeclaredConstructor(
            FidFileManager.class_, java.io.File.class_, java.lang.Boolean.TYPE)
        file_ctor.setAccessible(True)
    except Exception as exc:
        raise RuntimeError(
            "Unable to open FidFile constructor in this Ghidra/JDK build "
            "(check Ghidra FID API changes or JDK JPMS reflection flags): {}".format(exc)
        ) from exc
    files = java.util.LinkedHashSet()
    for path in paths:
        raw = FID_EXTENSIONS[Path(path).suffix.lower()]
        fid_file = file_ctor.newInstance(FidFileManager.getInstance(),
                                         java.io.File(str(Path(path).resolve())), raw)
        if not fid_file.canProcessLanguage(language):
            raise SystemExit("{} holds no library for {}".format(path, language.getLanguageID()))
        files.add(fid_file)
    try:
        query_ctor = FidQueryService.class_.getDeclaredConstructor(
            java.util.Set.class_, Language.class_, java.lang.Boolean.TYPE)
        query_ctor.setAccessible(True)
        return query_ctor.newInstance(files, language, False)
    except Exception as exc:
        raise RuntimeError(
            "Unable to construct FidQueryService in this Ghidra/JDK build: {}".format(exc)
        ) from exc


def check_ghidra_constants(program):
    """Fail closed if this Ghidra's FID rules differ from the ones scored here."""
    from ghidra.feature.fid.service import FidService
    from ghidra.util.classfinder import ClassSearcher
    from ghidra.util.search import InstructionSkipper
    found = (f32(FidService.SCORE_THRESHOLD), int(FidService.SHORT_HASH_CODE_UNIT_LENGTH),
             int(FidService.MEDIUM_HASH_CODE_UNIT_LENGTH))
    if found != (f32(SCORE_THRESHOLD), SHORT_HASH_UNITS, MEDIUM_HASH_UNITS):
        raise SystemExit("this Ghidra's FidService constants {} differ from the ones this "
                         "tool scores with".format(found))
    processor = program.getLanguage().getProcessor()
    if not any(cls.getDeclaredConstructor().newInstance().getApplicableProcessor() == processor
               for cls in ClassSearcher.getClasses(InstructionSkipper.class_)):
        raise SystemExit("no FID InstructionSkipper for {}: hashes would not match the "
                         "databases".format(processor))


class Hashes:
    """FID hashes and call-graph families, computed once for every database set."""

    def __init__(self, program):
        from ghidra.feature.fid.service import FidService
        self.hasher = FidService().getHasher(program)
        self.quads = {}
        self.families = {}

    def quad(self, function):
        key = function.getEntryPoint().getOffset()
        if key not in self.quads:
            try:
                self.quads[key] = self.hasher.hash(function)
            except Exception:  # noqa: BLE001 -- MemoryAccessException: unhashable, as in Ghidra
                self.quads[key] = None
        return self.quads[key]

    def family(self, function):
        """``(children, parents)`` hash quads, as ``FidProgramSeeker.getFamily``."""
        from ghidra.feature.fid.service import FidProgramSeeker
        key = function.getEntryPoint().getOffset()
        if key not in self.families:
            children = [q for q in (self.quad(f) for f in
                                    FidProgramSeeker.getChildren(function, True)
                                    if f is not None) if q is not None]
            parents = []
            for caller in FidProgramSeeker.getParents(function, True):
                quad = self.quad(caller)
                if quad is not None:
                    parents.append(quad)
                    if len(parents) >= MAX_PARENTS:
                        parents = None
                        break
            self.families[key] = (children, parents)
        return self.families[key]


class Names:
    """Library symbol -> Ghidra name parts, demangled like Ghidra's own demangler."""

    def __init__(self, program):
        self.program = program
        self.cache = {}

    def parts(self, raw):
        if raw not in self.cache:
            parts = None
            if raw.startswith("?"):
                from ghidra.app.util.demangler import DemanglerUtil
                try:
                    results = DemanglerUtil.demangle(self.program, raw, None)
                    demangled = (results[0] if results else None) if isinstance(results, (list, tuple)) or hasattr(results, "__len__") else results
                except Exception:  # noqa: BLE001 -- undemangleable: keep the symbol
                    demangled = None
                if demangled is not None:
                    parts = [str(demangled.getName())]
                    namespace = demangled.getNamespace()
                    while namespace is not None:
                        parts.insert(0, str(namespace.getNamespaceName()))
                        namespace = namespace.getNamespace()
            self.cache[raw] = tuple(re.sub(r"\s+", "_", p) for p in (parts or [raw]))
        return self.cache[raw]

    def name(self, raw):
        return "::".join(self.parts(raw))


def survey(program, hashes, monitor):
    """Hash every function once.  Returns ``(counts, hashed, existing)``:
    ``hashed`` = [(rva, function)] of non-thunk functions with a FID hash;
    ``existing`` maps every current function name to its entry RVAs."""
    from ghidra.program.model.symbol import SourceType
    base = program.getImageBase().getOffset()
    counts = collections.Counter()
    hashed = []
    existing = collections.defaultdict(set)
    for function in program.getFunctionManager().getFunctions(True):
        monitor.checkCancelled()
        counts["functions"] += 1
        if counts["functions"] % 50000 == 0:
            print("  surveyed {} functions".format(counts["functions"]), flush=True)
        rva = function.getEntryPoint().getOffset() - base
        symbol = function.getSymbol()
        existing[norm_name(str(function.getName(True)))].add(rva)
        if function.isThunk():
            counts["thunks"] += 1
            continue
        source = symbol.getSource()
        if placeholder_kind(str(symbol.getName()), symbol.getParentNamespace().isGlobal(),
                            "DEFAULT" if source == SourceType.DEFAULT else str(source)) == "rename":
            counts["placeholders"] += 1
        if hashes.quad(function) is None:
            counts["too-short"] += 1
            continue
        hashed.append((rva, function))
    counts["hashed"] = len(hashed)
    return counts, hashed, existing


def evaluate(label, query, hashed, hashes, names, existing, threshold, min_body,
             allow_dominant, exclude, monitor):
    """Score one database set over the surveyed functions; one row per match."""
    from ghidra.program.model.symbol import SourceType

    def superior(record, child):
        return bool(query.getSuperiorFullRelation(record, child))

    def inferior(parent, record):
        return bool(query.getInferiorFullRelation(parent, record))

    rows = []
    libraries = {}
    for rva, function in hashed:
        monitor.checkCancelled()
        quad = hashes.quad(function)
        records = query.findFunctionsByFullHash(quad.getFullHash())
        if records.isEmpty():
            continue
        children, parents = hashes.family(function)
        candidates = []
        for record in records:
            scored = score_record(record, quad, children, parents, superior, inferior, threshold)
            if scored is None:
                continue
            database = record.getFidDb()
            key = (str(database.getName()), int(record.getLibraryID()))
            if key not in libraries:
                library = database.getLibraryForFunction(record)
                libraries[key] = "{} {} {}".format(
                    library.getLibraryFamilyName(), library.getLibraryVersion(),
                    library.getLibraryVariant()) if library is not None else "?"
            raw = str(record.getName())
            candidates.append(Candidate(names.name(raw), raw, libraries[key], key[0], *scored,
                                        domain=str(record.getDomainPath())))
        if not candidates:
            continue
        status, best = classify(candidates)
        symbol = function.getSymbol()
        source = symbol.getSource()
        source = "DEFAULT" if source == SourceType.DEFAULT else str(source)
        current = str(function.getName(True))
        kind = placeholder_kind(str(symbol.getName()), symbol.getParentNamespace().isGlobal(),
                                source)
        top = best[0]
        lib_files = sorted({library_file(c.domain) for c in best})
        excluded = exclude is not None and all(exclude.search(c.domain) for c in best)
        plate = function.getComment()
        rows.append({
            "set": label, "rva": rva, "status": status,
            "decision": decide(status, kind, current, top.name, top.body, min_body,
                               allow_dominant, excluded),
            # what the rule would do were this a placeholder: on named functions
            # it measures the rule's precision against the existing names
            "rule": decide(status, "rename", current, top.name, top.body, min_body,
                           allow_dominant, excluded),
            "current": current, "source": source, "name": top.name,
            # an earlier Ghidra FidAnalyzer pass named it: agreement proves nothing
            "origin": "fid" if plate and str(plate).startswith(FID_PLATE_PREFIX) else "",
            "holders": len(existing.get(norm_name(current), ())),
            "parts": names.parts(top.raw),
            "raws": sorted({c.raw for c in best}),
            "others": sorted({c.name for c in candidates} - {top.name}),
            "library": " / ".join(sorted({c.library for c in best})),
            "database": " / ".join(sorted({c.database for c in best})),
            "lib_files": " / ".join(lib_files),
            "overall": top.overall, "body": top.body, "child": top.child,
            "parent": top.parent, "mode": top.mode, "units": int(quad.getCodeUnitSize()),
            "best_raws": {c.raw for c in best}})
    return mark_collisions(rows, existing)


def verify_seeker(program, query, threshold, rows, monitor):
    """Cross-check the Python scoring against Ghidra's own ``FidProgramSeeker``."""
    from ghidra.feature.fid.service import FidService
    base = program.getImageBase().getOffset()
    ours = {row["rva"]: row for row in rows}
    agree, mismatches = 0, []
    for result in FidService().processProgram(program, query, f32(threshold), monitor):
        if result.function.isThunk() or result.matches is None or result.matches.isEmpty():
            continue
        rva = result.function.getEntryPoint().getOffset() - base
        theirs = ({str(m.getFunctionRecord().getName()) for m in result.matches},
                  f32(result.matches.get(0).getOverallScore()))
        row = ours.pop(rva, None)
        if row is not None and (row["best_raws"], row["overall"]) == theirs:
            agree += 1
        else:
            mismatches.append("0x{:X}: seeker {} / ours {}".format(
                rva, theirs, None if row is None else (row["best_raws"], row["overall"])))
    mismatches += ["0x{:X}: seeker none / ours {}".format(rva, row["best_raws"])
                   for rva, row in ours.items()]
    return agree, mismatches


def apply(program, rows, monitor):
    from ghidra.program.model.symbol import SourceType
    base = program.getImageBase()
    functions = program.getFunctionManager()
    done = collections.Counter()
    errors = []
    for row in rows:
        if row["decision"] != "rename":
            continue
        try:
            function = functions.getFunctionAt(base.add(row["rva"]))
            symbol = None if function is None else function.getSymbol()
            source = None if symbol is None else symbol.getSource()
            if symbol is None or placeholder_kind(
                    str(symbol.getName()), symbol.getParentNamespace().isGlobal(),
                    "DEFAULT" if source == SourceType.DEFAULT else str(source)) != "rename":
                done["skipped-name-changed"] += 1
                continue
            parts = row["parts"]
            symbol.setNameAndNamespace(parts[-1], _namespace(program, parts[:-1]),
                                       SourceType.ANALYSIS)
            comment = function.getComment()
            if not comment or "FID: " not in comment:
                note = plate_comment(row)
                function.setComment(comment + "\n" + note if comment else note)
            done["rename"] += 1
        except Exception as error:  # noqa: BLE001 -- counted, budgeted
            done["error"] += 1
            if len(errors) < 10:
                errors.append("{} @0x{:X}: {}".format(row["name"], row["rva"], error))
    budget = max(25, sum(done.values()) // 100)
    if done["error"] > budget:
        raise RuntimeError("{} renames failed (budget {}): {}".format(
            done["error"], budget, "; ".join(errors)))
    return done, errors


# --------------------------------------------------------------------- report
EVIDENCE_COLUMNS = ["mode", "set", "rva", "decision", "rule", "status", "current",
                    "current_source",
                    "current_origin", "current_holders", "fid_name", "fid_symbols",
                    "other_names", "library", "database", "lib_files", "score", "body",
                    "children",
                    "parents", "hash_mode", "code_units"]


def write_evidence(path, header, rows, applied_label):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        for line in header:
            handle.write("# " + line + "\n")
        writer = csv.writer(handle)
        writer.writerow(EVIDENCE_COLUMNS)
        for row in sorted(rows, key=lambda r: (r["set"], r["decision"], r["rva"])):
            writer.writerow([
                "apply" if row["set"] == applied_label else "dry-run", row["set"],
                "0x%X" % row["rva"], row["decision"], row["rule"], row["status"],
                row["current"],
                row["source"], row["origin"], row["holders"], row["name"],
                " | ".join(row["raws"]),
                " | ".join(row["others"][:5]), row["library"], row["database"],
                row["lib_files"],
                "%.2f" % row["overall"], "%.2f" % row["body"], "%.0f" % row["child"],
                "%.0f" % row["parent"], row["mode"], row["units"]])


def summarize(label, databases, rows):
    decisions = collections.Counter(r["decision"] for r in rows)
    statuses = collections.Counter(r["status"] for r in rows)
    print("SET {} [{}]".format(label, ", ".join(databases)))
    print("  matched {}: unique {}, dominant {}, ambiguous {}".format(
        len(rows), statuses["unique"], statuses["dominant"], statuses["ambiguous"]))
    print("  placeholders: " + ", ".join("{} {}".format(d, decisions[d]) for d in (
        "rename", "ambiguous", "dominant", "excluded-library", "inline-stdio", "small-body",
        "name-exists", "duplicate-in-run", "placeholder-kept")))
    judged = ("named-same", "named-same-leaf", "named-differs")
    for status in ("unique", "dominant"):
        for origin, title in (("", "named"), ("fid", "named by an earlier FID pass")):
            named = collections.Counter(r["decision"] for r in rows if r["status"] == status
                                        and r["origin"] == origin and r["decision"] in judged)
            total = sum(named.values())
            if total:
                print("  {} ({}): same {}, same-leaf {}, differs {} -> agreement {:.1%}".format(
                    title, status, named["named-same"], named["named-same-leaf"],
                    named["named-differs"], (total - named["named-differs"]) / total))
    for origin, title in (("", "rule precision on named functions"),
                          ("fid", "rule vs names of an earlier FID pass")):
        ruled = [r for r in rows if r["rule"] == "rename" and r["origin"] == origin
                 and r["decision"] in judged]
        if ruled:
            agree = sum(1 for r in ruled if r["decision"] != "named-differs")
            print("  {}: {} of {} agree ({:.1%})".format(title, agree, len(ruled),
                                                        agree / len(ruled)))
    shared = sum(1 for r in rows if r["decision"] in judged and r["holders"] > 1)
    if shared:
        print("  named matches whose name is on several functions: {}".format(shared))
    print("  named, not judged: ambiguous {}, FID_conflict {}, slot placeholder {}".format(
        decisions["named-ambiguous"], decisions["named-fid-conflict"],
        decisions["named-slot-placeholder"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--fidb", action="append", required=True,
                    help="FID database (.fidb/.fidbf) of the set to apply (repeatable)")
    ap.add_argument("--compare-set", action="append", type=parse_set, default=[],
                    metavar="LABEL=PATH[,PATH...]",
                    help="another database set to score in the same run (never applied)")
    ap.add_argument("--score-threshold", type=float, default=SCORE_THRESHOLD,
                    help="minimum FID score (default and floor: Ghidra's %(default)s)")
    ap.add_argument("--min-body-units", type=float, default=0.0,
                    help="minimum score of the function's own body, without callers/callees")
    ap.add_argument("--exclude-library", default=EXCLUDED_LIBRARIES, metavar="REGEX",
                    help="never rename from records whose domain path matches this "
                    "(default: MFC/ATL; '' disables)")
    ap.add_argument("--allow-dominant", action="store_true",
                    help="also rename when only the best-scoring candidates agree")
    ap.add_argument("--verify-seeker", action="store_true",
                    help="cross-check the scoring against Ghidra's FidProgramSeeker")
    ap.add_argument("--project-dir", default=str(default_projects_dir()))
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--evidence-dir", help="default build/evidence/fid")
    ap.add_argument("--max-heap", default="4g",
                    help="JVM heap, e.g. 12g for a 100+ MB executable (default %(default)s)")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    if f32(args.score_threshold) < f32(SCORE_THRESHOLD):
        raise SystemExit("--score-threshold below Ghidra's default {} is refused".format(
            SCORE_THRESHOLD))
    main_label = "+".join(Path(p).stem for p in args.fidb)
    sets = [(main_label, args.fidb)] + list(args.compare_set)
    if len({label for label, _paths in sets}) != len(sets):
        raise SystemExit("database set labels must be unique")
    identities = {label: [database_identity(p) for p in paths] for label, paths in sets}
    header = ["fid-names v1", "program={}".format(args.program_path),
              "threshold={} min_body={} allow_dominant={} exclude_library={}".format(
                  args.score_threshold, args.min_body_units, args.allow_dominant,
                  args.exclude_library)]
    exclude = re.compile(args.exclude_library, re.I) if args.exclude_library else None
    for label, ids in identities.items():
        for name, sha, _raw in ids:
            header.append("database {}: {} sha256={}".format(label, name, sha))

    from runtime_guard import start_pyghidra
    start_pyghidra(GHIDRA_DIR, max_heap=args.max_heap)
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

    monitor = ConsoleTaskMonitor()
    evidence = evidence_path(args.program_path, args.evidence_dir or EVIDENCE_DIR)
    rows = []
    done = collections.Counter()
    verified = None
    with open_user_project(args.project_dir, args.project_name) as project:
        domain_file = find_program(project.getProjectData().getRootFolder(), args.program_path)
        if domain_file is None:
            raise SystemExit("{} is not in the project".format(args.program_path))
        consumer = java.lang.Object()
        program = open_program(domain_file, consumer, monitor, write=args.apply)
        try:
            check_ghidra_constants(program)
            header.append("exe_sha256={}".format(str(program.getExecutableSHA256() or "")))
            hashes, names = Hashes(program), Names(program)
            counts, hashed, existing = survey(program, hashes, monitor)
            for label, paths in sets:
                query = attach_databases(paths, program.getLanguage())
                try:
                    set_rows = evaluate(label, query, hashed, hashes, names, existing,
                                        args.score_threshold, args.min_body_units,
                                        args.allow_dominant, exclude, monitor)
                    if args.verify_seeker and label == main_label:
                        verified = verify_seeker(program, query, args.score_threshold,
                                                 set_rows, monitor)
                finally:
                    query.close()
                rows.extend(set_rows)
            to_apply = [r for r in rows if r["set"] == main_label and r["decision"] == "rename"]
            if args.apply and to_apply:
                tx = program.startTransaction("Function ID names")
                commit = False
                try:
                    done, errors = apply(program, to_apply, monitor)
                    for line in errors:
                        print("  FAILED " + line)
                    commit = True
                finally:
                    end_outer_transaction(program, tx, commit, "FID names")
                program.save("Function ID names ({})".format(main_label), monitor)
        finally:
            program.release(consumer)

    write_evidence(evidence, header, rows, main_label if args.apply else None)
    print("{} {}: threshold {}, min body {}".format(
        "APPLIED" if args.apply else "DRY-RUN", args.program_path, args.score_threshold,
        args.min_body_units))
    print("  functions {}, thunks {}, too short to hash {}, hashed {}; placeholders {}".format(
        counts["functions"], counts["thunks"], counts["too-short"], counts["hashed"],
        counts["placeholders"]))
    for label, _paths in sets:
        summarize(label, ["{} {}".format(n, s[:12]) for n, s, _r in identities[label]],
                  [r for r in rows if r["set"] == label])
    if verified is not None:
        agree, mismatches = verified
        print("  seeker cross-check ({}): {} agree, {} differ".format(
            main_label, agree, len(mismatches)))
        for line in mismatches[:10]:
            print("    " + line)
    if args.apply:
        print("  applied: " + (", ".join("{}={}".format(k, v)
                                         for k, v in sorted(done.items())) or "nothing"))
    print("  evidence -> {}".format(evidence))
    return 0


if __name__ == "__main__":
    sys.exit(main())
