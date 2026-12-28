#!/usr/bin/env python3
r"""Give provable member functions a typed ``this`` without freezing their parameters.

Only functions whose class the executable itself proves are touched:

* a slot of a class's own PRIMARY vtable: a ``VTABLE_<C>`` label the importer
  placed, confirmed by the vtable's MSVC CompleteObjectLocator (subobject
  offset 0, no virtual-base displacement, class name matching the label);
* a ``binary_roles`` row (``C::ctor`` / ``C::dtor`` / ``C::CreateClone``,
  ``build/name_tables/<sha256[:12]>/binary_roles.csv``) at its RVA.

Every RTTI vtable in the image is scanned (not just the labelled ones).  A
body several vtables hold is typed only when it is provably inherited: class
C's own primary vtable holds it, and every other table holding it is the C
subobject table of a class derived from C (RTTI hierarchy, same slot), so
every caller passes a ``C *``.  Bodies unrelated classes share (identical-code
folding, which Starfield does for thousands) and bodies in C's own secondary
tables are skipped.

Mechanism.  The function's namespace is made a ``GhidraClass`` and its calling
convention ``__thiscall``.  Ghidra then adds an automatic ``this`` parameter
typed ``C *``, where ``C`` is the structure ``DataTypeUtilities
.findExistingClassStruct`` finds for the class namespace.  The signature source
is left alone: a ``DEFAULT`` prototype stays unlocked, so the decompiler still
infers every other parameter (``ScopeLocal::collectNameRecs`` keeps the
class-pointer type of the name-locked ``this`` as a type recommendation).  A
prototype the analysis already committed (``ANALYSIS``) whose first parameter is
an untyped RCX value has that parameter replaced by the automatic ``this``;
every other parameter keeps its storage.

Ghidra CREATES an empty placeholder structure when a ``__thiscall`` function's
class has no structure it can find, so a namespace is converted only when the
emulated lookup returns exactly the structure chosen here: exactly one
Structure carries the class's name (or exactly two: the CommonLib ``RE`` copy
and its twin in the same root's flat ``PDB`` bucket, where the ``RE`` copy is
taken), its category spells the class's scope, and it has fields.  Conversion
is refused when the namespace already holds a ``__thiscall`` function that is
not proven.  After applying, Ghidra's own lookup must return that structure
and the program must hold no new structure, or the whole transaction is
rolled back.

A legacy literal global name ``C::Method`` (one symbol in the global
namespace, as older passes stored names) is re-homed into namespace ``C``
under its leaf name, keeping its symbol source; the full name must read the
same afterwards or nothing is kept (owner-approved; ``--no-split-literal-names``
leaves such functions alone).

Never touched otherwise: names, USER_DEFINED / IMPORTED signatures, functions
whose first parameter is already typed, thunks, custom storage, varargs.

Dry run by default: the program is opened read-only, the change is applied
inside a transaction that is rolled back, and ``--decompile-samples`` functions
are decompiled before and after.  ``--apply`` commits in one transaction and
saves.  Each run writes a new, never-overwritten evidence CSV (and a decompile
excerpt file) under ``build/evidence/this_types/``.

Usage (Ghidra GUI closed)::

    python scripts/core/type_member_this.py --program-path /Skyrim/SkyrimSE_1_5_97.exe [--apply]
"""
from __future__ import annotations

import argparse
import collections
import csv
import os
import re
import struct
import sys
import time
from collections import namedtuple
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from vtable_name_reconciler import split_qualified  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
ROLE_TABLE = REPO / "build" / "name_tables" / "{}" / "binary_roles.csv"
ROLE_LEAVES = ("ctor", "dtor", "CreateClone")
THISCALL = "__thiscall"
PLACEHOLDER_DESCRIPTION = "PlaceHolder Class Structure"

ACTION_THISCALL = "thiscall"
ACTION_REPLACE = "thiscall-replace-param1"
ACTION_ALREADY = "already-typed"
ACTION_SKIP = "skip"
WRITE_ACTIONS = (ACTION_THISCALL, ACTION_REPLACE)

# First-parameter kinds that carry no class information (decompiler guesses).
UNTYPED_KINDS = ("undefined", "void-pointer", "int-ptrsize")
DEFAULT_PARAM_NAME_RE = re.compile(r"^(?:param_\d+|this)$")
CONFLICT_SUFFIX_RE = re.compile(r"\.conflict\d*$")
# A structure's category may start with one source-root folder (CommonLib,
# the Havok importer, Demangler, a PDB) and then CommonLib's ``RE`` namespace,
# or the importers' flat ``PDB`` bucket (``/CommonLibSSE/PDB``: PDB-derived
# types, nested ones renamed ``Outer_Inner``, so it only spells the global scope).
ROOT_FOLDER_RE = re.compile(r"^(?:CommonLib\w*|Havok|Demangler|.+\.pdb|types\.h|ClassDataTypes)$",
                            re.IGNORECASE)
ROOT_NAMESPACES = ("RE", "PDB")

Vtable = namedtuple("Vtable", "rva type_descriptor decorated cls subobject cd bases")
Candidate = namedtuple("Candidate", "rva type_descriptor cls source detail")
StructInfo = namedtuple("StructInfo", "path category name fields placeholder")
Param = namedtuple("Param", "name kind type_path storage auto")
Facts = namedtuple("Facts", "name thunk sig_source custom_storage varargs cc ns_path ns_is_class "
                            "params")


class StopRun(Exception):
    """The run's time limit passed or its stop file appeared.  Raised inside
    the project/program context so the program is released, any open
    transaction rolled back and the project closed (lock removed) normally."""


class Deadline(object):
    """``check(stage)`` raises :class:`StopRun` past ``minutes`` (0: never) or
    once ``stop_file`` exists."""

    def __init__(self, minutes=0, stop_file=None, clock=time.time):
        self.clock = clock
        self.end = clock() + 60 * minutes if minutes else None
        self.stop_file = stop_file

    def check(self, stage):
        if self.end is not None and self.clock() > self.end:
            raise StopRun("time limit reached during " + stage)
        if self.stop_file and os.path.exists(self.stop_file):
            raise StopRun("stop file {} found during {}".format(self.stop_file, stage))


NO_DEADLINE = Deadline()


def category_roots(structs_by_name, limit=12):
    """``[(first category folder, structures)]``, most common first."""
    roots = collections.Counter()
    for infos in structs_by_name.values():
        for info in infos:
            parts = [p for p in info.category.split("/") if p]
            roots[parts[0] if parts else "/"] += 1
    return roots.most_common(limit)


# ---------------------------------------------------------------------------
# RTTI: every vtable of the image, with the class identity of its locator
# ---------------------------------------------------------------------------

def is_primary(vtable):
    return vtable.subobject == 0 and vtable.cd == 0


def nonvirtual_bases(image, locator):
    """``{base TypeDescriptor RVA: offset in the class}`` for the non-virtual
    bases of the class whose CompleteObjectLocator is at ``locator`` (its
    ClassHierarchyDescriptor ``{signature, attributes, numBaseClasses,
    pBaseClassArray}``; each BaseClassDescriptor ``{pTypeDescriptor,
    numContainedBases, mdisp, pdisp, vdisp, ...}``, ``pdisp == -1`` for a
    non-virtual base).  A base listed at two offsets is left out (no single
    offset proves which copy a table belongs to); an unreadable hierarchy
    yields an empty mapping."""
    raw = image.read(locator + 16, 4)
    hierarchy = struct.unpack("<I", raw)[0] if raw else 0
    raw = image.read(hierarchy + 8, 8) if hierarchy else None
    if raw is None:
        return {}
    count, array = struct.unpack("<II", raw)
    offsets = collections.defaultdict(set)
    for index in range(1, min(count, 256)):
        raw = image.read(array + 4 * index, 4)
        descriptor = struct.unpack("<I", raw)[0] if raw else 0
        raw = image.read(descriptor, 20) if descriptor else None
        if raw is None:
            continue
        type_descriptor, _contained, mdisp, pdisp, _vdisp = struct.unpack("<IIiii", raw)
        offsets[type_descriptor].add(mdisp if pdisp == -1 else None)
    return {td: next(iter(seen)) for td, seen in offsets.items()
            if len(seen) == 1 and None not in seen}


def scan_vtables(image):
    """``{vtable rva: Vtable}`` for every MSVC x64 vtable of a ``CodeImage``.

    Classes are identified by their TypeDescriptor RVA; ``cls`` is the
    ``binary_roles`` rendering (None when the decorated name is not renderable).
    """
    import binary_roles
    import layout_binary_check
    from vtable_label_check import ColError, UnsupportedName, read_vtable_col
    out = {}
    for rva in layout_binary_check.scan_rtti_vtables(image):
        try:
            col = read_vtable_col(image, rva)
        except ColError:
            continue
        raw = image.read(col.locator_rva + 8, 4)
        cd = struct.unpack("<I", raw)[0] if raw else 0
        try:
            cls = binary_roles.render_class_name(col.decorated_name)
        except UnsupportedName:
            cls = None
        out[rva] = Vtable(rva, col.type_descriptor_rva, col.decorated_name, cls,
                          col.subobject_offset, cd, nonvirtual_bases(image, col.locator_rva))
    return out


def vtable_slots(image, vtables):
    """``({vtable rva: [function rva]}, {function rva: [(vtable rva, slot)]})``."""
    import binary_roles
    slots = binary_roles.vtable_slots(image, vtables)
    return slots, binary_roles.slot_users(slots)


def label_class_matches(label_body, cls):
    """``VTABLE_<body>`` names ``cls`` (leaf, full, or ``::`` spelled ``__``)."""
    return label_body in (split_qualified(cls)[-1], cls, cls.replace("::", "__"))


def vtable_candidates(labels, vtables, slots, slot_is_labelled):
    """Candidates from ``VTABLE_*`` labels: ``(candidates, label verdicts)``.

    ``labels`` is ``[(label name, rva)]``.  A slot list ends early at the first
    slot after slot 0 that carries a symbol or a reference of its own: the
    start of another table, never an interior vtable slot.
    """
    verdicts = collections.Counter()
    candidates = []
    seen = set()
    for name, rva in sorted(labels, key=lambda item: (item[1], item[0])):
        vtable = vtables.get(rva)
        if vtable is None:
            verdicts["label-not-rtti-vtable"] += 1
            continue
        if not is_primary(vtable):
            verdicts["label-secondary-vtable"] += 1
            continue
        if vtable.cls is None:
            verdicts["label-class-unrenderable"] += 1
            continue
        if not label_class_matches(name[len("VTABLE_"):], vtable.cls):
            verdicts["label-rtti-mismatch"] += 1
            continue
        if rva in seen:
            verdicts["label-duplicate"] += 1
            continue
        seen.add(rva)
        verdicts["label-primary"] += 1
        for index, function in enumerate(slots.get(rva, ())):
            if index and slot_is_labelled(rva + 8 * index):
                verdicts["slot-list-cut-at-symbol"] += 1
                break
            candidates.append(Candidate(function, vtable.type_descriptor, vtable.cls, "vtable",
                                        "vtbl=0x{:X} slot={}".format(rva, index)))
    return candidates, verdicts


ROLE_VTBL_RE = re.compile(r"\bvtbl=0x([0-9A-Fa-f]+)")


def role_candidates(rows, vtables):
    """Candidates from ``binary_roles`` rows ``[(rva, name, kind, evidence)]``.

    The row's ``vtbl=`` evidence names the class's primary vtable; its locator
    must render to the row's class.
    """
    verdicts = collections.Counter()
    by_name = collections.defaultdict(set)
    for vtable in vtables.values():
        if is_primary(vtable) and vtable.cls:
            by_name[vtable.cls].add(vtable.type_descriptor)
    candidates = []
    for rva, name, kind, evidence in rows:
        parts = split_qualified(name)
        if kind != "func" or len(parts) < 2 or parts[-1] not in ROLE_LEAVES:
            verdicts["role-row-not-member"] += 1
            continue
        cls = "::".join(parts[:-1])
        match = ROLE_VTBL_RE.search(evidence or "")
        vtable = vtables.get(int(match.group(1), 16)) if match else None
        if vtable is not None:
            if not is_primary(vtable) or vtable.cls != cls:
                verdicts["role-vtable-mismatch"] += 1
                continue
            descriptor = vtable.type_descriptor
        elif len(by_name.get(cls, ())) == 1:
            descriptor = next(iter(by_name[cls]))
        else:
            verdicts["role-class-not-in-rtti"] += 1
            continue
        verdicts["role-" + parts[-1]] += 1
        candidates.append(Candidate(rva, descriptor, cls, parts[-1], evidence))
    return candidates, verdicts


def inherited_root(root, uses, claimed, bases_of):
    """True when the class ``root`` provably owns a body several vtables hold.

    ``root``'s own primary vtable holds it, ``root``'s other tables do not, and
    every other table holding it belongs to a class derived from ``root``
    (RTTI hierarchy, non-virtual base) and is that class's ``root`` subobject
    table: its subobject offset is ``root``'s offset in the class, and the
    body sits in a slot ``root``'s primary vtable gives it.  Every such caller
    passes a ``root *``; every claimed class must be ``root`` or derive from it.
    """
    own_slots = {slot for v, slot in uses if v.type_descriptor == root and is_primary(v)}
    if not own_slots:
        return False
    for vtable, slot in uses:
        if slot not in own_slots:
            return False
        if vtable.type_descriptor == root:
            if not is_primary(vtable):
                return False
        elif not (vtable.cd == 0 and vtable.bases.get(root) == vtable.subobject):
            return False
    return all(d == root or root in bases_of.get(d, {}) for d in claimed)


def ownership(candidates, users, vtables):
    """``{rva: (type_descriptor, cls, sources, reason)}``: one class per function.

    ``reason`` is None when every claim names one class and every vtable that
    holds the function is a primary vtable of that class, or when the body is
    provably inherited (:func:`inherited_root`): it is then typed as the root
    class and ``sources`` ends in ``+inherited``.  Bodies several unrelated
    classes hold (identical-code folding) are ``shared-body``; a role row
    naming another class is ``claims-disagree``.
    """
    claims = collections.defaultdict(list)
    for candidate in candidates:
        claims[candidate.rva].append(candidate)
    bases_of = {v.type_descriptor: v.bases for v in vtables.values() if is_primary(v)}
    names = {v.type_descriptor: v.cls for v in vtables.values() if is_primary(v)}
    out = {}
    for rva, items in claims.items():
        claimed = {c.type_descriptor for c in items}
        sources = "+".join(sorted({c.source for c in items}))
        first = items[0]
        uses = [(vtables[v], slot) for v, slot in users.get(rva, ())]
        holders = {v.type_descriptor for v, _slot in uses}
        if claimed | holders == {first.type_descriptor}:
            primary_only = all(is_primary(v) for v, _slot in uses)
            out[rva] = (first.type_descriptor, first.cls, sources,
                        None if primary_only else "secondary-vtable")
            continue
        # A ctor/dtor/CreateClone row is about one class: never re-attributed.
        roles = {c.type_descriptor for c in items if c.source != "vtable"}
        roots = [r for r in sorted(claimed | holders)
                 if roles <= {r} and inherited_root(r, uses, claimed, bases_of)]
        if len(roots) == 1 and names.get(roots[0]):
            out[rva] = (roots[0], names[roots[0]], sources + "+inherited", None)
        elif roots:
            out[rva] = (first.type_descriptor, first.cls, sources, "inherited-root-unnamed")
        elif all(c.source == "vtable" for c in items):
            out[rva] = (first.type_descriptor, first.cls, sources, "shared-body")
        else:
            out[rva] = (first.type_descriptor, first.cls, sources, "claims-disagree")
    return out


# ---------------------------------------------------------------------------
# Structures: the one structure a class namespace resolves to
# ---------------------------------------------------------------------------

def base_name(name):
    """A data type name without Ghidra's ``.conflict`` suffix."""
    return CONFLICT_SUFFIX_RE.sub("", name)


def spelling_key(name):
    """Loose spelling of a class name, only to report near misses."""
    text = re.sub(r"\bRE::|\b(?:class|struct|enum)\s+", "", name)
    return re.sub(r"[\s_]", "", text)


def category_spells_scope(category, scope):
    """True when a ``/Root/RE/A/B`` category path spells the C++ scope ``[A, B]``.

    One leading source-root folder and CommonLib's ``RE`` may precede the scope.
    """
    elements = [part for part in category.split("/") if part]
    if elements == list(scope):
        return True
    if elements and ROOT_FOLDER_RE.match(elements[0]):
        rest = elements[1:]
        if rest == list(scope):
            return True
        if rest and rest[0] in ROOT_NAMESPACES and rest[1:] == list(scope):
            return True
    return False


def choose_struct(cls, structs_by_name):
    """``(StructInfo, reason)`` for class ``cls``; usable only when reason is
    None (a refused structure is still returned for the evidence).

    Exactly one Structure may carry the class's name (``.conflict`` copies
    count), its category must spell the class's scope and it must have fields.
    """
    parts = split_qualified(cls)
    found = structs_by_name.get(parts[-1], [])
    if not found:
        return None, "struct-missing"
    if len(found) > 1:
        info = commonlib_over_pdb(found, parts[:-1])
        if info is None:
            return None, "struct-ambiguous"
    else:
        info = found[0]
    if not category_spells_scope(info.category, parts[:-1]):
        return info, "struct-scope-mismatch"
    if info.placeholder or not info.fields:
        return info, "struct-empty"
    return info, None


def spelling_index(structs_by_name):
    """``{loose spelling: StructInfo}`` for :func:`near_miss` (built once)."""
    out = {}
    for name in sorted(structs_by_name):
        out.setdefault(spelling_key(name), structs_by_name[name][0])
    return out


def commonlib_over_pdb(found, scope):
    """Of exactly two structures, the CommonLib ``/<CommonLib root>/RE/...``
    one when the other is its twin in the same root's flat ``PDB`` bucket.

    Ghidra's own class lookup prefers that copy too (shorter or
    parent-matching category); the plan still checks its emulated lookup and
    the application Ghidra's real one.
    """
    if len(found) != 2:
        return None
    by_kind = {}
    for info in found:
        elements = [part for part in info.category.split("/") if part]
        if len(elements) >= 2 and re.match(r"^CommonLib\w*$", elements[0], re.IGNORECASE):
            if elements[1] == "RE" and elements[2:] == list(scope):
                by_kind["RE"] = (elements[0], info)
            elif elements[1:] == ["PDB"] and info.name == found[0].name == found[1].name:
                by_kind["PDB"] = (elements[0], info)
    if set(by_kind) != {"RE", "PDB"} or by_kind["RE"][0] != by_kind["PDB"][0]:
        return None
    return by_kind["RE"][1]


def near_miss(cls, spellings):
    """A structure whose name differs from ``cls``'s leaf only in spelling."""
    return spellings.get(spelling_key(split_qualified(cls)[-1]))


def _escape(part):
    return part.replace("/", "\\/")


def emulate_class_lookup(ns_path, structs_by_name, preferred_root=None):
    """The structure Ghidra 12's ``DataTypeUtilities.findExistingClassStruct``
    returns for a class namespace at ``ns_path`` (names from the global
    namespace down to the class), or None.

    Mirrors the Java: the program's preferred root category first (parent
    namespace path, then the namespace path), else every structure of the
    class's name sorted by category path length then path; the first whose
    category ends with the parent namespace path wins, else the first ending
    with the class namespace path.
    """
    name = ns_path[-1]
    # ``findDataTypes`` ignores ``.conflict`` suffixes, so the index's base names match it.
    candidates = list(structs_by_name.get(name, ()))
    if preferred_root:
        root = preferred_root.rstrip("/")
        for parts in (ns_path[:-1], ns_path):
            category = root + "".join("/" + _escape(p) for p in parts)
            for info in candidates:
                if info.name == name and info.category.rstrip("/") == category.rstrip("/"):
                    return info
    parent = "".join("/" + _escape(p) for p in ns_path[:-1])
    own = parent + "/" + _escape(name)
    ordered = sorted(candidates, key=lambda info: (len(info.category), info.category))
    for info in ordered:
        if info.category.endswith(parent):
            return info
    for info in ordered:
        if info.category.endswith(own):
            return info
    return None


# ---------------------------------------------------------------------------
# Per-function decision
# ---------------------------------------------------------------------------

def namespace_reason(cls, facts):
    """None when the function's namespace is the class's (scope-compatible)."""
    if not facts.ns_path:
        return "literal-qualified-name" if "::" in facts.name else "global-namespace"
    parts = split_qualified(cls)
    path = list(facts.ns_path)
    if path[0] in ROOT_NAMESPACES and len(path) > 1 and parts[0] not in ROOT_NAMESPACES:
        path = path[1:]
    if path[-1] != parts[-1]:
        return "namespace-mismatch"
    if parts[-len(path):] != path:
        return "namespace-scope-mismatch"
    return None


def literal_split(cls, facts):
    """Namespace path a literal global ``A::B::Leaf`` name would be re-homed to
    (``(A, B)``, display name unchanged) when that path is the class's, or None."""
    if facts.ns_path or "::" not in facts.name:
        return None
    parts = split_qualified(facts.name)
    if len(parts) < 2 or not all(parts):
        return None
    moved = facts._replace(ns_path=tuple(parts[:-1]))
    return moved.ns_path if namespace_reason(cls, moved) is None else None


def decide(cls, facts, struct_info, this_storage):
    """``(action, reason)`` for one function whose class ``cls`` is proven.

    ``struct_info`` is the structure chosen for the class (the caller already
    turned struct and namespace failures into skips); ``this_storage`` is the
    storage ``__thiscall`` gives ``this`` (``RCX:8``).
    """
    if facts.thunk:
        return ACTION_SKIP, "thunk"
    if facts.sig_source == "USER_DEFINED":
        return ACTION_SKIP, "signature-user-defined"
    if facts.sig_source == "IMPORTED":
        return ACTION_SKIP, "signature-imported"
    if facts.custom_storage:
        return ACTION_SKIP, "custom-storage"
    if facts.varargs:
        return ACTION_SKIP, "varargs"
    params = list(facts.params)
    wanted = struct_info.path + " *"
    if params and params[0].auto:
        first = params[0]
        if first.name != "this" or first.storage != this_storage:
            return ACTION_SKIP, "return-storage-first"
        if facts.cc == THISCALL and facts.ns_is_class:
            if first.type_path == wanted:
                return ACTION_ALREADY, "auto-this-typed"
            return ACTION_SKIP, "auto-this-other-type"
        # __thiscall in a plain namespace: ``void *this`` until it is a class.
        return ACTION_THISCALL, "class-conversion-types-this"
    if not params:
        return ACTION_THISCALL, "unlocked-prototype"
    first = params[0]
    if first.kind not in UNTYPED_KINDS:
        return ACTION_SKIP, "typed-first-param"
    if not DEFAULT_PARAM_NAME_RE.match(first.name):
        return ACTION_SKIP, "named-first-param"
    if first.storage != this_storage:
        return ACTION_SKIP, "param1-not-this-register"
    if facts.sig_source == "DEFAULT":
        return ACTION_SKIP, "default-source-with-params"
    return ACTION_REPLACE, "committed-prototype"


Decision = namedtuple("Decision", "rva function cls struct_path action reason sources "
                                  "sig_source namespace split")


def namespace_conflicts(decisions, namespace_key):
    """Write decisions whose namespace would serve two different structures."""
    structs = collections.defaultdict(set)
    for decision in decisions:
        if decision.action in WRITE_ACTIONS:
            structs[namespace_key(decision)].add(decision.struct_path)
    return {key for key, paths in structs.items() if len(paths) > 1}


def demote(decision, reason):
    return decision._replace(action=ACTION_SKIP, reason=reason)


def summarize(decisions):
    counts = collections.Counter()
    for decision in decisions:
        counts[(decision.action, decision.reason)] += 1
    return counts


def pick_samples(decisions, count):
    """Up to ``count`` write decisions: an even share per (action, source)
    group, each share spread evenly over the group's RVA range."""
    groups = collections.defaultdict(list)
    for decision in sorted(decisions, key=lambda d: d.rva):
        if decision.action in WRITE_ACTIONS:
            groups[(decision.action, decision.sources.split("+")[0],
                    decision.sources.endswith("+inherited"))].append(decision)
    keys = sorted(groups)
    quota = dict.fromkeys(keys, 0)
    remaining = max(0, count)
    while remaining and any(quota[k] < len(groups[k]) for k in keys):
        for key in keys:
            if remaining and quota[key] < len(groups[key]):
                quota[key] += 1
                remaining -= 1
    picked = []
    for key in keys:
        items, share = groups[key], quota[key]
        picked.extend(items[(i * len(items)) // share] for i in range(share))
    return sorted(picked, key=lambda d: d.rva)


def evidence_path(program_path, directory=None, suffix=".csv"):
    """A new, never-overwritten evidence path for one run."""
    directory = Path(directory) if directory else REPO / "build" / "evidence" / "this_types"
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", program_path.strip("/"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = directory / "{}.{}{}".format(stem, stamp, suffix)
    number = 2
    while path.exists() or path.with_suffix(".decompile.txt").exists():
        path = directory / "{}.{}-{}{}".format(stem, stamp, number, suffix)
        number += 1
    return path


# ---------------------------------------------------------------------------
# Ghidra side
# ---------------------------------------------------------------------------

def code_image(program):
    """A ``layout_binary_check.CodeImage`` of the program's initialized memory:
    bytes of every non-executable block, ranges of the executable ones."""
    import jpype
    import layout_binary_check
    base = program.getImageBase()
    space = program.getAddressFactory().getDefaultAddressSpace()
    sections, executable = [], []
    for block in program.getMemory().getBlocks():
        if not block.isInitialized() or block.getStart().getAddressSpace() != space:
            continue
        rva = int(block.getStart().subtract(base))
        size = int(block.getSize())
        if block.isExecute():
            executable.append((rva, rva + size))
            continue
        buffer = jpype.JArray(jpype.JByte)(size)
        read = int(block.getBytes(block.getStart(), buffer))
        sections.append((rva, bytes(memoryview(buffer))[:read]))
    size = int(program.getMaxAddress().subtract(base)) + 1
    return layout_binary_check.CodeImage(base.getOffset(), size, sections, executable)


def vtable_labels(program):
    from ghidra.program.model.symbol import SymbolType
    base = program.getImageBase()
    out = []
    iterator = program.getSymbolTable().getSymbolIterator("VTABLE_*", True)
    while iterator.hasNext():
        symbol = iterator.next()
        if symbol.getSymbolType() == SymbolType.LABEL and symbol.getAddress().isMemoryAddress():
            out.append((str(symbol.getName()), int(symbol.getAddress().subtract(base))))
    return out


def struct_index(dtm):
    """``({base name: [StructInfo]}, structure count, placeholder paths)``."""
    by_name = collections.defaultdict(list)
    total = 0
    placeholders = []
    iterator = dtm.getAllStructures()
    while iterator.hasNext():
        structure = iterator.next()
        total += 1
        placeholder = str(structure.getDescription() or "") == PLACEHOLDER_DESCRIPTION
        if placeholder:
            placeholders.append(str(structure.getPathName()))
        name = str(structure.getName())
        by_name[base_name(name)].append(StructInfo(
            str(structure.getPathName()), str(structure.getCategoryPath().getPath()), name,
            int(structure.getNumDefinedComponents()),
            placeholder or bool(structure.isNotYetDefined())))
    return by_name, total, sorted(placeholders)


def storage_key(storage):
    """``RCX:8`` for a register whether the storage is automatic or not
    (Ghidra prints an automatic parameter's storage as ``RCX:8 (auto)``)."""
    return str(storage).replace(" (auto)", "")


def type_kind(datatype, pointer_size):
    from ghidra.program.model.data import (AbstractIntegerDataType, DefaultDataType, Pointer,
                                           Structure, TypeDef, Undefined, VoidDataType)
    if datatype is None:
        return "undefined", ""
    if isinstance(datatype, TypeDef):
        datatype = datatype.getBaseDataType()
    if Undefined.isUndefined(datatype) or isinstance(datatype, DefaultDataType):
        return "undefined", str(datatype.getPathName())
    if isinstance(datatype, Pointer):
        target = datatype.getDataType()
        if (target is None or isinstance(target, VoidDataType) or Undefined.isUndefined(target)
                or isinstance(target, DefaultDataType)):
            return "void-pointer", str(datatype.getPathName())
        kind = "struct-pointer" if isinstance(target, Structure) else "typed-pointer"
        return kind, str(target.getPathName()) + " *"
    if isinstance(datatype, AbstractIntegerDataType) and datatype.getLength() == pointer_size:
        return "int-ptrsize", str(datatype.getPathName())
    return "other", str(datatype.getPathName())


def function_facts(function, pointer_size):
    from ghidra.program.model.symbol import SymbolType
    namespace = function.getParentNamespace()
    path = []
    while namespace is not None and not namespace.isGlobal():
        path.insert(0, str(namespace.getName()))
        namespace = namespace.getParentNamespace()
    parent = function.getParentNamespace()
    params = []
    for parameter in function.getParameters():
        kind, type_path = type_kind(parameter.getDataType(), pointer_size)
        params.append(Param(str(parameter.getName()), kind, type_path,
                            storage_key(parameter.getVariableStorage()),
                            bool(parameter.isAutoParameter())))
    return Facts(str(function.getName(True)), bool(function.isThunk()),
                 str(function.getSignatureSource()), bool(function.hasCustomVariableStorage()),
                 bool(function.hasVarArgs()), str(function.getCallingConventionName()),
                 tuple(path), parent.getSymbol().getSymbolType() == SymbolType.CLASS,
                 tuple(params))


def this_storage(program):
    """The storage ``__thiscall`` assigns its automatic ``this`` (RCX:8 on x64)."""
    from ghidra.program.model.data import DataType
    model = program.getCompilerSpec().getCallingConvention(THISCALL)
    if model is None or not model.hasThisPointer():
        raise SystemExit("{} has no {} calling convention".format(program.getName(), THISCALL))
    storage = model.getStorageLocations(program, [DataType.VOID], True)
    return storage_key(next(s for s in list(storage)[1:] if s.isAutoStorage()))


def existing_namespace(program, path):
    """The namespace at ``path`` (names from the global namespace), or None."""
    table = program.getSymbolTable()
    namespace = program.getGlobalNamespace()
    for part in path:
        namespace = table.getNamespace(part, namespace)
        if namespace is None:
            return None
    return namespace


def ensure_namespace(program, path):
    """The namespace at ``path``, creating missing plain namespaces (ANALYSIS)."""
    from ghidra.program.model.symbol import SourceType
    table = program.getSymbolTable()
    namespace = program.getGlobalNamespace()
    for part in path:
        child = table.getNamespace(part, namespace)
        if child is None:
            child = table.createNameSpace(namespace, part, SourceType.ANALYSIS)
        namespace = child
    return namespace


def remaining_storage_kept(program, function):
    """True when ``__thiscall`` (whose automatic ``this`` takes the first
    parameter's place) keeps parameters 2.. in their current storage."""
    model = program.getCompilerSpec().getCallingConvention(THISCALL)
    params = list(function.getParameters())
    types = [function.getReturnType()] + [p.getDataType() for p in params[1:]]
    storage = [s for s in list(model.getStorageLocations(program, types, True))[1:]
               if not s.isAutoStorage()]
    current = [storage_key(p.getVariableStorage()) for p in params[1:]]
    return [storage_key(s) for s in storage] == current


def plan(program, labels, role_rows, deadline=NO_DEADLINE, split_literal=True):
    """``(decisions, stats)`` for the program; nothing is changed.

    ``split_literal`` plans re-homing a legacy literal global name ``C::Method``
    into namespace ``C`` (the full name stays the same) so the function can
    become a class member.
    """
    started = time.time()
    phases = collections.OrderedDict()

    def phase(name, since=[started]):
        now = time.time()
        phases[name] = round(now - since[0], 1)
        since[0] = now
        print("  plan: {} {:.1f}s".format(name, phases[name]), flush=True)
        deadline.check("plan " + name)

    base = program.getImageBase()
    image = code_image(program)
    phase("memory")
    vtables = scan_vtables(image)
    slots, users = vtable_slots(image, vtables)
    phase("rtti-scan")
    symbols = program.getSymbolTable()
    references = program.getReferenceManager()

    def slot_is_labelled(rva):
        address = base.add(rva)
        return bool(references.hasReferencesTo(address)) or symbols.getPrimarySymbol(address) is not None

    vt_candidates, label_verdicts = vtable_candidates(labels, vtables, slots, slot_is_labelled)
    role_cands, role_verdicts = role_candidates(role_rows, vtables)
    owners = ownership(vt_candidates + role_cands, users, vtables)
    phase("candidates")
    dtm = program.getDataTypeManager()
    structs_by_name, struct_total, placeholders = struct_index(dtm)
    spellings = spelling_index(structs_by_name)
    phase("struct-index")
    preferred = program.getPreferredRootNamespaceCategoryPath()
    preferred = str(preferred.getPath()) if preferred is not None else None
    pointer_size = program.getDefaultPointerSize()
    rcx = this_storage(program)
    functions = program.getFunctionManager()
    struct_status = collections.Counter()
    decisions = []
    namespaces = {}
    for done, rva in enumerate(sorted(owners)):
        if done % 2000 == 0:
            deadline.check("plan functions ({} of {})".format(done, len(owners)))
        _descriptor, cls, sources, reason = owners[rva]
        function = functions.getFunctionAt(base.add(rva))
        name = str(function.getName(True)) if function is not None else ""

        def make(action, why, struct_path="", facts=None, split=""):
            return Decision(rva, name, cls, struct_path, action, why, sources,
                            facts.sig_source if facts else "",
                            "::".join(facts.ns_path) if facts else "", split)

        if reason:
            decisions.append(make(ACTION_SKIP, reason))
            continue
        info, struct_reason = choose_struct(cls, structs_by_name)
        if struct_reason == "struct-missing" and near_miss(cls, spellings) is not None:
            struct_reason = "struct-missing-spelling"
        struct_status[struct_reason or "struct-ok"] += 1
        if function is None:
            decisions.append(make(ACTION_SKIP, "no-function"))
            continue
        facts = function_facts(function, pointer_size)
        why = namespace_reason(cls, facts)
        split = ""
        namespace = function.getParentNamespace()
        if why == "literal-qualified-name" and split_literal:
            path = literal_split(cls, facts)
            if path is None:
                why = "literal-name-not-class"
            else:
                namespace = existing_namespace(program, path)
                facts = facts._replace(ns_path=path, ns_is_class=(
                    namespace is not None and
                    namespace.getSymbol().getSymbolType().toString() == "Class"))
                why, split = None, facts.name
        if why:
            decisions.append(make(ACTION_SKIP, why, facts=facts))
            continue
        if struct_reason:
            refused = info.path if info else ""
            if struct_reason == "struct-ambiguous":
                refused = "|".join(sorted(i.path for i in
                                          structs_by_name[split_qualified(cls)[-1]]))
            decisions.append(make(ACTION_SKIP, struct_reason, refused, facts, split))
            continue
        found = emulate_class_lookup(list(facts.ns_path), structs_by_name, preferred)
        if found is None or found.path != info.path:
            decisions.append(make(ACTION_SKIP, "ghidra-lookup-mismatch", info.path, facts, split))
            continue
        action, why = decide(cls, facts, info, rcx)
        if action == ACTION_REPLACE and not remaining_storage_kept(program, function):
            action, why = ACTION_SKIP, "param-storage-shift"
        decisions.append(make(action, why, info.path, facts, split))
        if action in WRITE_ACTIONS and namespace is not None:
            namespaces[rva] = namespace

    phase("functions")
    # Namespace-level refusals: two structures for one namespace, or a
    # __thiscall function in it that is not proven (conversion would type it).
    from ghidra.program.model.symbol import SymbolType
    conflicts = namespace_conflicts(decisions, lambda d: d.namespace)
    proven = {d.rva for d in decisions if d.action in WRITE_ACTIONS}
    unproven = set()
    checked = set()
    for rva, namespace in namespaces.items():
        key = str(namespace.getName(True))
        if key in checked or namespace.getSymbol().getSymbolType() == SymbolType.CLASS:
            checked.add(key)
            continue
        checked.add(key)
        for symbol in symbols.getSymbols(namespace):
            if symbol.getSymbolType() != SymbolType.FUNCTION:
                continue
            other = functions.getFunctionAt(symbol.getAddress())
            if other is None or other.isExternal() or other.hasCustomVariableStorage():
                continue
            if (str(other.getCallingConventionName()) == THISCALL
                    and int(other.getEntryPoint().subtract(base)) not in proven):
                unproven.add(key)
                break
    phase("namespaces")
    final = []
    for decision in decisions:
        if decision.action in WRITE_ACTIONS:
            if decision.namespace in conflicts:
                decision = demote(decision, "namespace-class-conflict")
            elif decision.namespace in unproven:
                decision = demote(decision, "namespace-has-unproven-thiscall")
        final.append(decision)
    stats = {
        "rtti_vtables": len(vtables),
        "primary_vtables": sum(1 for v in vtables.values() if is_primary(v)),
        "functions_in_vtables": len(users),
        "labels": len(labels),
        "label_verdicts": dict(label_verdicts),
        "role_verdicts": dict(role_verdicts),
        "candidates": len(owners),
        "struct_status": dict(struct_status),
        "structures": struct_total,
        "placeholders": len(placeholders),
        "struct_roots": category_roots(structs_by_name),
        "plan_seconds": round(time.time() - started, 1),
        "phase_seconds": dict(phases),
    }
    return final, stats


def apply(program, decisions, strict=True, deadline=NO_DEADLINE):
    """Convert namespaces and set ``__thiscall``; raise (-> rollback) on any
    structure Ghidra would create or a lookup that misses the planned struct.

    ``strict`` (``--apply``) also raises on the first function that does not
    verify; the rolled-back dry run collects every such failure instead.
    """
    from ghidra.app.util import NamespaceUtils
    from ghidra.program.model.listing import Function, VariableUtilities
    from ghidra.program.model.symbol import SymbolType
    from java.util import ArrayList
    base = program.getImageBase()
    functions = program.getFunctionManager()
    dtm = program.getDataTypeManager()
    _by_name, structures_before, placeholders_before = struct_index(dtm)
    types_before = int(dtm.getDataTypeCount(True))
    done = collections.Counter()
    errors = []
    results = {}
    writes = [d for d in decisions if d.action in WRITE_ACTIONS]

    # 1. Opt-in: a literal global ``C::Method`` moves into namespace ``C`` under
    #    its leaf name, keeping its symbol source; the full name is unchanged.
    sym_table = program.getSymbolTable()
    for decision in writes:
        if not decision.split:
            continue
        function = functions.getFunctionAt(base.add(decision.rva))
        parts = split_qualified(decision.split)
        symbol = function.getSymbol()
        target_ns = ensure_namespace(program, parts[:-1])
        try:
            # Drop a non-USER_DEFINED twin label at the entry that would block
            # moving the function into the same namespace.
            for existing in list(sym_table.getSymbols(function.getEntryPoint())):
                if (existing.getSymbolType() == SymbolType.LABEL
                        and existing.getName() == parts[-1]
                        and existing.getParentNamespace().equals(target_ns)
                        and str(existing.getSource()) != "USER_DEFINED"):
                    existing.delete()
            symbol.setNameAndNamespace(parts[-1], target_ns, symbol.getSource())
            if str(function.getName(True)) != decision.split:
                raise RuntimeError("re-homed {} reads {}; nothing is kept".format(
                    decision.split, function.getName(True)))
            done["literal-name-rehomed"] += 1
        except Exception as exc:  # noqa: BLE001
            errors.append("rehome 0x{:X} {}: {}".format(decision.rva, decision.split, exc))

    # 2. Namespaces -> classes (namespace symbol source preserved).
    converted = {}
    for decision in writes:
        function = functions.getFunctionAt(base.add(decision.rva))
        namespace = function.getParentNamespace()
        key = str(namespace.getName(True))
        if key in converted:
            continue
        if namespace.getSymbol().getSymbolType() != SymbolType.CLASS:
            source = namespace.getSymbol().getSource()
            namespace = NamespaceUtils.convertNamespaceToClass(namespace)
            if namespace.getSymbol().getSource() != source:
                namespace.getSymbol().setSource(source)
            done["namespace-converted"] += 1
        found = VariableUtilities.findExistingClassStruct(namespace, dtm)
        if found is None or str(found.getPathName()) != decision.struct_path:
            raise RuntimeError("class {} resolves to {}, planned {}; nothing is kept".format(
                key, found.getPathName() if found is not None else None, decision.struct_path))
        converted[key] = namespace

    # 3. __thiscall: an unlocked prototype stays unlocked; a committed one
    #    trades its untyped first parameter for the automatic `this`.
    for count, decision in enumerate(writes):
        if count % 1000 == 0:
            deadline.check("apply ({} of {})".format(count, len(writes)))
        address = base.add(decision.rva)
        try:
            function = functions.getFunctionAt(address)
            source = function.getSignatureSource()
            before = [storage_key(p.getVariableStorage()) for p in function.getParameters()]
            if decision.action == ACTION_REPLACE:
                keep = ArrayList()
                for parameter in list(function.getParameters())[1:]:
                    keep.add(parameter)
                function.updateFunction(THISCALL, None, keep,
                                        Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
                                        True, source)
            else:
                function.setCallingConvention(THISCALL)
            first = function.getParameter(0)
            after = [storage_key(p.getVariableStorage()) for p in function.getParameters()]
            problem = None
            if function.getSignatureSource() != source:
                problem = "signature source changed to {}".format(function.getSignatureSource())
            elif first is None or not first.isAutoParameter():
                problem = "no automatic this"
            elif str(first.getDataType().getPathName()) != decision.struct_path + " *":
                problem = "this typed {}".format(first.getDataType().getPathName())
            elif decision.action == ACTION_REPLACE and after != before:
                problem = "storage changed {} -> {}".format(before, after)
            if problem:
                raise RuntimeError(problem)
            done[decision.action] += 1
            results[decision.rva] = "ok"
        except StopRun:
            raise
        except Exception as error:  # noqa: BLE001 -- a half-typed function is never kept
            if strict:
                raise RuntimeError("{} @0x{:X}: {}; nothing is kept".format(
                    decision.function, decision.rva, error)) from error
            done["error"] += 1
            results[decision.rva] = "error: {}".format(error)[:200]
            if len(errors) < 10:
                errors.append("{} @0x{:X}: {}".format(decision.function, decision.rva, error))
    done["datatype-count-delta"] = int(dtm.getDataTypeCount(True)) - types_before
    _by_name, structures_after, placeholders_after = struct_index(dtm)
    if structures_after != structures_before or placeholders_after != placeholders_before:
        raise RuntimeError("the program would gain structures ({} -> {}, placeholders {} -> {}); "
                           "nothing is kept".format(structures_before, structures_after,
                                                    len(placeholders_before),
                                                    len(placeholders_after)))
    return done, errors, results


def decompile_text(interface, function, monitor):
    result = interface.decompileFunction(function, 60, monitor)
    if not result.decompileCompleted():
        return None
    high = result.getHighFunction()
    prototype = high.getFunctionPrototype()
    params = ["{} {}".format(prototype.getParam(i).getDataType().getDisplayName(),
                             prototype.getParam(i).getName())
              for i in range(prototype.getNumParams())]
    return {"signature": str(result.getDecompiledFunction().getSignature()).strip(),
            "params": params, "text": str(result.getDecompiledFunction().getC())}


def decompile_set(program, functions_by_rva, monitor, deadline=NO_DEADLINE):
    from ghidra.app.decompiler import DecompileOptions, DecompInterface
    interface = DecompInterface()
    interface.setOptions(DecompileOptions())
    interface.openProgram(program)
    try:
        base = program.getImageBase()
        manager = program.getFunctionManager()
        out = {}
        for rva in functions_by_rva:
            deadline.check("decompile")
            out[rva] = decompile_text(interface, manager.getFunctionAt(base.add(rva)), monitor)
        return out
    finally:
        interface.dispose()


def _excerpt(text, lines):
    body = [line for line in (text or "").splitlines()
            if line.strip() and not line.lstrip().startswith("/* WARNING")]
    return body[:lines]


def _body(text):
    """Decompiled text without the decompiler's ``/* WARNING`` header lines."""
    return [line for line in (text or "").splitlines()
            if not line.lstrip().startswith("/* WARNING")]


def _changed_lines(before, after, limit=4):
    import difflib
    out = [line for line in difflib.unified_diff(_body(before), _body(after), lineterm="", n=0)
           if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    return out[:2 * limit]


def write_decompile_evidence(path, samples, before, after, neighbours, callers, n_before,
                             n_after):
    lost = 0
    lines = ["# before/after decompilation (type_member_this)", ""]
    for decision in samples:
        b, a = before.get(decision.rva), after.get(decision.rva)
        if b is None or a is None:
            lines.append("## 0x{:X} {}: decompile failed".format(decision.rva, decision.function))
            continue
        if len(a["params"]) < len(b["params"]):
            lost += 1
        lines.append("## 0x{:X} {}  [{} / {} / sigsrc {}{}] class {} -> {}".format(
            decision.rva, decision.function, decision.action, decision.sources,
            decision.sig_source, " / literal name re-homed" if decision.split else "",
            decision.cls, decision.struct_path))
        lines.append("params before ({}): {}".format(len(b["params"]), ", ".join(b["params"])))
        lines.append("params after  ({}): {}".format(len(a["params"]), ", ".join(a["params"])))
        lines.append("`param_1` uses before: {}  `this->` uses after: {}".format(
            b["text"].count("param_1"), a["text"].count("this->")))
        lines.append("--- before")
        lines.extend("    " + line for line in _excerpt(b["text"], 18))
        lines.append("--- after")
        lines.extend("    " + line for line in _excerpt(a["text"], 18))
        lines.append("")
    changed = 0
    for title, group in (("untouched functions in converted namespaces (must be identical)",
                          neighbours),
                         ("callers of typed functions (may gain the callee's types)", callers)):
        lines.append("# " + title)
        for rva, name in group:
            b, a = n_before.get(rva), n_after.get(rva)
            same = b is not None and a is not None and _body(b["text"]) == _body(a["text"])
            if group is neighbours and not same:
                changed += 1
            lines.append("0x{:X} {}: {}".format(rva, name, "identical" if same else "CHANGED"))
            if not same and b is not None and a is not None:
                for line in _changed_lines(b["text"], a["text"]):
                    lines.append("    " + line[0] + " " + line[1:].strip())
        lines.append("")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lost, changed


def neighbour_functions(program, samples, typed, limit=8):
    """Functions left untyped in a sample's namespace (their output must not
    change when the namespace becomes a class) and callers of the samples
    (whose output may gain the callee's types)."""
    from ghidra.program.model.symbol import SymbolType
    base = program.getImageBase()
    manager = program.getFunctionManager()
    symbols = program.getSymbolTable()
    neighbours, callers, seen = [], [], set(typed)

    def calls_typed(other):
        # An imported (EXTERNAL) callee has no RVA and is never typed here.
        return any(not callee.isExternal() and
                   int(callee.getEntryPoint().subtract(base)) in typed
                   for callee in other.getCalledFunctions(None))

    for decision in samples:
        function = manager.getFunctionAt(base.add(decision.rva))
        if len(neighbours) < limit and not decision.split:
            for symbol in symbols.getSymbols(function.getParentNamespace()):
                if (symbol.getSymbolType() != SymbolType.FUNCTION or symbol.isExternal()
                        or not symbol.getAddress().isMemoryAddress()):
                    continue
                rva = int(symbol.getAddress().subtract(base))
                other = manager.getFunctionAt(symbol.getAddress())
                # A thunk shows its (possibly typed) target's signature.
                if (rva not in seen and other is not None and not other.isThunk()
                        and not calls_typed(other)):
                    seen.add(rva)
                    neighbours.append((rva, str(symbol.getName(True))))
                    break
        if len(callers) < limit:
            for caller in function.getCallingFunctions(None):
                rva = int(caller.getEntryPoint().subtract(base))
                if rva not in seen and not caller.isThunk():
                    seen.add(rva)
                    callers.append((rva, str(caller.getName(True))))
                    break
    return neighbours, callers


def load_role_rows(program_sha, path, equivalent=()):
    """Rows of a ``binary_roles`` table bound to the program's executable, or
    to its proven Steamless artifact (``equivalent``: packed and unpacked
    SHA-256, which keep every RVA)."""
    from apply_name_table import read_table
    meta, rows = read_table(path)
    if meta["exe_sha256"] != program_sha and not (
            program_sha in equivalent and meta["exe_sha256"] in equivalent):
        raise SystemExit("{} names exe {}, the program was imported from {}".format(
            path, meta["exe_sha256"][:12], program_sha[:12]))
    if meta.get("source") != "binary_roles":
        raise SystemExit("{} is not a binary_roles table".format(path))
    return rows


def lineage_pair(args):
    """``(packed sha256, unpacked sha256)`` proven by a fresh lineage sidecar,
    or ``()`` without ``--lineage-source``."""
    if not args.lineage_source:
        return ()
    from binary_identity import inspect_pe, load_fresh_lineage
    if not args.target_pe:
        raise SystemExit("--lineage-source needs --target-pe (the unpacked artifact)")
    if load_fresh_lineage(args.lineage_source, args.target_pe) is None:
        raise SystemExit("no fresh lineage sidecar proves {} is the Steamless artifact of "
                         "{}".format(args.target_pe, args.lineage_source))
    return (inspect_pe(args.lineage_source)["sha256"].lower(),
            inspect_pe(args.target_pe)["sha256"].lower())


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--roles", help="binary_roles table (default build/name_tables/"
                    "<sha12>/binary_roles.csv when present)")
    ap.add_argument("--no-roles", action="store_true", help="vtable slots only")
    ap.add_argument("--lineage-source", help="packed original the program was imported from, "
                    "when the binary_roles table names its Steamless artifact --target-pe")
    ap.add_argument("--target-pe", help="the Steamless-unpacked artifact (with --lineage-source)")
    from ghidra_project import default_projects_dir
    ap.add_argument("--project-dir", default=str(default_projects_dir()))
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--max-heap", default="4g",
                    help="JVM max heap size (default 4g; pass e.g. 12g for Starfield/ESO)")
    ap.add_argument("--evidence-dir", help="default build/evidence/this_types")
    ap.add_argument("--decompile-samples", type=int, default=15)
    ap.add_argument("--no-verify", action="store_true",
                    help="dry run: plan only, no rolled-back application")
    ap.add_argument("--time-limit", type=float, default=20,
                    help="minutes before the run stops cleanly (rolled back, project "
                    "closed); 0 = no limit (default 20)")
    ap.add_argument("--stop-file", help="the run stops cleanly once this file exists")
    ap.add_argument("--no-split-literal-names", dest="split_literal_names",
                    action="store_false",
                    help="leave legacy literal global names C::Method alone instead of "
                    "re-homing them into namespace C (same full name)")
    ap.add_argument("--split-literal-names", dest="split_literal_names", action="store_true",
                    help=argparse.SUPPRESS)
    ap.set_defaults(split_literal_names=True)
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    deadline = Deadline(args.time_limit, args.stop_file)

    from runtime_guard import start_pyghidra
    start_pyghidra(GHIDRA_DIR, max_heap=args.max_heap)
    from ghidra.util.task import ConsoleTaskMonitor

    monitor = ConsoleTaskMonitor()
    evidence = evidence_path(args.program_path, args.evidence_dir)
    decompile_file = evidence.with_suffix(".decompile.txt")
    try:
        decisions, stats, samples = run_program(args, deadline, monitor, evidence, decompile_file)
    except StopRun as stop:
        # The program was released and the project closed on the way out.
        print("STOPPED, nothing kept: {}".format(stop))
        return 3
    return report(args, decisions, stats, samples, evidence, decompile_file)


def run_program(args, deadline, monitor, evidence, decompile_file):
    """Plan, verify (or apply) and decompile inside the project and program
    contexts; returns ``(decisions, stats, samples)`` with results attached."""
    from ghidra_project import default_projects_dir, find_program, open_program, open_user_project
    from pyghidra_result import end_outer_transaction
    import java.lang
    mode = "apply" if args.apply else "dry-run"
    run = {"results": {}, "done": collections.Counter(), "errors": [], "lost": None,
           "changed": None, "failure": None}
    with open_user_project(args.project_dir, args.project_name) as project:
        domain_file = find_program(project.getProjectData().getRootFolder(), args.program_path)
        if domain_file is None:
            raise SystemExit("{} is not in the project".format(args.program_path))
        consumer = java.lang.Object()
        program = open_program(domain_file, consumer, monitor, write=args.apply)
        try:
            sha = str(program.getExecutableSHA256() or "").lower()
            role_rows = []
            if not args.no_roles:
                equivalent = lineage_pair(args)
                table_sha = equivalent[1] if equivalent and sha == equivalent[0] else sha
                role_path = (Path(args.roles) if args.roles
                             else Path(str(ROLE_TABLE).format(table_sha[:12])))
                if role_path.exists():
                    role_rows = load_role_rows(sha, role_path, equivalent)
                elif args.roles:
                    raise SystemExit("no table at {}".format(role_path))
                print("binary_roles: {} rows from {}".format(
                    len(role_rows), role_path if role_rows else "(none)"))
            decisions, stats = plan(program, vtable_labels(program), role_rows, deadline,
                                    args.split_literal_names)
            writes = [d for d in decisions if d.action in WRITE_ACTIONS]
            print("planned {} candidates ({} to type) in {}s".format(
                len(decisions), len(writes), stats["plan_seconds"]))
            samples = pick_samples(decisions, args.decompile_samples)
            neighbours, callers = (neighbour_functions(program, samples, {d.rva for d in writes})
                                   if samples else ([], []))
            others = [r for r, _n in neighbours + callers]
            before = (decompile_set(program, [d.rva for d in samples], monitor, deadline)
                      if samples else {})
            n_before = decompile_set(program, others, monitor, deadline) if samples else {}
            after = n_after = {}
            if writes and (args.apply or not args.no_verify):
                tx = program.startTransaction("Type member this ({})".format(mode))
                commit = False
                try:
                    done, errors, results = apply(program, decisions, args.apply, deadline)
                    run.update(done=done, errors=errors, results=results)
                    for line in errors:
                        print("  FAILED " + line)
                    if samples:
                        after = decompile_set(program, [d.rva for d in samples], monitor, deadline)
                        n_after = decompile_set(program, others, monitor, deadline)
                    commit = bool(args.apply)
                except StopRun:
                    raise
                except Exception as error:  # noqa: BLE001 -- rolled back, reported, evidence kept
                    run["failure"] = str(error)
                    print("ROLLED BACK: " + run["failure"])
                finally:
                    end_outer_transaction(program, tx, commit, "type member this")
                if args.apply and commit:
                    program.save("Typed this for {} member functions".format(
                        run["done"][ACTION_THISCALL] + run["done"][ACTION_REPLACE]), monitor)
            if samples and after:
                evidence.parent.mkdir(parents=True, exist_ok=True)
                run["lost"], run["changed"] = write_decompile_evidence(
                    decompile_file, samples, before, after, neighbours, callers, n_before, n_after)
        finally:
            program.release(consumer)
    stats["run"] = run
    return decisions, stats, samples


def report(args, decisions, stats, samples, evidence, decompile_file):
    """Evidence CSV and the console summary of one run."""
    mode = "apply" if args.apply else "dry-run"
    run = stats["run"]
    results, done, failure = run["results"], run["done"], run["failure"]
    lost, changed = run["lost"], run["changed"]

    evidence.parent.mkdir(parents=True, exist_ok=True)
    with open(evidence, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["mode", "rva", "function", "class", "struct_path", "action", "reason",
                         "sources", "signature_source", "namespace", "split_literal_name",
                         "result"])
        for d in sorted(decisions, key=lambda d: (d.action, d.reason, d.rva)):
            writer.writerow([mode, "0x%X" % d.rva, d.function, d.cls, d.struct_path, d.action,
                             d.reason, d.sources, d.sig_source, d.namespace, d.split,
                             results.get(d.rva, "")])
    counts = summarize(decisions)
    print("{} {}:".format("APPLIED" if args.apply else "DRY-RUN", args.program_path))
    for key in ("rtti_vtables", "primary_vtables", "functions_in_vtables", "labels",
                "label_verdicts", "role_verdicts", "candidates", "struct_status", "structures",
                "placeholders", "struct_roots", "plan_seconds", "phase_seconds"):
        print("  {:<22} {}".format(key, stats[key]))
    for (action, reason), count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        print("  {:<14} {:<34} {}".format(action, reason, count))
    typed = [d for d in decisions if d.action in WRITE_ACTIONS]
    print("  to type: {} (re-homed literal names: {}, inherited bodies: {})".format(
        len(typed), sum(1 for d in typed if d.split),
        sum(1 for d in typed if d.sources.endswith("+inherited"))))
    if done:
        print("  {}: {}".format("applied" if args.apply else "verified (rolled back)",
                                ", ".join("{}={}".format(k, v) for k, v in sorted(done.items()))))
    if lost is not None:
        print("  decompile samples: {} (parameters lost: {}), neighbours changed: {} -> {}".format(
            len(samples), lost, changed, decompile_file))
    if failure:
        print("  FAILED, nothing kept: {}".format(failure))
    print("  evidence -> {}".format(evidence))
    return 1 if failure else 0


if __name__ == "__main__":
    sys.exit(main())
