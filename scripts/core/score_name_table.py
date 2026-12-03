#!/usr/bin/env python3
r"""Score name tables (``bgs-name-table v1``) against a reference name list.

A heuristic name source is only as good as its precision, and the games it
is meant for (Fallout 76, Starfield) have no answer key.  Where a game has
one -- Fallout New Vegas 1.4.0.525's ``refs/fnv_function_names.csv``, or an
``export_program_names.py`` export of a PDB-named program -- every table row
is judged against the reference name at the same RVA:

``exact``
    the same function, also when spelled differently: whitespace as ``_``
    (``apply_name_table.read_table``), an importer's flattened class
    (``apply_name_table.same_class``), a namespace one side leaves out or an
    anonymous namespace either side spells its own way, template arguments
    spelled another way (``binary_roles.class_key``: ``char*`` and ``char
    const *``, ``uint`` and ``unsigned int``), the whole name equal
    once every run of separator or template punctuation is one ``_``, a
    reference that nests the flattened name in a holder scope
    (``Holder::Class_Method`` for ``Class::Method``), a leaf that differs only
    in case (hand-named references recapitalise Havok's lowerCamel), or a
    role leaf in another spelling (``Class::dtor`` for ``Class::~Class`` or
    ``Class::scalar_deleting_destructor``, ``Class::ctor`` for
    ``Class::Class``: the rules of ``binary_roles``' own audit).  The rule
    that matched is kept per row, so a strict count stays one ``grep`` away.
``leaf_only``
    the same method in another class (``ExtraDataList::Add`` where the
    reference has ``BaseExtraList::Add``).
``class_only``
    the right class, another method.
``wrong``
    neither.
``unknown``
    the reference lists no function there, or only a placeholder: a
    ``FUN_``/``sub_`` leaf, a vtable slot (``Class::Func12``, ``Unk_21``:
    ``apply_name_table.SLOT_PLACEHOLDER_RE``), a deleting destructor without
    a class, an older pass's ``TESKey_vf067``/``ADDR_x``, an MSVC vftable or
    RTTI data symbol (``??_7Class@@6B@``) or an export's ``DEFAULT`` name.

A synthetic naming scheme (``console_harvest``'s ``Cmd_<command>``) is
compared by identity with ``--canon REGEX REPLACEMENT``: when a row is not
``exact``, both names are rewritten (``'^Cmd_(\w+?)(?:_Execute)?$' '\1'``)
and compared again; a better verdict is kept with its rule marked
``canon:``.

Reference rows fall into tiers by origin: the ``--truth`` origins (default
the ``XBOX_*`` PDB origins and ``COMMUNITY`` of a pipe list, ``USER_DEFINED`` and
``IMPORTED`` of an export) are ground truth; every other origin (``GUESS``,
``UNTAGGED``, ``GENERATED``, ``ANALYSIS`` ...) is reported on its own, and a
row at an RVA the reference does not list is ``absent``.  Precision is
``exact / (exact + leaf_only + class_only + wrong)``; ``lenient`` also counts
``leaf_only``.  Rows are grouped per table and evidence kind: the first word
of the evidence (``deleting_dtor``, ``alloc_ctor``, ``string`` ...) or the
first group of ``--kind-regex``.

Reference formats (detected):

* a pipe list ``0xRVA|name|...``; a ``#`` comment naming the columns
  (``0xRVA|qualified_name|origin|confidence|source_file``) says which
  column is the origin and which the confidence, without one every row is
  untagged.  A ``# ADDRESS_COORDINATE=`` other than ``RVA`` is refused.
* an ``export_program_names.py`` CSV: the origin is the symbol source,
  ``ANALYSIS_FID`` for a Function ID guess.

A table and a reference that both name their executable must name the same
one (``--reference-sha256`` binds a reference that does not).  Read-only:
the only files written are the report, one detail CSV per table and a
summary JSON under ``--out-dir``.

Usage::

    py -3.12 scripts/core/score_name_table.py \
        --reference scripts/commonlibnvse/refs/fnv_function_names.csv \
        --reference-sha256 89e7020487e80f20ddc92ea641c4433b2c6839a82f45a076e414d167d11dd0fe \
        --table build/name_tables/89e7020487e8/self_naming.csv [--merged] \
        [--out-dir build/evidence/name_scores]
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from apply_name_table import (GENERIC_DTOR_RE, LEGACY_LABEL_RE,  # noqa: E402
                              PLACEHOLDER_RE, SEPARATOR_RUN_RE, SHA256_RE,
                              SLOT_PLACEHOLDER_RE, NameTableError, merge_tables,
                              read_table, same_class)
from binary_roles import _CTOR_LEAVES, _DTOR_LEAVES, CTOR, DTOR, class_key  # noqa: E402
from export_program_names import read_export  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

OUT_DIR = REPO / "build" / "evidence" / "name_scores"
EXACT, LEAF, CLASS, WRONG, UNKNOWN = "exact", "leaf_only", "class_only", "wrong", "unknown"
VERDICTS = (EXACT, LEAF, CLASS, WRONG, UNKNOWN)
DEFAULT_TRUTH = ("XBOX_PDB", "XBOX_RETAIL_PDB", "XBOX_DEBUG_PDB", "COMMUNITY",
                 "USER_DEFINED", "IMPORTED")
TRUTH, ABSENT, UNTAGGED = "truth", "absent", "untagged"
ALL_KINDS = "*"
DETAIL_FIELDS = ["table", "kind", "rva", "name", "verdict", "rule", "tier", "ref_name",
                 "ref_origin", "ref_confidence", "evidence"]
# Tables disagree on spelling an anonymous namespace at all (binary_roles.class_key).
ANONYMOUS_RE = re.compile(
    r"^(?:`?anonymous[ _]namespace'?|_anonymous_namespace_|\?A0x[0-9A-Fa-f]{8})$")
# MSVC decorated vftable / RTTI data symbols that some programs carry on functions.
DATA_SYMBOL_RE = re.compile(r"^\?\?_[7R]")

RefName = collections.namedtuple("RefName", "name origin confidence")
Score = collections.namedtuple("Score", "rva name kind verdict rule tier ref evidence")


# ---------------------------------------------------------------------------
# Name comparison
# ---------------------------------------------------------------------------

def normalize(name):
    """Whitespace as the applier stores it (``unsigned int`` -> ``unsigned_int``)."""
    return re.sub(r"\s+", "_", (name or "").strip())


def flat(text):
    """Every run of separator or template punctuation as one ``_``."""
    return SEPARATOR_RUN_RE.sub("_", text).strip("_")


def reference_gap(name):
    """Why a reference name names no function (an ``ref_*`` rule), else None."""
    if not name:
        return "ref_empty"
    if DATA_SYMBOL_RE.match(name):
        return "ref_data_symbol"
    if LEGACY_LABEL_RE.match(name):
        return "ref_legacy_label"
    leaf = split_qualified(name)[-1]
    if PLACEHOLDER_RE.match(leaf):
        return "ref_placeholder"
    if SLOT_PLACEHOLDER_RE.match(leaf):
        return "ref_slot_placeholder"
    if GENERIC_DTOR_RE.match(leaf):
        return "ref_generic_dtor"
    return None


def role_leaf(ours, theirs, our_class):
    """Is ``theirs`` another spelling of the ``binary_roles`` leaf ``ours``?"""
    if ours == DTOR:
        # PDB-derived names call slot 0 by the class that introduced the
        # virtual destructor (``Class::~Base``), as binary_roles' audit accepts.
        return bool(_DTOR_LEAVES.match(theirs)) or theirs.startswith("~")
    if ours == CTOR:
        simple = re.sub(r"<.*", "", our_class[-1]) if our_class else None
        return bool(_CTOR_LEAVES.match(theirs)) or (
            simple is not None and re.sub(r"<.*", "", theirs) == simple)
    return False


def class_relation(ours, theirs):
    """How two class paths name one class, else None."""
    if not ours and not theirs:
        return "global"
    if not ours or not theirs:
        return None
    if ours == theirs:
        return "same"
    if same_class(theirs, ours):
        return "flattened_class"
    mine, other = flat("::".join(ours)), flat("::".join(theirs))
    if other.endswith("_" + mine):
        return "ref_extra_scope"
    if mine.endswith("_" + other):
        return "ours_extra_scope"
    # ``char*`` / ``char const *``, ``uint`` / ``unsigned int``, a dropped
    # namespace: binary_roles' spelling-independent class key.
    if class_key("::".join(theirs)) in {class_key("::".join(ours[index:]))
                                        for index in range(len(ours))}:
        return "class_key"
    return None


def _path(name):
    """``(class path, leaf)`` without anonymous-namespace scopes."""
    parts = split_qualified(name)
    return [part for part in parts[:-1] if not ANONYMOUS_RE.match(part)], parts[-1]


def compare(ours, theirs):
    """``(verdict, rule)`` of a table name against the reference name."""
    ours, theirs = normalize(ours), normalize(theirs)
    if ours == theirs:
        return EXACT, "identical"
    our_class, our_leaf = _path(ours)
    ref_class, ref_leaf = _path(theirs)
    relation = class_relation(our_class, ref_class)
    gap = reference_gap(theirs)
    # A generic deleting destructor still names its class: a role row can agree.
    if gap and not (gap == "ref_generic_dtor" and ref_class):
        if ref_class and our_class:
            gap += "_same_class" if relation else "_other_class"
        return UNKNOWN, gap
    # Hand-named references recapitalise (Havok's ``hkbClipGenerator::activate``
    # as ``Activate``); the case is reported in the rule, not held against a row.
    leaf = ("leaf" if our_leaf == ref_leaf else
            "casefold" if our_leaf.lower() == ref_leaf.lower() else
            "role" if role_leaf(our_leaf, ref_leaf, our_class) else None)
    if leaf and relation:
        if relation in ("same", "global"):
            return EXACT, "normalized" if leaf == "leaf" else leaf
        return EXACT, relation if leaf == "leaf" else "{}+{}".format(relation, leaf)
    mine = flat("::".join(our_class + [our_leaf]))
    other = flat("::".join(ref_class + [ref_leaf]))
    if mine == other:
        return EXACT, "flattened_name"
    if our_class and other.endswith("_" + mine):
        return EXACT, "ref_holder_scope"
    if leaf:
        return LEAF, ("ref_no_class" if not ref_class else
                      "other_class" if leaf == "leaf" else leaf + "_other_class")
    mine_leaf, other_leaf = flat(our_leaf), flat(ref_leaf)
    if other_leaf.endswith("_" + mine_leaf) or mine_leaf.endswith("_" + other_leaf):
        return LEAF, "leaf_flattened"
    if our_class and relation:
        return CLASS, relation
    if our_class and other_leaf.startswith(flat("::".join(our_class)) + "_"):
        return CLASS, "ref_leaf_class_prefix"
    return WRONG, "differs"


def compare_canonical(ours, theirs, canon=()):
    """``compare``, then -- when that is no ``exact`` -- again with the naming
    conventions ``canon`` (``[(regex, replacement)]``, applied in order to
    both names); the better verdict wins, its rule prefixed ``canon:``."""
    verdict, rule = compare(ours, theirs)
    if not canon or verdict in (EXACT, UNKNOWN):
        return verdict, rule
    plain = (normalize(ours), normalize(theirs))
    rewritten = []
    for name in plain:
        for pattern, replacement in canon:
            name = pattern.sub(replacement, name)
        rewritten.append(name)
    if tuple(rewritten) == plain:
        return verdict, rule
    second, second_rule = compare(*rewritten)
    if VERDICTS.index(second) < VERDICTS.index(verdict):
        return second, "canon:" + second_rule
    return verdict, rule


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

def _pipe_columns(comments):
    """``{column: index}`` from a comment such as ``0xRVA|name|origin|...``."""
    for line in comments:
        if "|" not in line:
            continue
        columns = [part.strip().lower() for part in line.lstrip("#").split("|")]
        if len(columns) >= 2 and "name" in columns[1]:
            return {name: index for index, name in enumerate(columns)}, len(columns)
    return {}, 0


def read_reference(path):
    """``(meta, {rva: RefName})`` of a pipe list or an ``export_program_names`` CSV."""
    with open(path, encoding="utf-8-sig") as handle:
        lines = handle.read().splitlines()
    body = [line for line in lines if line.strip() and not line.startswith("#")]
    if body and body[0].startswith("rva,name,source"):
        meta, rows = read_export(path)
        fid = meta.pop("fid")
        meta["format"] = "export"
        return meta, {rva: RefName(name, source + "_FID" if rva in fid else source, "")
                      for rva, (name, source, _thunk) in rows.items()}
    comments = [line for line in lines if line.startswith("#")]
    meta = {"format": "pipe"}
    for line in comments:
        key, sep, value = line[1:].strip().partition("=")
        if sep and re.match(r"^\w+$", key.strip()):
            meta[key.strip()] = value.strip()
    coordinate = meta.get("ADDRESS_COORDINATE", "RVA").upper()
    if coordinate != "RVA":
        raise NameTableError("{}: addresses are {}, not RVAs".format(path, coordinate))
    columns, width = _pipe_columns(comments)
    origin_at, confidence_at = columns.get("origin"), columns.get("confidence")
    rows = {}
    for line in body:
        parts = line.split("|")
        extra = max(0, len(parts) - width) if width else 0
        if extra:       # ``operator|`` in a name: the name takes the surplus
            parts = parts[:1] + ["|".join(parts[1:2 + extra])] + parts[2 + extra:]
        try:
            rva = int(parts[0].strip(), 16)
        except ValueError:
            raise NameTableError("{}: bad row {!r}".format(path, line)) from None

        def column(index):
            return parts[index].strip() if index is not None and index < len(parts) else ""
        if rva in rows:
            raise NameTableError("{}: RVA 0x{:X} listed twice".format(path, rva))
        rows[rva] = RefName(column(1), column(origin_at), column(confidence_at))
    return meta, rows


def evidence_kind(evidence, pattern=None):
    """The evidence word a row is grouped by (``deleting_dtor``, ``string`` ...)."""
    if pattern is not None:
        match = pattern.search(evidence or "")
        if match:
            return match.group(1) if match.groups() and match.group(1) else match.group(0)
    words = (evidence or "").split(None, 1)
    return words[0].rstrip(":;,=") if words else "-"


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def tier_of(ref, truth):
    if ref is None:
        return ABSENT
    return TRUTH if ref.origin in truth else (ref.origin or UNTAGGED)


def score_rows(rows, reference, truth=DEFAULT_TRUTH, kind_of=None, canon=()):
    """``[Score]`` for ``rows`` = ``[(rva, name, kind, evidence)]``.

    ``kind_of(evidence, name)`` groups a row (default: ``evidence_kind``);
    ``truth`` are the ground-truth origins, ``canon`` naming conventions
    (``compare_canonical``).
    """
    truth = frozenset(truth)
    kind_of = kind_of or (lambda evidence, _name: evidence_kind(evidence))
    out = []
    for rva, name, _kind, evidence in rows:
        ref = reference.get(rva)
        if ref is None:
            verdict, rule = UNKNOWN, "ref_missing"
        elif ref.origin == "DEFAULT":
            verdict, rule = UNKNOWN, "ref_default"
        else:
            verdict, rule = compare_canonical(name, ref.name, canon)
        out.append(Score(rva, name, kind_of(evidence, name), verdict, rule,
                         tier_of(ref, truth), ref, evidence))
    return out


def summarize(scores):
    """``{kind: {tier: Counter(verdict)}}`` with every kind also under ``*``."""
    out = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
    for score in scores:
        for kind in (score.kind, ALL_KINDS):
            out[kind][score.tier][score.verdict] += 1
    return out


def precision(counts):
    """``(precision, lenient, judged)``; the ratios are None when nothing is judged."""
    judged = sum(counts[v] for v in (EXACT, LEAF, CLASS, WRONG))
    if not judged:
        return None, None, 0
    return counts[EXACT] / judged, (counts[EXACT] + counts[LEAF]) / judged, judged


def rule_counts(scores, tier=TRUTH):
    """``{verdict: Counter(rule)}`` of the rows in one tier."""
    out = collections.defaultdict(collections.Counter)
    for score in scores:
        if score.tier == tier:
            out[score.verdict][score.rule] += 1
    return out


def _tier_order(tiers):
    head = [t for t in (TRUTH,) if t in tiers]
    tail = [t for t in (UNTAGGED, ABSENT) if t in tiers]
    return head + sorted(t for t in tiers if t not in head + tail) + tail


def _percent(value):
    return "-" if value is None else "{:.1%}".format(value)


def format_summary(label, summary):
    """Plain-text table of one table's ``summarize`` result."""
    lines = [label, "  {:<24} {:<14} {:>6} {:>6} {:>5} {:>6} {:>6} {:>8} {:>9} {:>8}".format(
        "kind", "tier", "rows", "exact", "leaf", "class", "wrong", "unknown", "precision",
        "lenient")]
    kinds = sorted(k for k in summary if k != ALL_KINDS)
    if len(kinds) > 1:
        kinds.append(ALL_KINDS)
    for kind in kinds:
        for tier in _tier_order(summary[kind]):
            counts = summary[kind][tier]
            exact, lenient, _judged = precision(counts)
            lines.append("  {:<24} {:<14} {:>6} {:>6} {:>5} {:>6} {:>6} {:>8} {:>9} {:>8}".format(
                kind[:24], tier[:14], sum(counts.values()), counts[EXACT], counts[LEAF],
                counts[CLASS], counts[WRONG], counts[UNKNOWN], _percent(exact),
                _percent(lenient)))
    return "\n".join(lines)


def summary_json(summary):
    out = {}
    for kind, tiers in summary.items():
        out[kind] = {}
        for tier, counts in tiers.items():
            exact, lenient, judged = precision(counts)
            out[kind][tier] = dict({v: counts[v] for v in VERDICTS}, judged=judged,
                                   precision=exact, lenient=lenient)
    return out


def write_detail(path, label, scores):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(DETAIL_FIELDS)
        for s in sorted(scores, key=lambda s: (VERDICTS.index(s.verdict), s.kind, s.rva)):
            ref = s.ref or RefName("", "", "")
            writer.writerow([label, s.kind, "0x{:08X}".format(s.rva), s.name, s.verdict, s.rule,
                             s.tier, ref.name, ref.origin, ref.confidence, s.evidence])


def _bound_sha(meta, override=None):
    sha = (override or meta.get("exe_sha256") or "").lower()
    if sha and not SHA256_RE.match(sha):
        raise NameTableError("not a SHA-256: {!r}".format(sha))
    return sha


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reference", required=True,
                    help="reference names: pipe list or export_program_names.py CSV")
    ap.add_argument("--reference-sha256",
                    help="executable the reference describes, when the file does not say")
    ap.add_argument("--table", action="append", required=True,
                    help="name table CSV (repeatable)")
    ap.add_argument("--truth", action="append",
                    help="ground-truth origin (repeatable; default: {})".format(
                        ", ".join(DEFAULT_TRUTH)))
    ap.add_argument("--kinds", choices=("func", "label", "all"), default="func",
                    help="table rows to score (default %(default)s)")
    ap.add_argument("--kind-regex", help="group rows by group 1 of this evidence regex")
    ap.add_argument("--canon", nargs=2, action="append", metavar=("REGEX", "REPLACEMENT"),
                    help="naming convention applied to both names before a second comparison "
                         "(repeatable), e.g. '^Cmd_(\\w+?)(?:_Execute)?$' '\\1'")
    ap.add_argument("--merged", action="store_true",
                    help="also score the tables merged as apply_name_table merges them")
    ap.add_argument("--out-dir", default=str(OUT_DIR))
    ap.add_argument("--examples", type=int, default=10,
                    help="wrong ground-truth rows printed per table (default %(default)s)")
    args = ap.parse_args(argv)

    ref_meta, reference = read_reference(args.reference)
    ref_sha = _bound_sha(ref_meta, args.reference_sha256)
    truth = tuple(args.truth or DEFAULT_TRUTH)
    pattern = re.compile(args.kind_regex) if args.kind_regex else None
    canon = [(re.compile(regex), replacement) for regex, replacement in args.canon or ()]
    tables = []
    for path in args.table:
        meta, rows = read_table(path)
        if ref_sha and meta["exe_sha256"] != ref_sha:
            raise SystemExit("{} names exe {}, the reference {}".format(
                path, meta["exe_sha256"][:12], ref_sha[:12]))
        tables.append((path, meta, rows))
    shas = {meta["exe_sha256"] for _p, meta, _r in tables}
    if len(shas) != 1:
        raise SystemExit("tables name different executables: {}".format(
            sorted(sha[:12] for sha in shas)))
    sha = shas.pop()
    wanted = ("func", "label") if args.kinds == "all" else (args.kinds,)
    origins = collections.Counter(ref.origin or UNTAGGED for ref in reference.values())
    print("reference {}: {} rows ({}){}".format(
        args.reference, len(reference), ", ".join(
            "{} {}".format(n, o) for o, n in origins.most_common()),
        "" if ref_sha else "; NOT bound to an executable"))
    print("ground truth: {}".format(", ".join(truth)))

    jobs = [(Path(path).stem, meta.get("source", "?"), rows) for path, meta, rows in tables]
    if args.merged:
        _shas, entries, refused = merge_tables([(meta, rows) for _p, meta, rows in tables])
        jobs.append(("merged", "+".join(sorted({m.get("source", "?") for _p, m, _r in tables})),
                     [(rva, name, kind, sources) for rva, name, kind, sources, _e in entries]))
    out_dir = Path(args.out_dir)
    report = {"reference": str(args.reference), "reference_sha256": ref_sha, "exe_sha256": sha,
              "truth": list(truth), "reference_origins": dict(origins), "tables": {}}
    for stem, source, rows in jobs:
        scored = [row for row in rows if row[2] in wanted]
        if stem == "merged":
            scores = score_rows(scored, reference, truth, lambda sources, _name: sources, canon)
        else:
            scores = score_rows(scored, reference, truth,
                                lambda evidence, _name: evidence_kind(evidence, pattern), canon)
        summary = summarize(scores)
        detail = out_dir / "{}.{}.score.csv".format(sha[:12], stem)
        write_detail(detail, stem, scores)
        label = "{} (source {}, {} of {} rows scored):".format(stem, source, len(scored), len(rows))
        print()
        print(format_summary(label, summary))
        rules = rule_counts(scores)
        for verdict in VERDICTS:
            if rules[verdict]:
                print("    {:<10} {}".format(verdict, ", ".join(
                    "{} {}".format(n, r) for r, n in rules[verdict].most_common())))
        wrong = [s for s in scores if s.tier == TRUTH and s.verdict == WRONG]
        for s in wrong[:args.examples]:
            print("    wrong 0x{:X} {} <> {} [{}]".format(s.rva, s.name, s.ref.name, s.ref.origin))
        print("    -> {}".format(detail))
        report["tables"][stem] = {"source": source, "rows": len(rows), "scored": len(scored),
                                  "summary": summary_json(summary),
                                  "truth_rules": {v: dict(c) for v, c in rules.items()},
                                  "detail_csv": str(detail)}
    summary_path = out_dir / "{}.summary.json".format(sha[:12])
    with open(summary_path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, indent=1, sort_keys=True)
        handle.write("\n")
    print("\nsummary -> {}".format(summary_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
