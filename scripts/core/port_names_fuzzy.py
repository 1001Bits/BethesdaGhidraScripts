#!/usr/bin/env python3
r"""Port function names between different games by codegen-independent features.

``port_names_by_body.py`` needs byte-identical bodies, so it finds little
between games built by different compilers (Fallout 4 -> Fallout 76 ->
Starfield).  This matcher reads two ``export_function_features.py`` exports
and pairs functions on what the compiler does not decide: the string
literals, RTTI classes, imports and constants they reference, and the call
graph.  Precision comes first; every refusal is counted by reason.

Tokens (per function): ``s:`` string literal, ``p:`` source-file name of a
``__FILE__`` path, ``v:`` RTTI class of a referenced vtable, ``t:`` RTTI
TypeDescriptor (``dynamic_cast``), ``i:`` import, ``c:`` distinctive constant.

Anchors (round 1):

* a token referenced by exactly one function on each side claims that pair,
  weighted: a string of 8+ letters/digits or a vtable class 2, a shorter
  string (4+), a TypeDescriptor, a file name, an import or a constant 1;
  ``tokenset``: a whole token set (2+ tokens, one a string, file or vtable)
  that is unique on both sides claims with weight 2;
* every claim of a function must name the same partner, in both directions:
  a function whose claims disagree is refused outright (``anchor-conflict``)
  and never matched by any rule;
* ``--seed`` pairs (exact body matches) are matched first and win over any
  claim; claims that agree or disagree with them are counted.

Propagation (later rounds), from every matched pair ``(p, q)``:

* ``callee``: the ordered callee (and taken-address) lists of ``p`` and ``q``
  are aligned on their already matched entries; a gap holding exactly one
  unmatched function on each side proposes that pair;
* ``caller``: when exactly one caller of ``p`` and of ``q`` is unmatched
  (fan-in at most ``--max-fanout``), they are proposed;
* in both, unmatched neighbours whose token sets are equal, non-empty and
  unique among those neighbours on each side are proposed.

Every candidate passes the same gates: not refused by an anchor conflict, no
anchor of either function names another partner, bodies at least
``--min-body-bytes`` (anchors exempt) and within ``--max-size-ratio`` of each
other (``--graph-size-ratio`` when they share no token, so rest on the call
graph alone), string/RTTI/file/import tokens agreeing on at least
``--min-agreement`` of their union, matched neighbours agreeing at least as
often as they disagree, and support >= 2 (anchor weight + agreeing matched
neighbours + 1 for a gap bounded by a matched call + 1 for a shared token).
A candidate is accepted only when it is the one viable candidate of its
source and of its target in that round.  After the last round every pair is
re-checked against the final matching; a pair whose matched neighbours now
disagree more than agree is barred and the matching is redone (up to
``--max-passes`` times).

Names are ported under ``port_names_by_body.port``'s rules (a real, unique,
non-FID source name), and not when the target already carries the name on
another function.  Seed pairs are not ported again (their table exists).

Output (``bgs-name-table v1``), evidence ``<kind> score=... src=0x...``::

    build/name_tables/<target sha256[:12]>/fuzzy_port_<source sha256[:12]>.csv

``score`` is the share of the pair's comparable evidence that agrees: shared
tokens plus agreeing matched neighbours over all tokens plus all matched
neighbours.  A review CSV of every pair goes to ``build/evidence/fuzzy_port/``.
The offline precision report compares each ported name with the target's
current real name (``--truth-sources IMPORTED`` keeps PDB names only);
``--check`` compares the pairs with exact pairs that were NOT used as seeds.

Usage::

    py -3.12 scripts/core/port_names_fuzzy.py \
        --source build/program_features/ng.features.jsonl.gz \
        --target build/program_features/f76.features.jsonl.gz \
        [--seed build/name_tables/6953979d12e6/body_port_6c54e6152b69.csv]
"""
from __future__ import annotations

import argparse
import bisect
import collections
import csv
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import port_names_by_body as pb  # noqa: E402
from apply_name_table import NameTableError, evidence_path, read_table  # noqa: E402
from export_function_features import FeatureFileError, read_features  # noqa: E402
from symbol_normalize import clean_ported_symbol_name  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

TABLE_DIR = REPO / "build" / "name_tables"
REVIEW_DIR = REPO / "build" / "evidence" / "fuzzy_port"
SEED = "seed"
ANCHOR_KINDS = ("string", "rtti", "path", "import", "const", "tokenset")
GRAPH_KINDS = ("callee", "caller")
KINDS = ANCHOR_KINDS + GRAPH_KINDS
FAMILY = {"s": "string", "p": "path", "v": "rtti", "t": "rtti", "i": "import", "c": "const"}
MIN_ALNUM = 4
STRONG_ALNUM = 8
MIN_AGREEMENT = 0.3
MAX_SIZE_RATIO = 4.0
GRAPH_SIZE_RATIO = 2.0
SIZE_FLOOR = 16
MIN_CONST = 0x10000
MAX_FANOUT = 64
MAX_PASSES = 3
PATH_RE = re.compile(r'^(?:[A-Za-z]:)?[\\/]?(?:[^\\/:*?"<>|\r\n]+[\\/])+'
                     r'([^\\/:*?"<>|\r\n]+\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inl))$', re.IGNORECASE)
SRC_RE = re.compile(r"(?:^|[\s;])src=0x([0-9A-Fa-f]+)\b")
FROM_EXE_RE = re.compile(r"\bfrom exe ([0-9a-f]{64})\b")
VERDICTS = ("same", "same-leaf", "differs", "target-placeholder", "target-fid-guess",
            "target-other-source", "target-no-function")


class SeedError(ValueError):
    """A seed or check file that is malformed or bound to other executables."""


@dataclass(frozen=True)
class Options:
    kinds: frozenset = field(default_factory=lambda: frozenset(KINDS))
    min_alnum: int = MIN_ALNUM
    strong_alnum: int = STRONG_ALNUM
    min_agreement: float = MIN_AGREEMENT
    max_size_ratio: float = MAX_SIZE_RATIO
    graph_size_ratio: float = GRAPH_SIZE_RATIO
    min_body_bytes: int = pb.MIN_BODY_BYTES
    min_const: int = MIN_CONST
    max_fanout: int = MAX_FANOUT
    max_passes: int = MAX_PASSES


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------

def distinctive_constant(value, minimum=MIN_CONST):
    """True for a constant specific enough to identify code: no masks, powers
    of two, round numbers, ``1.0f``-style floats or small negatives."""
    if value < minimum or value >= 0xFFFFFFFF00000000 or 0xFFFF0000 <= value <= 0xFFFFFFFF:
        return False
    if value & (value - 1) == 0 or value & (value + 1) == 0:
        return False
    return value & 0xFFFF != 0 and value % 100 != 0


def path_token(text):
    """``p:<file name>`` for a ``__FILE__``-style source path, else None."""
    match = PATH_RE.match(text)
    return "p:" + match.group(1).lower() if match else None


def tokens_of(record, minimum_const=MIN_CONST):
    tokens = set()
    for text in record["strings"]:
        tokens.add(path_token(text) or "s:" + text)
    tokens.update("v:" + name for name in record["vtables"])
    tokens.update("t:" + name for name in record["types"])
    tokens.update("i:" + name for name in record["imports"])
    tokens.update("c:{:x}".format(value) for value in record["consts"]
                  if distinctive_constant(value, minimum_const))
    return frozenset(tokens)


def token_weight(token, options):
    """Anchor weight of a token unique on both sides (0: never an anchor)."""
    if token[0] == "s":
        alnum = sum(ch.isalnum() for ch in token[2:])
        return 2 if alnum >= options.strong_alnum else 1 if alnum >= options.min_alnum else 0
    return {"v": 2, "t": 1, "p": 1, "i": 1, "c": 1}[token[0]]


def _gate_tokens(tokens):
    return {token for token in tokens if token[0] != "c"}


def _increasing(points):
    """Longest subsequence of ``(i, j)`` points (sorted by i) with j increasing."""
    tails, tail_at, parent = [], [], [None] * len(points)
    for k, (_i, j) in enumerate(points):
        pos = bisect.bisect_left(tails, j)
        if pos == len(tails):
            tails.append(j)
            tail_at.append(k)
        else:
            tails[pos] = j
            tail_at[pos] = k
        parent[k] = tail_at[pos - 1] if pos else None
    out, k = [], tail_at[-1] if tail_at else None
    while k is not None:
        out.append(points[k])
        k = parent[k]
    return out[::-1]


class Side:
    """One export: names, tokens and the call graph over matchable functions.

    Thunks and one-instruction jump stubs (incremental-link thunks) are not
    matchable; calls through them count as calls to their final target.
    """

    def __init__(self, header, records, options=None):
        options = options or Options()
        self.sha = header["exe_sha256"]
        self.header = header
        self.names = {rva: (r["name"], r["source"], bool(r["thunk"])) for rva, r in records.items()}
        self.fid = frozenset(rva for rva, r in records.items() if r.get("fid"))
        self.size = {rva: int(r["size"]) for rva, r in records.items()}
        self.alias = {}
        for rva, r in records.items():
            if r["thunk"]:
                self.alias[rva] = r["calls"][0] if r["calls"] else None
            elif r["insns"] <= 1 and len(r["calls"]) == 1 and not any(
                    r[f] for f in ("fnrefs", "strings", "vtables", "types", "imports", "consts")):
                self.alias[rva] = r["calls"][0]
        self.eligible = frozenset(rva for rva in records if rva not in self.alias)
        self.tokens = {rva: tokens_of(records[rva], options.min_const) for rva in self.eligible}
        self.calls = {rva: self._resolved(records[rva]["calls"], rva) for rva in self.eligible}
        self.fnrefs = {rva: self._resolved(records[rva]["fnrefs"], rva) for rva in self.eligible}
        callers, referrers = collections.defaultdict(set), collections.defaultdict(set)
        for rva in self.eligible:
            for callee in self.calls[rva]:
                callers[callee].add(rva)
            for taken in self.fnrefs[rva]:
                referrers[taken].add(rva)
        self.callers = {rva: frozenset(callers[rva]) for rva in self.eligible}
        self.referrers = {rva: frozenset(referrers[rva]) for rva in self.eligible}
        self.neighbors = {rva: frozenset(self.calls[rva]) | frozenset(self.fnrefs[rva])
                          | self.callers[rva] | self.referrers[rva] for rva in self.eligible}

    def resolve(self, rva):
        """The function a call to ``rva`` reaches through thunks/stubs (None: an import)."""
        seen = set()
        while rva in self.alias:
            if rva in seen:
                return None
            seen.add(rva)
            rva = self.alias[rva]
            if rva is None:
                return None
        return rva

    def _resolved(self, targets, own):
        out = (self.resolve(rva) for rva in targets)
        return tuple(dict.fromkeys(rva for rva in out if rva is not None and rva != own
                                   and rva in self.eligible))

    def unique_owners(self):
        """``{token: rva}`` for tokens referenced by exactly one function."""
        count, owner = collections.Counter(), {}
        for rva in self.eligible:
            for token in self.tokens[rva]:
                count[token] += 1
                owner[token] = rva
        return {token: owner[token] for token, n in count.items() if n == 1}

    def unique_sets(self):
        """``{token set: rva}`` for rich token sets held by exactly one function."""
        count, owner = collections.Counter(), {}
        for rva in self.eligible:
            tokens = self.tokens[rva]
            if len(tokens) >= 2 and any(token[0] in "spv" for token in tokens):
                count[tokens] += 1
                owner[tokens] = rva
        return {tokens: owner[tokens] for tokens, n in count.items() if n == 1}


Evidence = collections.namedtuple(
    "Evidence", "kind detail score shared union agree disagree size_ratio round")


class FuzzyMatcher:
    """Anchors, gated call-graph propagation and verification (module docstring)."""

    def __init__(self, source, target, seeds=(), options=None):
        self.src, self.dst = source, target
        self.options = options or Options()
        self.stats = collections.Counter()
        self.seeds = self._clean_seeds(seeds)
        self.seed_rev = {t: s for s, t in self.seeds.items()}
        self._static = {}
        self._anchor_claims()
        self.blacklist = frozenset()
        self.pair, self.rev, self.info, self.last_refusal = {}, {}, {}, {}

    # -- inputs -------------------------------------------------------------

    def _clean_seeds(self, seeds):
        by_s, by_t = collections.defaultdict(set), collections.defaultdict(set)
        for s, t in seeds:
            if s not in self.src.eligible or t not in self.dst.eligible:
                self.stats["seed-not-matchable"] += 1
                continue
            by_s[s].add(t)
            by_t[t].add(s)
        clean = {}
        for s, targets in sorted(by_s.items()):
            t = min(targets)
            if len(targets) > 1 or len(by_t[t]) > 1:
                self.stats["seed-conflict"] += 1
                continue
            clean[s] = t
        self.stats["seeds"] = len(clean)
        return clean

    def _anchor_claims(self):
        options = self.options
        claims = collections.defaultdict(lambda: collections.defaultdict(list))
        target_owner = self.dst.unique_owners()
        for token, s in self.src.unique_owners().items():
            t = target_owner.get(token)
            family = FAMILY[token[0]]
            if t is None or family not in options.kinds:
                continue
            weight = token_weight(token, options)
            if weight:
                claims[s][t].append((family, weight))
        if "tokenset" in options.kinds:
            target_sets = self.dst.unique_sets()
            for tokens, s in self.src.unique_sets().items():
                t = target_sets.get(tokens)
                if t is not None:
                    claims[s][t].append(("tokenset", 2))
        by_target = collections.defaultdict(set)
        for s, targets in claims.items():
            for t in targets:
                by_target[t].add(s)
        self.poisoned_src = frozenset(s for s, targets in claims.items() if len(targets) > 1)
        self.poisoned_dst = frozenset(t for t, sources in by_target.items() if len(sources) > 1)
        self.stats["anchor-conflict-source"] = len(self.poisoned_src)
        self.stats["anchor-conflict-target"] = len(self.poisoned_dst)
        self.anchors = {}
        for s, targets in sorted(claims.items()):
            if s in self.poisoned_src:
                continue
            (t, hits), = targets.items()
            if t in self.poisoned_dst:
                continue
            if s in self.seeds or t in self.seed_rev:
                agrees = self.seeds.get(s) == t
                self.stats["anchor-agrees-with-seed" if agrees else
                           "anchor-contradicts-seed"] += 1
                continue
            families = collections.Counter(family for family, _w in hits)
            kind = next(k for k in ANCHOR_KINDS if k in families)
            detail = "+".join("{}:{}".format(k, families[k]) for k in ANCHOR_KINDS if k in families)
            self.anchors[s] = (t, kind, detail, sum(w for _f, w in hits))
        self.anchor_rev = {t: s for s, (t, _k, _d, _p) in self.anchors.items()}

    # -- gates --------------------------------------------------------------

    def _static_gate(self, s, t):
        """Reason a pair can never match, independent of the matching, or None."""
        key = (s, t)
        if key not in self._static:
            self._static[key] = self._static_reason(s, t)
        return self._static[key]

    def _static_reason(self, s, t):
        options = self.options
        if s in self.poisoned_src or t in self.poisoned_dst:
            return "anchor-conflict"
        anchored = self.anchors.get(s, (None,))[0] == t
        if not anchored and (s in self.anchors or t in self.anchor_rev):
            return "contradicts-anchor"
        small, large = sorted((self.src.size[s], self.dst.size[t]))
        if not anchored and small < options.min_body_bytes:
            return "too-small"
        # A pair that shares no token rests on the call graph alone, where an
        # inlined call shifts a callee into the gap: hold its sizes closer.
        shares = anchored or bool(self.src.tokens[s] & self.dst.tokens[t])
        ratio = options.max_size_ratio if shares else min(options.max_size_ratio,
                                                          options.graph_size_ratio)
        if max(large, SIZE_FLOOR) > ratio * max(small, SIZE_FLOOR):
            return "size-mismatch"
        a, b = _gate_tokens(self.src.tokens[s]), _gate_tokens(self.dst.tokens[t])
        union = len(a | b)
        if union >= 2 and len(a & b) < options.min_agreement * union:
            return "features-disagree"
        return None

    def agreement(self, s, t):
        """``(agree, disagree)`` of the matched neighbours of a candidate pair."""
        ns, nt = self.src.neighbors[s], self.dst.neighbors[t]
        agree = disagree = 0
        for a in ns:
            b = self.pair.get(a)
            if b is not None:
                if b in nt:
                    agree += 1
                else:
                    disagree += 1
        for b in nt:
            a = self.rev.get(b)
            if a is not None and a not in ns:
                disagree += 1
        return agree, disagree

    def _evaluate(self, s, t, position):
        if (s, t) in self.blacklist:
            return "verify-dropped"
        reason = self._static_gate(s, t)
        if reason:
            return reason
        agree, disagree = self.agreement(s, t)
        if disagree > agree:
            return "callgraph-disagrees"
        anchor = self.anchors.get(s)
        points = anchor[3] if anchor is not None and anchor[0] == t else 0
        shared = bool(self.src.tokens[s] & self.dst.tokens[t])
        support = points + agree + (1 if position else 0) + (1 if shared and not points else 0)
        return "weak-support" if support < 2 else None

    # -- propagation --------------------------------------------------------

    def _gaps(self, left, right):
        at = {b: j for j, b in enumerate(right)}
        anchors = _increasing([(i, at[self.pair[a]]) for i, a in enumerate(left)
                               if a in self.pair and self.pair[a] in at])
        bounds = [(-1, -1)] + anchors + [(len(left), len(right))]
        out = []
        for (i0, j0), (i1, j1) in zip(bounds, bounds[1:]):
            a = [x for x in left[i0 + 1:i1] if x not in self.pair]
            b = [y for y in right[j0 + 1:j1] if y not in self.rev]
            if len(a) == 1 and len(b) == 1:
                out.append((a[0], b[0], i0 >= 0 or i1 < len(left)))
        return out

    def _feature_pairs(self, left, right):
        def groups(side, items):
            grouped = collections.defaultdict(list)
            for rva in items:
                if side.tokens[rva]:
                    grouped[side.tokens[rva]].append(rva)
            return grouped
        gl, gr = groups(self.src, left), groups(self.dst, right)
        return [(rvas[0], gr[tokens][0]) for tokens, rvas in gl.items()
                if len(rvas) == 1 and len(gr.get(tokens, ())) == 1]

    def _proposals_from(self, p):
        q = self.pair[p]
        src, dst, options = self.src, self.dst, self.options
        out = []
        if "callee" in options.kinds:
            for via, left, right in (("call", src.calls[p], dst.calls[q]),
                                     ("fnref", src.fnrefs[p], dst.fnrefs[q])):
                out.extend((a, b, "callee", "gap-" + via, bounded)
                           for a, b, bounded in self._gaps(left, right))
            left = [x for x in dict.fromkeys(src.calls[p] + src.fnrefs[p]) if x not in self.pair]
            right = [y for y in dict.fromkeys(dst.calls[q] + dst.fnrefs[q]) if y not in self.rev]
            out.extend((a, b, "callee", "feature", False)
                       for a, b in self._feature_pairs(left, right))
        if "caller" in options.kinds and max(
                len(src.callers[p]) + len(src.referrers[p]),
                len(dst.callers[q]) + len(dst.referrers[q])) <= options.max_fanout:
            # Fan-in is checked before the union: a popular parent goes dirty
            # every time one of its callers is matched.
            left = sorted(x for x in src.callers[p] | src.referrers[p] if x not in self.pair)
            right = sorted(y for y in dst.callers[q] | dst.referrers[q] if y not in self.rev)
            if len(left) == 1 and len(right) == 1:
                out.append((left[0], right[0], "caller", "sole", False))
            else:
                out.extend((a, b, "caller", "feature", False)
                           for a, b in self._feature_pairs(left, right))
        return out

    # -- matching -----------------------------------------------------------

    def _accept(self, s, t, kind, detail, round_no):
        self.pair[s] = t
        self.rev[t] = s
        self.info[s] = (kind, detail, round_no)

    def _match(self, blacklist):
        self.blacklist = blacklist
        self.pair, self.rev, self.info, self.last_refusal = {}, {}, {}, {}
        for s, t in sorted(self.seeds.items()):
            self._accept(s, t, SEED, "", 0)
        parent_props, dirty, round_no = {}, set(self.pair), 0
        while True:
            round_no += 1
            for p in dirty:
                parent_props[p] = self._proposals_from(p)
            dirty = set()
            candidates = collections.defaultdict(dict)
            for s, (t, kind, detail, _points) in self.anchors.items():
                if s not in self.pair and t not in self.rev:
                    candidates[s][t] = [kind, {detail}, False]
            for p in sorted(parent_props):
                for s, t, kind, method, position in parent_props[p]:
                    if s in self.pair or t in self.rev:
                        continue
                    entry = candidates[s].get(t)
                    if entry is None:
                        candidates[s][t] = [kind, {method}, position]
                        continue
                    if entry[0] == "caller" and kind == "callee":
                        entry[0] = kind
                    if entry[0] in GRAPH_KINDS:
                        entry[1].add(method)
                    entry[2] = entry[2] or position
            viable, by_target = collections.defaultdict(list), collections.defaultdict(list)
            for s in sorted(candidates):
                for t in sorted(candidates[s]):
                    reason = self._evaluate(s, t, candidates[s][t][2])
                    if reason:
                        self.last_refusal[s, t] = reason
                    else:
                        viable[s].append(t)
                        by_target[t].append(s)
            accepted = []
            for s, targets in sorted(viable.items()):
                if len(targets) > 1:
                    for t in targets:
                        self.last_refusal[s, t] = "ambiguous-source"
                elif len(by_target[targets[0]]) > 1:
                    self.last_refusal[s, targets[0]] = "ambiguous-target"
                else:
                    accepted.append((s, targets[0]))
            if not accepted:
                break
            for s, t in accepted:
                kind, details, _position = candidates[s][t]
                self._accept(s, t, kind, "+".join(sorted(details)), round_no)
            for s, t in accepted:
                dirty.add(s)
                dirty.update(x for x in self.src.neighbors[s] if x in self.pair)
                dirty.update(self.rev[y] for y in self.dst.neighbors[t] if y in self.rev)
        return round_no

    def run(self):
        """Match, verify against the final call graph, redo without bad pairs."""
        blacklist = set()
        for attempt in range(self.options.max_passes + 1):
            rounds = self._match(frozenset(blacklist))
            bad = []
            for s, t in sorted(self.pair.items()):
                if self.info[s][0] != SEED:
                    agree, disagree = self.agreement(s, t)
                    if disagree > agree:
                        bad.append((s, t))
            self.stats["passes"] = attempt + 1
            self.stats["rounds"] = rounds
            if not bad:
                break
            self.stats["verify-dropped"] += len(bad)
            if attempt == self.options.max_passes:
                for s, t in bad:
                    del self.pair[s], self.rev[t], self.info[s]
                    self.last_refusal[s, t] = "verify-dropped"
                break
            blacklist.update(bad)
        accepted = collections.Counter(kind for kind, _d, _r in self.info.values())
        refused = collections.Counter(reason for (s, t), reason in self.last_refusal.items()
                                      if self.pair.get(s) != t)
        return accepted, refused

    def evidence(self, s):
        t = self.pair[s]
        kind, detail, round_no = self.info[s]
        a, b = self.src.tokens[s], self.dst.tokens[t]
        shared, union = len(a & b), len(a | b)
        agree, disagree = self.agreement(s, t)
        total = union + agree + disagree
        small, large = sorted((max(self.src.size[s], SIZE_FLOOR),
                               max(self.dst.size[t], SIZE_FLOOR)))
        return Evidence(kind, detail, (shared + agree) / total if total else 0.0, shared, union,
                        agree, disagree, small / large, round_no)


# ---------------------------------------------------------------------------
# Porting and reports
# ---------------------------------------------------------------------------

def port_rows(matcher):
    """Ported ``(target_rva, name, source_rva)`` rows and their refusal counts.

    ``port_names_by_body.port`` decides which source names may travel; a
    name the target already carries on another function is refused too.
    """
    pairs = {s: (t, matcher.info[s][0]) for s, t in matcher.pair.items()
             if matcher.info[s][0] != SEED}
    rows, stats, _precision = pb.port(pairs, matcher.src.names, None, matcher.src.fid)
    taken = collections.defaultdict(set)
    for rva, (raw_name, source, thunk) in matcher.dst.names.items():
        name = clean_ported_symbol_name(raw_name)
        if not thunk and source != "DEFAULT" and name and pb.portable_name(name):
            taken[name].add(rva)
    back = {t: s for s, (t, _kind) in pairs.items()}
    kept = []
    for dst, name, _evidence in rows:
        if taken.get(name, set()) - {dst}:
            stats["target-name-elsewhere"] += 1
            continue
        kept.append((dst, name, back[dst]))
    stats["rows"] = len(kept)
    return kept, stats


def judge(target, rva, name, truth_sources=None):
    """Verdict of a ported name against the target's current one."""
    current = target.names.get(rva)
    if current is None:
        return "target-no-function"
    current_name, source, _thunk = current
    if source == "DEFAULT" or not pb.portable_name(current_name):
        return "target-placeholder"
    if rva in target.fid:
        return "target-fid-guess"
    if truth_sources and source not in truth_sources:
        return "target-other-source"
    if pb.names_equivalent(current_name, name):
        return "same"
    if split_qualified(current_name)[-1] == split_qualified(name)[-1]:
        return "same-leaf"
    return "differs"


def precision(matcher, rows, truth_sources=None):
    """``{(kind, verdict): count}`` over the ported rows."""
    counts = collections.Counter()
    for dst, name, src in rows:
        counts[matcher.info[src][0], judge(matcher.dst, dst, name, truth_sources)] += 1
    return counts


def gate_kinds_by_precision(rows, matcher, report, min_precision, min_samples=10):
    """Drop rows from any kind whose lenient precision ``(same + same-leaf) / named``
    on at least ``min_samples`` already-named target functions is below
    ``min_precision``.

    Returns ``(kept_rows, gated_kinds)`` where ``gated_kinds`` maps
    ``{kind: (precision_float, named_count, dropped_rows)}``.
    """
    if not min_precision or min_precision <= 0.0:
        return list(rows), {}
    bad_kinds = {}
    for kind in KINDS:
        same = report[kind, "same"]
        same_leaf = report[kind, "same-leaf"]
        differs = report[kind, "differs"]
        named = same + same_leaf + differs
        if named < min_samples:
            continue
        score = (same + same_leaf) / float(named)
        if score < min_precision:
            bad_kinds[kind] = (score, named, 0)
    if not bad_kinds:
        return list(rows), {}
    kept = []
    dropped = collections.Counter()
    for row in rows:
        kind = matcher.info[row[2]][0]
        if kind in bad_kinds:
            dropped[kind] += 1
        else:
            kept.append(row)
    gated = {k: (score, named, dropped[k])
             for k, (score, named, _) in bad_kinds.items()}
    return kept, gated


def check_pairs(matcher, check):
    """``{(kind, agree|conflict): count}``: fuzzy pairs against held-out exact pairs."""
    reverse = {t: s for s, t in check.items()}
    counts = collections.Counter()
    for s, t in matcher.pair.items():
        kind = matcher.info[s][0]
        if kind == SEED:
            continue
        if s in check:
            counts[kind, "agree" if check[s] == t else "conflict"] += 1
        elif t in reverse:
            counts[kind, "conflict"] += 1
    return counts


def read_seed_pairs(path, source_sha, target_sha):
    """``[(source_rva, target_rva)]`` from a ``bgs-function-pairs v1`` file or a
    name table whose evidence carries ``src=0x...`` (``body_port_*.csv``),
    refused unless it binds exactly these two executables."""
    with open(path, encoding="utf-8-sig") as handle:
        first = handle.readline().strip()
    try:
        if first == pb.PAIRS_MAGIC:
            meta, rows = pb.read_pairs(path)
            src_sha, dst_sha = meta["source_exe_sha256"], meta["target_exe_sha256"]
            pairs = [(s, t) for s, t, _how in rows]
        else:
            meta, rows = read_table(path)
            dst_sha = meta["exe_sha256"]
            src_sha = meta.get("source_exe_sha256", "").lower()
            if not src_sha:
                match = FROM_EXE_RE.search(meta.get("generator", ""))
                src_sha = match.group(1) if match else ""
            pairs = []
            for rva, _name, kind, evidence in rows:
                match = SRC_RE.search(evidence)
                if kind == "func" and match:
                    pairs.append((int(match.group(1), 16), rva))
    except (NameTableError, ValueError, KeyError) as error:
        raise SeedError(str(error)) from error
    if src_sha != source_sha or dst_sha != target_sha:
        raise SeedError("{} pairs exe {} -> {}, not {} -> {}".format(
            path, src_sha[:12] or "(unbound)", dst_sha[:12], source_sha[:12], target_sha[:12]))
    return pairs


def write_table(path, target_sha, source_sha, rows):
    """``rows``: ``(target_rva, name, evidence)``."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write("{}\n# exe_sha256={}\n# source=fuzzy_port_{}\n# source_exe_sha256={}\n"
                     "# generator=port_names_fuzzy.py anchor and call-graph matching "
                     "from exe {}\n".format(pb.MAGIC, target_sha, source_sha[:12], source_sha,
                                            source_sha))
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["rva", "name", "kind", "evidence"])
        for rva, name, evidence in sorted(rows):
            writer.writerow(["0x{:08X}".format(rva), name, "func", evidence])


def format_evidence(evidence, src):
    detail = ("anchors=" if evidence.kind in ANCHOR_KINDS else "via=") + evidence.detail
    return "{} score={:.2f} {} tokens={}/{} calls={}/{} size={:.2f} src=0x{:X}".format(
        evidence.kind, evidence.score, detail, evidence.shared, evidence.union, evidence.agree,
        evidence.agree + evidence.disagree, evidence.size_ratio, src)


def write_review(path, matcher, ported, truth_sources, check):
    path.parent.mkdir(parents=True, exist_ok=True)
    held_targets = set(check.values())
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["kind", "detail", "score", "tokens", "calls", "size", "round",
                         "source_rva", "target_rva", "source_name", "target_name", "ported",
                         "verdict", "check"])
        for s, t in sorted(matcher.pair.items()):
            ev = matcher.evidence(s)
            if ev.kind == SEED:
                continue
            name = matcher.src.names[s][0]
            verdict = judge(matcher.dst, t, name, truth_sources) if s in ported else ""
            held = "" if s not in check and t not in held_targets else \
                "agree" if check.get(s) == t else "conflict"
            writer.writerow([ev.kind, ev.detail, "{:.2f}".format(ev.score),
                             "{}/{}".format(ev.shared, ev.union),
                             "{}/{}".format(ev.agree, ev.agree + ev.disagree),
                             "{:.2f}".format(ev.size_ratio), ev.round, "0x{:08X}".format(s),
                             "0x{:08X}".format(t), name, matcher.dst.names[t][0],
                             1 if s in ported else 0, verdict, held])


def _load(path, role):
    try:
        header, records = read_features(path)
    except FeatureFileError as error:
        raise SystemExit("--{}: {}".format(role, error))
    if header.get("partial"):
        raise SystemExit("--{}: {} is a partial (--limit) export".format(role, path))
    return header, records


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True, help="feature export of the named build")
    ap.add_argument("--target", required=True, help="feature export of the build to name")
    ap.add_argument("--seed", action="append", default=[],
                    help="exact pairs used as anchors: port_names_by_body --pairs-out, or a "
                         "body_port_*.csv table (src= evidence); repeatable")
    ap.add_argument("--check", action="append", default=[],
                    help="exact pairs in the same formats NOT used as anchors: report how "
                         "often the fuzzy pairs agree with them (held-out precision)")
    ap.add_argument("--kinds", default=",".join(KINDS),
                    help="anchor and propagation kinds to use (default %(default)s)")
    ap.add_argument("--truth-sources",
                    help="comma list of target symbol sources the precision report trusts, "
                         "e.g. IMPORTED for PDB names (default: every real name)")
    ap.add_argument("--min-agreement", type=float, default=MIN_AGREEMENT)
    ap.add_argument("--max-size-ratio", type=float, default=MAX_SIZE_RATIO)
    ap.add_argument("--graph-size-ratio", type=float, default=GRAPH_SIZE_RATIO,
                    help="size ratio limit for a pair that shares no token (default %(default)s)")
    ap.add_argument("--min-body-bytes", type=int, default=pb.MIN_BODY_BYTES)
    ap.add_argument("--min-const", type=lambda text: int(text, 0), default=MIN_CONST)
    ap.add_argument("--max-fanout", type=int, default=MAX_FANOUT)
    ap.add_argument("--max-passes", type=int, default=MAX_PASSES)
    ap.add_argument("--min-kind-precision", type=float, default=0.0,
                    help="if > 0 (e.g. 0.90), drop rows from any kind whose lenient "
                         "precision (same + same-leaf) / named on >= --min-precision-samples "
                         "already-named targets falls below this threshold")
    ap.add_argument("--min-precision-samples", type=int, default=10,
                    help="minimum already-named targets required before --min-kind-precision "
                         "gates a kind (default %(default)s)")
    ap.add_argument("--out-dir", default=str(TABLE_DIR))
    ap.add_argument("--review-dir", default=str(REVIEW_DIR))
    ap.add_argument("--pairs-out", help="also write every fuzzy pair (bgs-function-pairs v1)")
    args = ap.parse_args(argv)
    kinds = frozenset(k.strip() for k in args.kinds.split(",") if k.strip())
    if not kinds or kinds - set(KINDS):
        ap.error("--kinds takes a comma list of " + ",".join(KINDS))
    truth = frozenset(s.strip() for s in (args.truth_sources or "").split(",") if s.strip())
    options = Options(kinds=kinds, min_agreement=args.min_agreement,
                      max_size_ratio=args.max_size_ratio,
                      graph_size_ratio=args.graph_size_ratio, min_body_bytes=args.min_body_bytes,
                      min_const=args.min_const, max_fanout=args.max_fanout,
                      max_passes=args.max_passes)

    source_header, source_records = _load(args.source, "source")
    target_header, target_records = _load(args.target, "target")
    source_sha, target_sha = source_header["exe_sha256"], target_header["exe_sha256"]
    if source_sha == target_sha:
        raise SystemExit("--source and --target export the same executable")
    try:
        seeds = [pair for path in args.seed
                 for pair in read_seed_pairs(path, source_sha, target_sha)]
        check = {}
        for path in args.check:
            check.update(read_seed_pairs(path, source_sha, target_sha))
    except SeedError as error:
        raise SystemExit(str(error))
    overlap = len(set(seeds) & set(check.items()))
    if overlap:
        raise SystemExit("--check must hold out its pairs, but {} of them are --seed pairs".format(
            overlap))

    source = Side(source_header, source_records, options)
    target = Side(target_header, target_records, options)
    matcher = FuzzyMatcher(source, target, seeds, options)
    accepted, refused = matcher.run()
    rows, port_stats = port_rows(matcher)
    report = precision(matcher, rows, truth)
    gated_kinds = {}
    if args.min_kind_precision > 0.0:
        rows, gated_kinds = gate_kinds_by_precision(
            rows, matcher, report, args.min_kind_precision,
            min_samples=args.min_precision_samples)
        if gated_kinds:
            port_stats["gated-by-precision"] = sum(
                n for _sc, _nm, n in gated_kinds.values())
            port_stats["rows"] = len(rows)
    held = check_pairs(matcher, check) if check else collections.Counter()

    out = os.path.join(args.out_dir, target_sha[:12], "fuzzy_port_{}.csv".format(source_sha[:12]))
    write_table(out, target_sha, source_sha,
                [(dst, name, format_evidence(matcher.evidence(src), src))
                 for dst, name, src in rows])
    review = evidence_path("fuzzy_port_{}_to_{}".format(source_sha[:12], target_sha[:12]),
                           args.review_dir)
    write_review(review, matcher, {src for _d, _n, src in rows}, truth, check)
    if args.pairs_out:
        pb.write_pairs(args.pairs_out, target_sha, source_sha,
                       {s: (t, matcher.info[s][0]) for s, t in matcher.pair.items()},
                       "port_names_fuzzy.py anchor and call-graph matching")

    print("{} ({}) -> {} ({})".format(source_header.get("program"), source_sha[:12],
                                      target_header.get("program"), target_sha[:12]))
    print("  functions  source {} ({} matchable)  target {} ({} matchable)".format(
        len(source_records), len(source.eligible), len(target_records), len(target.eligible)))
    for key in ("seeds", "seed-conflict", "seed-not-matchable", "anchor-conflict-source",
                "anchor-conflict-target", "anchor-agrees-with-seed", "anchor-contradicts-seed",
                "verify-dropped", "passes", "rounds"):
        print("  {:26s} {}".format(key, matcher.stats[key]))
    print("  accepted   " + ", ".join("{} {}".format(k, accepted[k])
                                      for k in (SEED,) + KINDS if accepted[k]))
    print("  refused (distinct candidates, last reason):")
    for reason, count in refused.most_common():
        print("    {:24s} {}".format(reason, count))
    for key, value in sorted(port_stats.items()):
        print("  port {:21s} {}".format(key, value))
    for kind in KINDS:
        counts = {verdict: report[kind, verdict] for verdict in VERDICTS if report[kind, verdict]}
        if not counts:
            continue
        named = counts.get("same", 0) + counts.get("same-leaf", 0) + counts.get("differs", 0)
        exact = 100.0 * counts.get("same", 0) / named if named else 0.0
        lenient = 100.0 * (counts.get("same", 0) + counts.get("same-leaf", 0)) / named \
            if named else 0.0
        print("  precision {:8s} {:5.1f}% ({:5.1f}% with same leaf) of {} named  {}".format(
            kind, exact, lenient, named, counts))
    for kind, (score, named, dropped_n) in sorted(gated_kinds.items()):
        print("  gated     {:8s} {:5.1f}% (< {:.1f}%) on {} named  dropped {} rows".format(
            kind, 100.0 * score, 100.0 * args.min_kind_precision, named, dropped_n))
    for kind in KINDS:
        agree, conflict = held[kind, "agree"], held[kind, "conflict"]
        if agree or conflict:
            print("  check     {:8s} {:5.1f}% agree ({} agree, {} conflict)".format(
                kind, 100.0 * agree / (agree + conflict), agree, conflict))
    print("  table  -> {} ({} rows)".format(out, len(rows)))
    print("  review -> {}".format(review))
    if args.pairs_out:
        print("  pairs  -> {} ({})".format(args.pairs_out, len(matcher.pair)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
