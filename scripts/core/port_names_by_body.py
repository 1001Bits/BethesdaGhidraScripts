#!/usr/bin/env python3
r"""Port function names between two builds of a game by matching function bodies.

Sibling builds (Fallout 4 NG / 1.11.x, Skyrim AE 1.6.640 / 1.6.1170 / 1.7.104)
share most of their code; what moves between them is the layout, so a body
compared with its rel32 branch targets and RIP-relative displacements masked
is the same function in both.  Everything here reads the two PE files and the
source program's exported names (``export_program_names.py``); no Ghidra.

Matching (precision first; every refusal is counted):

* ``body``: a ``.pdata`` function of at least ``MIN_BODY_BYTES`` whose masked
  body hash occurs exactly once in each executable.
* ``ref``: two bodies with the same masked hash are the same instruction
  stream, so their n-th branch target / RIP-relative operand correspond.  A
  target that is a function entry in both builds is matched when every such
  vote agrees in both directions and no ``body`` match contradicts it.  A
  ``ref`` pair whose bodies hash alike votes in turn, until nothing changes.

A source name is ported only when it is a real name (not a placeholder, a
vtable-slot number, a generic deleting-destructor name or one that embeds an
address) and no other source function carries it.  The target side is judged
by ``apply_name_table.py`` (placeholders only); ``--target-names`` adds an
offline precision report on the pairs where both builds are already named.

Output (``bgs-name-table v1``), one table per source build::

    build/name_tables/<target sha256[:12]>/body_port_<source sha256[:12]>.csv

``--pairs-out`` also writes every matched pair, named or not
(``bgs-function-pairs v1``), as seed anchors for ``port_names_fuzzy.py``.

Usage::

    py -3.12 scripts/core/port_names_by_body.py \
        --source-exe exes/f4/ng/Fallout4.exe --source-names build/program_names/ng.csv \
        --target-exe exes/f4/240/Fallout4.exe --target-names build/program_names/f240.csv
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from export_program_names import read_export  # noqa: E402
from symbol_normalize import clean_ported_symbol_name  # noqa: E402
from vtable_name_reconciler import split_qualified  # noqa: E402

MAGIC = "# bgs-name-table v1"
PAIRS_MAGIC = "# bgs-function-pairs v1"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TABLE_DIR = REPO / "build" / "name_tables"
MIN_BODY_BYTES = 16
CROSS_GAME_MIN_BODY_BYTES = 40
PLACEHOLDER_RE = re.compile(
    r"^(?:FUN_|thunk_FUN_|sub_|thunk_sub_|LAB_|Unwind@|Catch@|Catch_All@|FID_conflict)")
SLOT_RE = re.compile(r"^(?:Func\d+(?:_v\d+)?|Unk_(?:VR_)?[0-9A-Fa-f]+|vf[0-9A-Fa-f]{3}|vFunc_\d+"
                     r"|sub|FUN|func_\d+)$")
GENERIC_RE = re.compile(r"^`(?:scalar|vector)_deleting_destructor'$")
ADDRESS_RE = re.compile(r"_(?=[0-9A-Fa-fx]*\d)(?:0x)?[0-9A-Fa-f]{8,}$")
# A decorated data symbol (``??_7Class@@6B@`` is a vftable) used as a name.
MANGLED_RE = re.compile(r"^\?|@@")
_CTOR_LEAVES = {"ctor", "Ctor", "CTOR", "Constructor"}
_DTOR_LEAVES = {"dtor", "Dtor", "__vecDelDtor", "DeletingDestructor",
                "`scalar_deleting_destructor'", "`vector_deleting_destructor'"}
# The Fallout 4 community PDB publics stop near 100 characters.
_TRUNCATED_MIN = 90


class BodyIndex:
    """Masked body hashes and ordered references of one executable."""

    def __init__(self, path):
        import capstone
        from binary_identity import inspect_pe
        from pe_unwind import extract_runtime_functions, is_function_start
        self.path = path
        manifest = inspect_pe(path, include_sha256=True)
        self.sha256 = str(manifest["sha256"]).lower()
        with open(path, "rb") as handle:
            raw = handle.read()
        image = bytearray(int(manifest["image_size"]))
        for sec in manifest["sections"]:
            rva = int(sec["rva"])
            raw_off = int(sec["raw_offset"])
            raw_sz = int(sec["raw_size"])
            if raw_sz > 0 and raw_off < len(raw):
                chunk = raw[raw_off:raw_off + raw_sz]
                end = min(len(image), rva + len(chunk))
                if end > rva:
                    image[rva:end] = chunk[:end - rva]
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        rip = capstone.x86.X86_REG_RIP
        self.hash, self.size, self.refs = {}, {}, {}
        for row in extract_runtime_functions(path)["runtime_functions"]:
            if not is_function_start(row):
                continue
            begin, end = int(row["begin_rva"]), int(row["end_rva"])
            code = bytearray(image[begin:end])
            refs = []
            for insn in md.disasm(bytes(code), begin):
                offset = insn.address - begin
                first = insn.bytes[0]
                branch = insn.imm_size == 4 and (
                    first in (0xE8, 0xE9) or (first == 0x0F and 0x80 <= insn.bytes[1] <= 0x8F))
                if branch:
                    at = offset + insn.imm_offset
                    target = insn.operands[0].imm
                    if not begin <= target < end:
                        refs.append(target)
                    code[at:at + 4] = b"\0\0\0\0"
                elif insn.disp_size == 4 and any(
                        op.type == capstone.x86.X86_OP_MEM and op.mem.base == rip
                        for op in insn.operands):
                    at = offset + insn.disp_offset
                    disp = int.from_bytes(insn.bytes[insn.disp_offset:insn.disp_offset + 4],
                                          "little", signed=True)
                    refs.append(insn.address + insn.size + disp)
                    code[at:at + 4] = b"\0\0\0\0"
            self.hash[begin] = hashlib.blake2b(bytes(code), digest_size=16).digest()
            self.size[begin] = end - begin
            self.refs[begin] = refs


def portable_name(name):
    """True for a real name worth porting (see the module rules)."""
    leaf = split_qualified(name)[-1]
    return bool(leaf) and not (PLACEHOLDER_RE.match(leaf) or SLOT_RE.match(leaf)
                               or GENERIC_RE.match(leaf) or ADDRESS_RE.search(leaf)
                               or MANGLED_RE.search(name))


def _spelling(name):
    """A name with parameter lists, spaces, underscores, ``const`` and case removed."""
    name = name.replace("&lt;", "<").replace("&gt;", ">").replace("&apos;", "'").replace("'", "")
    depth, kept = 0, []
    for ch in name:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif not depth:
            kept.append(ch)
    return re.sub(r"const|[\s_]", "", "".join(kept)).lower()


def _role(parts):
    """``ctor``/``dtor`` for a constructor or destructor spelling, else None."""
    leaf, owner = parts[-1], parts[-2] if len(parts) > 1 else ""
    if leaf in _CTOR_LEAVES or (owner and leaf.split("<")[0] == owner.split("<")[0]):
        return "ctor"
    if leaf in _DTOR_LEAVES or leaf.startswith("~") or leaf.endswith("_dtor"):
        return "dtor"
    return None


def names_equivalent(a, b):
    """True when two names spell the same function (precision report only)."""
    if a == b:
        return True
    pa, pb_ = split_qualified(a), split_qualified(b)
    role = _role(pa)
    if role is not None and role == _role(pb_) and \
            _spelling("::".join(pa[:-1])) == _spelling("::".join(pb_[:-1])):
        return True
    sa, sb = _spelling(a), _spelling(b)
    if sa == sb:
        return True
    shorter = min(len(a), len(b))
    return shorter >= _TRUNCATED_MIN and (sa.startswith(sb) or sb.startswith(sa))


def match_bodies(source, target, source_entries, target_entries, min_bytes=MIN_BODY_BYTES):
    """{source_rva: (target_rva, how)} and refusal counts.

    ``source``/``target`` expose ``hash``, ``size`` and ``refs`` dicts keyed by
    function RVA; ``*_entries`` are every function entry Ghidra knows (refs may
    name leaf functions that have no ``.pdata`` row).
    """
    stats = collections.Counter()
    source_count = collections.Counter(source.hash.values())
    target_by_hash = collections.defaultdict(list)
    for rva, digest in target.hash.items():
        target_by_hash[digest].append(rva)
    pairs = {}
    for rva, digest in source.hash.items():
        if source.size[rva] < min_bytes:
            stats["body-too-small"] += 1
            continue
        targets = target_by_hash.get(digest, [])
        if source_count[digest] == 1 and len(targets) == 1:
            pairs[rva] = (targets[0], "body")
        elif targets:
            stats["body-not-unique"] += 1
        else:
            stats["body-no-match"] += 1
    stats["body"] = len(pairs)
    taken = {dst for dst, _how in pairs.values()}

    aligned = set()
    while True:
        votes = collections.defaultdict(collections.Counter)
        back = collections.defaultdict(set)
        for src, (dst, _how) in list(pairs.items()):
            if src in aligned or source.hash.get(src) is None \
                    or source.hash.get(src) != target.hash.get(dst):
                continue
            aligned.add(src)
            for a, b in zip(source.refs[src], target.refs[dst]):
                if a in source_entries and b in target_entries:
                    votes[a][b] += 1
                    back[b].add(a)
        if not votes:
            break
        added = 0
        for a, counter in votes.items():
            if len(counter) != 1:
                stats["ref-votes-disagree"] += 1
                continue
            (b,) = counter
            if len(back[b]) != 1:
                stats["ref-target-shared"] += 1
                continue
            if a in pairs:
                if pairs[a][0] != b:
                    stats["ref-contradicts-match"] += 1
                continue
            if b in taken:
                stats["ref-target-taken"] += 1
                continue
            pairs[a] = (b, "ref")
            taken.add(b)
            added += 1
        stats["ref"] += added
        if not added:
            break
    return pairs, stats


def port(pairs, source_names, target_names=None, source_fid=frozenset()):
    """(rows, stats, precision): table rows ``(target_rva, name, evidence)``.

    ``source_fid``: source RVAs whose name is an import-time Function ID guess;
    ported, such a name would lose the plate comment that marks it as one.
    """
    stats = collections.Counter()
    owners = collections.Counter(clean_ported_symbol_name(name)
                                 for name, _src, thunk in source_names.values()
                                 if not thunk)
    rows = []
    precision = collections.Counter()
    for src, (dst, how) in sorted(pairs.items()):
        entry = source_names.get(src)
        if entry is None:
            stats["source-not-a-function"] += 1
            continue
        raw_name, source_type, thunk = entry
        name = clean_ported_symbol_name(raw_name)
        if thunk or source_type == "DEFAULT" or not name or not portable_name(name):
            stats["source-unnamed"] += 1
            continue
        if owners[name] > 1:
            stats["source-name-shared"] += 1
            continue
        if src in source_fid:
            stats["source-fid-guess"] += 1
            continue
        rows.append((dst, name, "{} src=0x{:X}".format(how, src)))
        if target_names is not None:
            current = target_names.get(dst)
            if current is None:
                precision[how, "target-no-function"] += 1
            elif current[1] == "DEFAULT" or not portable_name(current[0]):
                precision[how, "target-placeholder"] += 1
            elif names_equivalent(current[0], name):
                precision[how, "same"] += 1
            elif split_qualified(current[0])[-1] == split_qualified(name)[-1]:
                precision[how, "same-leaf"] += 1
            else:
                precision[how, "differs"] += 1
    stats["rows"] = len(rows)
    return rows, stats, precision


def write_table(path, sha256, source_sha, rows):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write("{}\n# exe_sha256={}\n# source=body_port_{}\n"
                     "# generator=port_names_by_body.py masked-body and reference matching "
                     "from exe {}\n".format(MAGIC, sha256, source_sha[:12], source_sha))
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["rva", "name", "kind", "evidence"])
        for rva, name, evidence in sorted(rows):
            writer.writerow(["0x{:08X}".format(rva), name, "func", evidence])


def write_pairs(path, target_sha, source_sha, pairs, generator):
    """Every matched pair ``{source_rva: (target_rva, how)}``, bound to both executables."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write("{}\n# source_exe_sha256={}\n# target_exe_sha256={}\n# generator={}\n".format(
            PAIRS_MAGIC, source_sha, target_sha, generator))
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["source_rva", "target_rva", "how"])
        for src, (dst, how) in sorted(pairs.items()):
            writer.writerow(["0x{:08X}".format(src), "0x{:08X}".format(dst), how])


def read_pairs(path):
    """``(meta, [(source_rva, target_rva, how)])`` of a ``write_pairs`` file."""
    with open(path, encoding="utf-8-sig", newline="") as handle:
        lines = handle.read().splitlines()
    if not lines or lines[0].strip() != PAIRS_MAGIC:
        raise ValueError("{}: not a bgs-function-pairs v1 file".format(path))
    meta = {}
    for line in lines:
        if line.startswith("#"):
            key, _, value = line[1:].strip().partition("=")
            if value:
                meta[key.strip()] = value.strip().lower()
    for key in ("source_exe_sha256", "target_exe_sha256"):
        if not SHA256_RE.match(meta.get(key, "")):
            raise ValueError("{}: {} is not a SHA-256".format(path, key))
    rows = [(int(row["source_rva"], 16), int(row["target_rva"], 16), row["how"])
            for row in csv.DictReader(line for line in lines if line and not line.startswith("#"))]
    return meta, rows


def _names_sha_ok(meta_sha, exe_path, index_sha, lineage_source):
    if meta_sha == index_sha:
        return True
    if not lineage_source:
        return False
    from binary_identity import load_fresh_lineage
    lineage = load_fresh_lineage(lineage_source, exe_path)
    return lineage is not None and lineage["source"]["sha256"] == meta_sha


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source-exe", required=True)
    ap.add_argument("--source-names", required=True, help="export_program_names.py output")
    ap.add_argument("--target-exe", required=True)
    ap.add_argument("--target-names", help="export of the target, for entries and precision")
    ap.add_argument("--source-lineage", help="packed original of a Steamless --source-exe")
    ap.add_argument("--target-lineage", help="packed original of a Steamless --target-exe")
    ap.add_argument("--min-body-bytes", type=int, default=MIN_BODY_BYTES)
    ap.add_argument("--cross-game", action="store_true",
                    help="raise min-body-bytes to at least {} to avoid trivial "
                         "global-getter collisions across different games".format(
                             CROSS_GAME_MIN_BODY_BYTES))
    ap.add_argument("--out-dir", default=str(TABLE_DIR))
    ap.add_argument("--pairs-out", help="also write every matched pair (bgs-function-pairs "
                    "v1), seed anchors for port_names_fuzzy.py")
    args = ap.parse_args(argv)
    if args.cross_game:
        args.min_body_bytes = max(args.min_body_bytes, CROSS_GAME_MIN_BODY_BYTES)

    source, target = BodyIndex(args.source_exe), BodyIndex(args.target_exe)
    source_meta, source_names = read_export(args.source_names)
    if not _names_sha_ok(source_meta.get("exe_sha256"), args.source_exe, source.sha256,
                         args.source_lineage):
        raise SystemExit("{} exports a program of another executable".format(args.source_names))
    target_names = None
    target_entries = set(target.hash)
    if args.target_names:
        target_meta, target_names = read_export(args.target_names)
        if not _names_sha_ok(target_meta.get("exe_sha256"), args.target_exe, target.sha256,
                             args.target_lineage):
            raise SystemExit("{} exports a program of another executable".format(
                args.target_names))
        target_entries |= set(target_names)
    source_entries = set(source.hash) | set(source_names)

    pairs, match_stats = match_bodies(source, target, source_entries, target_entries,
                                      args.min_body_bytes)
    rows, port_stats, precision = port(pairs, source_names, target_names,
                                       source_meta.get("fid", frozenset()))
    out = os.path.join(args.out_dir, target.sha256[:12],
                       "body_port_{}.csv".format(source.sha256[:12]))
    write_table(out, target.sha256, source.sha256, rows)
    if args.pairs_out:
        write_pairs(args.pairs_out, target.sha256, source.sha256, pairs,
                    "port_names_by_body.py masked-body and reference matching")

    print("{} -> {}".format(args.source_exe, args.target_exe))
    for key in ("body", "ref", "body-not-unique", "body-no-match", "body-too-small",
                "ref-votes-disagree", "ref-target-shared", "ref-contradicts-match",
                "ref-target-taken"):
        print("  {:24s} {}".format(key, match_stats[key]))
    for key, value in sorted(port_stats.items()):
        print("  {:24s} {}".format(key, value))
    if target_names is not None:
        for how in ("body", "ref"):
            counts = {k[1]: v for k, v in precision.items() if k[0] == how}
            named = counts.get("same", 0) + counts.get("same-leaf", 0) + counts.get("differs", 0)
            share = 100.0 * (counts.get("same", 0) + counts.get("same-leaf", 0)) / named \
                if named else 0.0
            print("  precision {:4s} {:5.1f}% of {} named  {}".format(how, share, named, counts))
    print("  table -> {}".format(out))
    if args.pairs_out:
        print("  pairs -> {} ({})".format(args.pairs_out, len(pairs)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
