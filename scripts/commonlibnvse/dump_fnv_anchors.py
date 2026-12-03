#!/usr/bin/env python3
"""Dump every known PC FNV function-entry VA to a flat anchor list.

Anchors must be function ENTRIES: extract_pc_fnv_string_xrefs.py snaps each
string xref to the largest anchor <= xref, so one interior address (a hook
site, a call instruction) silently moves every later xref of that function
to the wrong start.  A missing anchor only costs a fallback heuristic.

Sources combined:
  - PC vtable corpora (every VFUNC slot target, normalized from its
    declared coordinate)
  - fnv_wrapper_targets.txt (extract_wrapper_targets.py): every live
    xNVSE / JIP LN call-wrapper target and typed function-pointer constant,
    named or not
  - fnv_pdb_matched_classes.txt (legacy PC vfunc rows)
  - --ghidra-functions FILE: entry VAs exported from Ghidra's function
    list, unioned in as authoritative entries

fnv_pc_symbols.txt is read but no longer trusted on its own.  Its rows
carry no symbol kind and mix vtables, settings, globals, hook/patch and
return sites, comment fragments and the image base; even its call-wrapper
rows were scraped without preprocessor or comment awareness and include
GECK addresses (``#if EDITOR``) that land mid-function in FalloutNV.exe.
Only its call-wrapper targets and declared constants inside .text
are candidates, and a candidate is kept only when another entry source
confirms it.  Everything else is dropped and reported by category.

Output: one hex VA per line after a ``#`` header.  Consumed by
extract_pc_fnv_string_xrefs.py and find_fnv_thunks.py.
"""
from __future__ import annotations

import argparse
import re
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from addressing import FNV_IMAGE_BASE, FNV_MAX_RVA, load_vtable_records
from extract_wrapper_targets import (FNV_TEXT_END, FNV_TEXT_START,
                                     load_wrapper_targets)

REFS = Path(__file__).resolve().parent / 'refs'

# Names the call-wrapper scrape gave the TARGET of ThisCall(0x..)/etc.
_WRAPPER_NAMES = frozenset(('ThisCall', 'ThisStdCall', 'StdCall', 'CdeclCall'))
_VTABLE_NAME = re.compile(r'kVtbl_|VTABLE_|_vtbl|vtable|vftable', re.I)
_HOOK_NAME = re.compile(
    r'^(?:WriteRel(?:Call|Jump)|WritePushRetRelJump|SafeWrite(?:8|16|32|Buf)?|'
    r'SAFE_WRITE_BUF|PatchMemoryNop|NopIndirectCall|JMP_EAX)\b|'
    r'Hook|hook|Patch|patch|Retn|retn|Rtn|rtn|Return|return|Jmp|Jump|'
    r'Call(?:Addr)?$|CallAddr|Detour|Prevent\w*Addr|EndProc|continue|skip')
_COMMENT_TEXT = re.compile(
    r'\s|^(?:0x|[0-9A-Fa-f]{2,3}\b|see\b|See\b|set\b|check|GAME\b|GECK\b|'
    r'\{|bit\b|todo)')


def load_symbol_rows(path: Path) -> Dict[int, List[str]]:
    """fnv_pc_symbols.txt as ``{va: [name, ...]}`` (``aka:`` prefixes cut)."""
    rows: Dict[int, List[str]] = {}
    if not path.is_file():
        return rows
    for ln in path.read_text(encoding='utf-8', errors='replace').splitlines():
        if not ln or ln.startswith('#'):
            continue
        parts = ln.split('|', 2)
        if len(parts) < 2:
            continue
        try:
            va = int(parts[0], 16)
        except ValueError:
            continue
        rows.setdefault(va, []).append(
            re.sub(r'^\s*aka:\s*', '', parts[1]).strip())
    return rows


def classify_symbol(va: int, names: Iterable[str]) -> str:
    """Category of an fnv_pc_symbols.txt address (first match wins)."""
    names = list(names)
    if va == FNV_IMAGE_BASE:
        return 'image base'
    if not FNV_TEXT_START <= va < FNV_TEXT_END:
        if any(_VTABLE_NAME.search(n) for n in names):
            return 'vtable (outside .text)'
        return 'setting/global data (outside .text)'
    if any(n in _WRAPPER_NAMES for n in names):
        return 'call-wrapper target'
    if any(n.endswith('(global/data)') for n in names):
        return 'declared constant (global/data)'
    if any(n.startswith('in_') for n in names):
        # The scrape's ``in_<function>`` tag: an address inside that body.
        return 'interior address (in_<function>)'
    if any(_HOOK_NAME.search(n.split('(')[0]) and not n.startswith('ADDR_')
           for n in names):
        return 'hook/patch/return/call site'
    if all(_COMMENT_TEXT.search(n) for n in names):
        return 'comment or prose fragment'
    return 'named address without entry evidence'


_CANDIDATES = ('call-wrapper target', 'declared constant (global/data)')


def load_ghidra_functions(path: Path) -> Tuple[Set[int], int]:
    """Entry VAs from a Ghidra function-list export; (vas, rejected lines).

    Accepts one address per line -- ``0x00401000``, ``00401000`` or
    ``ram:00401000`` -- optionally as the first field of a CSV/TSV row.
    """
    vas: Set[int] = set()
    rejected = 0
    for ln in path.read_text(encoding='utf-8', errors='replace').splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('#'):
            continue
        field = re.split(r'[,\t|; ]', ln, maxsplit=1)[0].strip('"\'')
        field = re.sub(r'^[A-Za-z_]\w*:(?!:)', '', field)
        try:
            va = int(field, 16)
        except ValueError:
            rejected += 1               # header row or a non-address field
            continue
        if not FNV_IMAGE_BASE < va < FNV_IMAGE_BASE + FNV_MAX_RVA:
            rejected += 1
            continue
        vas.add(va)
    return vas, rejected


def build_anchors(refs: Path = REFS, ghidra: Optional[Path] = None,
                  verbose: bool = True):
    """Return ``(anchors, report)``; *report* holds per-source counts."""
    def say(msg):
        if verbose:
            print(msg)

    sources: Dict[str, Set[int]] = {}

    # 1. PC vtables -- normalize both legacy mixed-coordinate corpora, then
    # emit the absolute VAs expected by the anchor snapper.
    paths = [refs / 'fnv_pc_vtables.txt', refs / 'fnv_pc_vtables_rtti_extra.txt']
    sources['pc_vtable_slots'] = {
        FNV_IMAGE_BASE + rva
        for table in load_vtable_records([p for p in paths if p.is_file()])
        for _slot, rva in table.slots}

    # 2. Plugin call-wrapper targets and typed function-pointer constants.
    sources['nvse_wrapper'] = {
        va for va, _name in load_wrapper_targets(refs / 'fnv_wrapper_targets.txt')}

    # 3. Legacy matched-class vfunc rows (PC vtable slots as well).
    p = refs / 'fnv_pdb_matched_classes.txt'
    matched: Set[int] = set()
    if p.is_file():
        for ln in p.read_text(encoding='utf-8', errors='replace').splitlines():
            m = re.match(r'\s+PC\s+0x([0-9A-Fa-f]+)\s*=', ln)
            if m:
                matched.add(int(m.group(1), 16))
    sources['pdb_matched'] = matched

    # 4. Ghidra's own function list (authoritative when supplied).
    ghidra_rejected = 0
    if ghidra is not None:
        sources['ghidra_functions'], ghidra_rejected = load_ghidra_functions(ghidra)

    anchors: Set[int] = set()
    for name, vas in sources.items():
        n0 = len(anchors)
        anchors |= vas
        say(f'  + {name}: {len(vas):,} ({len(anchors) - n0:,} new)')
    if ghidra_rejected:
        say(f'    ghidra list: {ghidra_rejected:,} lines without an image VA')

    # 5. fnv_pc_symbols.txt -- candidates only, and only when confirmed.
    symbols = load_symbol_rows(refs / 'fnv_pc_symbols.txt')
    categories = Counter()
    dropped = Counter()
    kept_symbols = 0
    for va, names in symbols.items():
        category = classify_symbol(va, names)
        categories[category] += 1
        if category in _CANDIDATES and va in anchors:
            kept_symbols += 1
        elif va not in anchors:
            dropped['unconfirmed ' + category if category in _CANDIDATES
                    else category] += 1
    say(f'  = nvse_known candidates confirmed: {kept_symbols:,} '
        f'(of {sum(categories[c] for c in _CANDIDATES):,})')
    for category, n in sorted(dropped.items(), key=lambda kv: -kv[1]):
        say(f'  - nvse_known dropped, {category}: {n:,}')

    report = {
        'sources': {k: len(v) for k, v in sources.items()},
        'symbol_categories': dict(categories),
        'symbols_dropped': dict(dropped),
        'symbols_confirmed': kept_symbols,
    }
    if ghidra is not None:
        unconfirmed = {k: len(v - sources['ghidra_functions'])
                       for k, v in sources.items() if k != 'ghidra_functions'}
        report['not_in_ghidra'] = unconfirmed
        for k, n in unconfirmed.items():
            if n:
                say(f'  ! {k}: {n:,} anchors are not Ghidra function entries')
    return anchors, report


def write_anchors(out_path: Path, anchors: Iterable[int], report: dict) -> None:
    lines = ['# Known PC FalloutNV.exe 1.4.0.525 function entries (VA)',
             '# Generated by dump_fnv_anchors.py',
             '# ADDRESS_COORDINATE=VA']
    for name, n in report['sources'].items():
        lines.append(f'# SOURCE={name}|{n}')
    anchors = sorted(anchors)
    lines.append(f'# Anchors: {len(anchors)}')
    lines += [f'0x{va:08X}' for va in anchors]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # LF on every platform: the committed refs are LF.
    with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('out', nargs='?', type=Path,
                    default=REFS / 'fnv_pc_anchors.txt')
    ap.add_argument('--ghidra-functions', type=Path, metavar='FILE',
                    help="function-entry VAs exported from Ghidra's function "
                         "list (one per line); unioned in as authoritative")
    args = ap.parse_args(argv)
    if args.ghidra_functions is not None and not args.ghidra_functions.is_file():
        ap.error(f'not a file: {args.ghidra_functions}')
    anchors, report = build_anchors(REFS, args.ghidra_functions)
    write_anchors(args.out, anchors, report)
    print(f'Wrote {args.out}: {len(anchors):,} anchors')


if __name__ == '__main__':
    main()
