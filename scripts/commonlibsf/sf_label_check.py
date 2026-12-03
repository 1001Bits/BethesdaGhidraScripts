"""Check the Starfield VTABLE_/RTTI_/NiRTTI_ labels against Starfield.exe's RTTI.

The same verification the Skyrim and Fallout 4 generators run
(core/vtable_label_check.py): a VTABLE_ label through ``vtable[-1]`` ->
CompleteObjectLocator -> TypeDescriptor, an RTTI_ label by the TypeDescriptor
at its own address.  CommonLibSF's IDs come from the library authors, so --
like the flat Fallout 4 and Skyrim runtimes, unlike Fallout 4 VR -- a label is
dropped only where the executable refutes it; what cannot be compared (lambda
closures, function types, locally scoped classes) stays.

1.16.236 needs one correction on top.  Its address library assigns some
TypeDescriptor IDs to each other's descriptors (IntSeenData <-> SeenData,
ModelReferenceEffect <-> ReferenceEffect, ...).  CommonLibSF's IDs_RTTI.h
follows the 1.16.242/244 libraries, where SFSE's own GameRTTI.inl confirms
every shared name, so both labels of such a pair are refuted on 1.16.236.  A
refuted RTTI_ label whose class names the TypeDescriptor of exactly one other
refuted label moves there: the executable itself names the class at the new
address.  Anything less certain is dropped, exactly like the other games.
"""
from __future__ import annotations

import csv
import os
from collections import Counter
from typing import Dict, List, Optional, Sequence

from pe_layout import attach_section
from vtable_label_check import (
    MATCH, MISMATCH, SectionImage, VtableCheckResult, check_rtti_labels,
    compare_label, validate_symbol_vtable_labels, write_dropped_csv)

RTTI_PREFIX = 'RTTI_'


def permuted_rtti_moves(verdicts: Sequence) -> Dict[int, int]:
    """``{row index: RVA}`` for refuted RTTI_ rows that trade places.

    Only the RVAs of the other MISMATCH rows are candidates: a label moves to
    the one whose TypeDescriptor its class matches (``compare_label`` MATCH),
    and only when that RVA is its unique match and no other label claims it.
    """
    refuted = [(index, v) for index, v in enumerate(verdicts)
               if v.verdict == MISMATCH]
    proposals = {}
    for index, v in refuted:
        label_class = v.name[len(RTTI_PREFIX):]
        hits = [w.rva for other, w in refuted
                if other != index and w.rva != v.rva
                and compare_label(label_class, w.decorated)[0] == MATCH]
        if len(hits) == 1:
            proposals[index] = hits[0]
    claims = Counter(proposals.values())
    return {index: rva for index, rva in proposals.items() if claims[rva] == 1}


def _write_corrections(path: str, rows: List[tuple]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(['rva', 'id', 'label', 'id_rva', 'rtti_name_at_id_rva'])
        for row in sorted(rows, key=lambda r: (r[0], r[2])):
            writer.writerow(['0x{:X}'.format(row[0]), row[1], row[2],
                             '0x{:X}'.format(row[3]), row[4]])


def validate_labels(symbols: List[dict], layout, class_labels: Optional[dict] = None,
                    ids: Optional[dict] = None, report_dir: Optional[str] = None,
                    key: str = 'sf', log=print) -> Dict[str, VtableCheckResult]:
    """Check every label of ``symbols`` at ``symbol[key]`` against ``layout``.

    ``class_labels`` maps a VTABLE_ label to the class the header declared
    (the generator renames secondary tables ``VTABLE_<Class>__sub_<off>``).
    Refuted offsets are removed exactly as ``validate_symbol_vtable_labels``
    does; a permuted RTTI_ label gets its new offset plus
    ``corrected_offsets[key]`` (the address its ID gave).  Reports land in
    ``report_dir``: ``vtable_labels_dropped_<key>[_rtti|_nirtti].csv`` and
    ``rtti_labels_corrected_<key>.csv``.
    """
    ids = ids or {}
    image = SectionImage.from_layout(layout)
    results: Dict[str, VtableCheckResult] = {}

    def _report(name, result):
        if report_dir:
            write_dropped_csv(os.path.join(report_dir, name), result, ids)

    vtables = validate_symbol_vtable_labels(
        symbols, key, image, class_labels=class_labels)
    results[key] = vtables
    log('VTABLE label RTTI check [{}]: {}'.format(key, vtables.summary()))
    _report('vtable_labels_dropped_{}.csv'.format(key), vtables)

    checked = [s for s in symbols
               if s.get('t') == 'label' and str(s.get('n', '')).startswith(RTTI_PREFIX)
               and isinstance(s.get(key), int)]
    rtti = validate_symbol_vtable_labels(symbols, key, image, prefix=RTTI_PREFIX)
    moves = permuted_rtti_moves(rtti.verdicts)
    corrections = []
    for index, rva in sorted(moves.items()):
        symbol, verdict = checked[index], rtti.verdicts[index]
        symbol[key] = rva
        rejected = symbol.get('rejected_offsets') or {}
        rejected.pop(key, None)
        if not rejected:
            symbol.pop('rejected_offsets', None)
        symbol.setdefault('corrected_offsets', {})[key] = verdict.rva
        attach_section(symbol, key, layout, declared_kind='label')
        corrections.append((rva, ids.get((verdict.name, verdict.rva), ''),
                            verdict.name, verdict.rva, verdict.decorated))
    confirmed = check_rtti_labels(
        [(name, rva, None) for rva, _id, name, _old, _rtti in corrections], image)
    if any(v.verdict != MATCH for v in confirmed.verdicts):
        raise RuntimeError('a corrected RTTI_ label is not RTTI-confirmed')
    dropped = [index for index in range(len(rtti.verdicts))
               if rtti.is_dropped_row(index) and index not in moves]
    rtti = VtableCheckResult(rtti.verdicts, dropped)
    results[key + ':rtti'] = rtti
    log('RTTI_ label check [{}]: {}'.format(key, rtti.summary()))
    if corrections:
        log('  + {} permuted RTTI_ labels moved to the TypeDescriptor of their '
            'own class (RTTI-confirmed there)'.format(len(corrections)))
    _report('vtable_labels_dropped_{}_rtti.csv'.format(key), rtti)
    if report_dir:
        _write_corrections(os.path.join(
            report_dir, 'rtti_labels_corrected_{}.csv'.format(key)), corrections)

    if any(isinstance(s.get(key), int) and str(s.get('n', '')).startswith('NiRTTI_')
           for s in symbols):
        nirtti = validate_symbol_vtable_labels(symbols, key, image, prefix='NiRTTI_')
        results[key + ':nirtti'] = nirtti
        log('NiRTTI_ label check [{}]: {}'.format(key, nirtti.summary()))
        _report('vtable_labels_dropped_{}_nirtti.csv'.format(key), nirtti)
    return results
