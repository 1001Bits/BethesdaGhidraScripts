"""Place ``RTTI_*`` labels in staged executables whose address library lacks their ID.

libxse/commonlibf4's ``IDs_RTTI.h`` lists the 1.11.x TypeDescriptor IDs (the
4.8M range: 1.11.191 / 1.11.221 / 1.11.240).  Fallout 4 NG 1.10.984 numbers the
same TypeDescriptors differently (2.76M range) and its database has none of the
1.11.x IDs, so ID resolution left every NG ``RTTI_`` label without an offset.

A TypeDescriptor names its own class (``.?AVActor@@``), so the label can be
carried across exactly.  A label is placed in a target executable only when

  * every staged sibling that places it by ID has, at that address, a
    TypeDescriptor naming the label's class (``compare_label`` MATCH), all with
    the same decorated name, and
  * the target holds exactly one TypeDescriptor with that decorated name, not
    already carrying another ``RTTI_`` label and claimed by no other label.

Per-build names (``<lambda_HASH>``, ``?A0x<hash>`` anonymous namespaces) never
recur verbatim and are simply not placed.
"""
from __future__ import annotations

import struct
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Mapping, Tuple

from vtable_label_check import MATCH, compare_label

RTTI_PREFIX = 'RTTI_'
_DECORATED = b'.?A'


def scan_type_descriptors(image) -> Dict[str, List[int]]:
    """``{decorated class name: [TypeDescriptor RVA, ...]}`` of one image.

    An x64 TypeDescriptor is ``{pVFTable, spare, char name[]}`` at an 8-byte
    aligned address; ``pVFTable`` is ``type_info``'s vftable for every
    descriptor of the image, i.e. the pointer most class names follow.
    """
    candidates = []
    votes = Counter()
    for rva, data in image.sections:
        pos = data.find(_DECORATED, 16)
        while pos >= 0:
            start = pos - 16
            if (rva + start) % 8 == 0 and data[pos - 8:pos] == bytes(8):
                end = data.find(b'\0', pos, pos + 4096)
                if end > pos:
                    vftable = struct.unpack_from('<Q', data, start)[0]
                    candidates.append((vftable, rva + start,
                                       data[pos:end].decode('latin-1')))
                    votes[vftable] += 1
            pos = data.find(_DECORATED, pos + 1)
    if not votes:
        return {}
    vftable = votes.most_common(1)[0][0]
    if not 0 < vftable - image.image_base < image.image_size:
        return {}
    out: Dict[str, List[int]] = defaultdict(list)
    for pointer, rva, name in candidates:
        if pointer == vftable:
            out[name].append(rva)
    return dict(out)


def _confirmed_name(symbol: dict, images: Mapping, sources: Iterable[str]):
    """``(decorated name, [source keys])`` all ID-placing siblings agree on."""
    names, keys = set(), []
    label_class = symbol['n'][len(RTTI_PREFIX):]
    for key in sources:
        rva = symbol.get(key)
        if not isinstance(rva, int):
            continue
        raw = images[key].read_cstring(rva + 16)
        text = raw.decode('latin-1') if raw and raw.startswith(_DECORATED) else None
        if text is None or compare_label(label_class, text)[0] != MATCH:
            return None, []          # a sibling that does not confirm it vetoes
        names.add(text)
        keys.append(key)
    if len(names) != 1:
        return None, []
    return names.pop(), keys


def port_rtti_labels(symbols: List[dict], images: Mapping, targets: Iterable[str],
                     sources: Iterable[str] = (), log=print) -> List[Tuple[dict, str]]:
    """Give ``RTTI_*`` labels an offset in every ``targets`` image lacking one.

    ``images`` maps runtime keys to ``SectionImage`` objects of staged
    executables; ``sources`` (default: all of them) supply the decorated
    names.  A placed symbol gets ``symbol[key]`` and
    ``ported_offsets[key] = 'rtti:<source keys>'``; a key the generator
    already rejected for that symbol is left alone.  Returns
    ``[(symbol, key)]`` so the caller classifies the new offsets.
    """
    sources = [key for key in (sources or images) if key in images]
    labels = [s for s in symbols if s.get('t') == 'label'
              and str(s.get('n', '')).startswith(RTTI_PREFIX)]
    named = {}
    for index, symbol in enumerate(labels):
        decorated, keys = _confirmed_name(symbol, images, sources)
        if decorated is not None:
            named[index] = (decorated, keys)

    placed: List[Tuple[dict, str]] = []
    for key in targets:
        image = images.get(key)
        if image is None:
            continue
        by_name = scan_type_descriptors(image)
        taken = {s[key] for s in labels if isinstance(s.get(key), int)}
        proposals = defaultdict(list)
        for index, (decorated, _keys) in named.items():
            symbol = labels[index]
            if key in symbol or key in (symbol.get('rejected_offsets') or {}):
                continue
            hits = by_name.get(decorated, ())
            if len(hits) == 1 and hits[0] not in taken:
                proposals[hits[0]].append(index)
        contested = 0
        for rva, indices in sorted(proposals.items()):
            if len(indices) != 1:
                contested += len(indices)
                continue
            symbol = labels[indices[0]]
            symbol[key] = rva
            symbol.setdefault('ported_offsets', {})[key] = (
                'rtti:' + '+'.join(named[indices[0]][1]))
            placed.append((symbol, key))
        log('RTTI_ labels placed by TypeDescriptor name [{}]: {} ({} TypeDescriptors '
            'scanned, {} contested left out)'.format(
                key, sum(1 for _s, k in placed if k == key),
                sum(len(rvas) for rvas in by_name.values()), contested))
    return placed
