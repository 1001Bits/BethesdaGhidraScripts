#!/usr/bin/env python3
"""Reconstructed type layouts for FalloutNV (``refs/fnv_type_layouts.json``).

Class sizes, own fields, direct bases, vtable presence and enum values for the
game's classes in the 32-bit MSVC layout, merged into the xNVSE clang types:
empty stubs are filled and missing types added, a real xNVSE layout is never
replaced.

Table shape (schema ``fnv-type-layouts-v1``)::

    {"structs": {"Actor": {"s": 436, "k": "class", "v": 1,
                           "b": [["MobileObject", 0], ...],
                           "f": [["m_pForm", 172, 4, "ptr:struct:Form"], ...],
                           "o": "HAVOK_SRC"}},
     "enums":   {"ENUM_FORM_ID": {"s": 4, "v": [["ENUM_FORM_ID_NO_FORM", 0], ...]}}}

``k`` defaults to ``struct``, ``v`` marks a polymorphic class, ``f`` holds the
class's own fields (name, offset, size, pipeline type) and ``b`` its direct
bases (name, offset); flatten_structs re-expands the inherited fields.  ``o``
names an item's own marker proving a non-Xbox origin: with the debug-symbols
switch off (``BGS_FNV_DEBUG_SYMBOLS=0``) only those items are merged, because
everything else may derive from the Xbox debug builds.

``m`` is present where the declared virtual-method order matches the class's
primary vtable in the executable (slot count, ancestors' slot counts, and no
method in a slot other than the one it is declared in): one index into the
file's ``slot_names`` per slot, -1 for a slot without a usable name.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Set, Tuple

REFS_DIR = Path(__file__).resolve().parent / 'refs'
LAYOUTS_PATH = REFS_DIR / 'fnv_type_layouts.json'
SCHEMA = 'fnv-type-layouts-v1'
CATEGORY = '/FalloutNV'

_SCALAR_FOR_SIZE = {1: 'u8', 2: 'u16', 4: 'i32', 8: 'i64'}


def _split_scopes(name: str):
    """'A::B<C::D>::E' -> ['A', 'B<C::D>', 'E']; '::' inside <> is kept."""
    parts, depth, current, i = [], 0, '', 0
    while i < len(name):
        char = name[i]
        if char == '<':
            depth += 1
        elif char == '>' and depth:
            depth -= 1
        if depth == 0 and name.startswith('::', i):
            parts.append(current)
            current = ''
            i += 2
            continue
        current += char
        i += 1
    parts.append(current)
    return [part for part in parts if part]


def _load_table(path: Path) -> dict:
    if not path.is_file():
        return {}
    table = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(table, dict) or table.get('schema') != SCHEMA:
        return {}
    return table


def load_layouts(path: Path = LAYOUTS_PATH,
                 debug_symbols: bool = True) -> Tuple[dict, dict]:
    """``(enums, structs)`` rows of the table; only marked items when off."""
    table = _load_table(path)
    enums = table.get('enums', {})
    structs = table.get('structs', {})
    if not debug_symbols:
        enums = {name: row for name, row in enums.items() if row.get('o')}
        structs = {name: row for name, row in structs.items() if row.get('o')}
    return enums, structs


def usable_type(desc: str, size: int, known_structs: Set[str],
                known_enums: Set[str]) -> str:
    """*desc* with every named type resolvable, else a generic of that size.

    A pointer to an unknown record is a plain pointer; a by-value record or
    enum that is not available decays to bytes of the field's size.
    """
    if desc.startswith(('bf:', 'bytes:')):
        return desc
    if desc.startswith('ptr:'):
        inner = usable_type(desc[4:], 0, known_structs, known_enums)
        if inner == 'ptr' or inner.startswith('bytes:'):
            return 'ptr'
        return 'ptr:' + inner
    if desc.startswith('arr:'):
        body = desc[4:]
        cut = body.rfind(':')
        elem, count = body[:cut], int(body[cut + 1:])
        elem_size = size // count if count else 0
        elem_desc = usable_type(elem, elem_size, known_structs, known_enums)
        if elem_desc.startswith('bytes:'):
            return 'bytes:{}'.format(size)
        return 'arr:{}:{}'.format(elem_desc, count)
    if desc.startswith('struct:'):
        if desc[7:] in known_structs:
            return desc
        return 'bytes:{}'.format(size)
    if desc.startswith('enum:'):
        name = desc[5:].rsplit(':', 1)[0] if desc[5:].rsplit(':', 1)[-1].isdigit() else desc[5:]
        if name in known_enums:
            return desc
        return _SCALAR_FOR_SIZE.get(size, 'bytes:{}'.format(size))
    return desc


def _record(name: str, row: dict, known_structs: Set[str],
            known_enums: Set[str]) -> dict:
    bases = [(base, offset) for base, offset in row.get('b', ())]
    return {
        'name': _split_scopes(name)[-1],
        'full_name': name,
        'record_kind': row.get('k', 'struct'),
        'size': row['s'],
        'category': CATEGORY,
        'fields': [{
            'name': field,
            'offset': offset,
            'size': size,
            'type': usable_type(desc, size, known_structs, known_enums),
        } for field, offset, size, desc in row.get('f', ())],
        'bases': [base for base, _offset in bases],
        'pdb_bases': bases,
        'has_vtable': bool(row.get('v')),
        'vmethods': {},
        'methods': {},
        '_overload_aliases': {},
        'pointer_size': 4,
    }


def _is_real_layout(existing: dict) -> bool:
    fields = [field for field in existing.get('fields', ())
              if not field.get('name', '').startswith('__vftable')]
    return bool(existing.get('size') and fields)


def merge_type_layouts(enums: dict, structs: dict, debug_symbols: bool = True,
                       path: Path = LAYOUTS_PATH) -> Dict[str, int]:
    """Merge the table into the pipeline dicts; returns the merge counts.

    Only fills gaps: an existing enum or real record stays as it is, an empty
    stub is replaced but keeps its AST methods.  Field types that name
    something unavailable (with the switch off, most types) decay to generics.
    """
    table_enums, table_structs = load_layouts(path, debug_symbols)
    known_structs = set(structs) | set(table_structs)
    known_enums = set(enums) | set(table_enums)
    stats = {'enums_added': 0, 'structs_added': 0, 'stubs_filled': 0,
             'real_kept': 0}
    for name, row in table_enums.items():
        if name in enums:
            continue
        enums[name] = {
            'name': _split_scopes(name)[-1],
            'full_name': name,
            'size': row['s'],
            'category': CATEGORY,
            'values': [tuple(value) for value in row['v']],
        }
        stats['enums_added'] += 1
    for name, row in table_structs.items():
        record = _record(name, row, known_structs, known_enums)
        existing = structs.get(name)
        if existing is None:
            structs[name] = record
            stats['structs_added'] += 1
        elif _is_real_layout(existing):
            stats['real_kept'] += 1
        else:
            for key in ('vmethods', 'methods', '_overload_aliases'):
                record[key] = existing.get(key, {}) or record[key]
            record['has_vtable'] = bool(existing.get('has_vtable') or row.get('v'))
            structs[name] = record
            stats['stubs_filled'] += 1
    if table_structs:
        from ghidra_import_gen import flatten_structs
        flatten_structs(structs)
    print('Reconstructed layouts merged: {enums_added} enums, {structs_added} '
          'structs added, {stubs_filled} stubs filled, {real_kept} real xNVSE '
          'layouts kept'.format(**stats))
    return stats


def merge_vtable_slots(structs: dict, vtable_structs: dict, debug_symbols: bool = True,
                       path: Path = LAYOUTS_PATH) -> int:
    """Add named vtable structs for classes whose slot order is proven.

    Only classes laid out from this table get one, never a real xNVSE class or
    one that already has a vtable struct.  The structs carry names only: kind
    ``named_slots`` keeps them out of the importer's vtable walk, which names
    and creates functions for ``primary`` tables.  Slot offsets use the 8-byte
    stride the generator expects.  Returns the number of vtable structs added.
    """
    table = _load_table(path)
    _enums, table_structs = load_layouts(path, debug_symbols)
    slot_names = table.get('slot_names', [])
    used = {vt.get('name') for vt in vtable_structs.values()}
    added = 0
    for name, row in table_structs.items():
        indexes = row.get('m')
        record = structs.get(name)
        if (not indexes or record is None or record.get('category') != CATEGORY
                or name in vtable_structs):
            continue
        vname = re.sub(r'[^0-9A-Za-z_]+', '_', name).strip('_') + '_vtbl'
        if vname in used:
            continue
        used.add(vname)
        seen = set()
        slots = []
        for slot, index in enumerate(indexes):
            offset = slot * 8
            method = slot_names[index] if index >= 0 else 'fn_{:03X}'.format(offset)
            if method in seen:              # overloads: one field name per slot
                method = '{}_{:03X}'.format(method, offset)
            seen.add(method)
            slots.append((offset, method, None, None))
        vtable_structs[name] = {
            'name': vname,
            'class_full_name': name,
            'category': CATEGORY,
            'slots': slots,
            'size': len(slots) * 8,
            'vtable_kind': 'named_slots',
            'subobject_offset': 0,
        }
        for field in record.get('fields', ()):
            if field.get('offset') == 0 and field.get('name') == '__vftable':
                field['type'] = 'vtblptr:' + vname
                break
        else:
            record['fields'].insert(0, {'name': '__vftable', 'offset': 0, 'size': 4,
                                        'type': 'vtblptr:' + vname})
        added += 1
    print('Named vtable structs added for {} classes'.format(added))
    return added
