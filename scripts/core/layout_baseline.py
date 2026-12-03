"""Layout regression baseline for generated CommonLib importers.

Regenerating an importer can silently change hundreds of struct, enum and
vtable layouts.  This module records what an importer would create and reports
what changed between two generations of it:

``snapshot``
    Reads a generated ``CommonLibImport_*.py`` WITHOUT executing it, like
    :mod:`generated_symbols`: only the literal assignment lines are located and
    decoded (``json``, or ``ast`` literals), and writes a compact,
    deterministic JSON summary to ``build/layout_baselines/<importer>.json``.
``diff``
    Compares two snapshots (or importers), prints a short summary per class of
    change and writes the full list to
    ``build/evidence/layout_diff/<importer>.<UTC stamp>.csv`` (never
    overwritten).

``run.py`` wraps each generation step in :func:`begin` / :func:`finish`: the
importer about to be rewritten is baselined first, the new one is diffed
against it afterwards.  The check is advisory and never blocks generation.

Command line::

    py scripts/core/layout_baseline.py snapshot [IMPORTER ...]
    py scripts/core/layout_baseline.py diff OLD NEW [--top N]

OLD and NEW are snapshot ``.json`` files or importer ``.py`` files.
"""

from __future__ import annotations

import argparse
import ast
import csv
import gc
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 'bgs-layout-baseline/1'

REPO_DIR = Path(__file__).resolve().parents[2]
IMPORTERS_DIR = REPO_DIR / 'ghidrascripts'
BASELINE_DIR = REPO_DIR / 'build' / 'layout_baselines'
DIFF_DIR = REPO_DIR / 'build' / 'evidence' / 'layout_diff'
TOP_N = 5

# Classes of change, in report order.
CATEGORIES = (
    'struct_added', 'struct_removed', 'struct_size_changed',
    'struct_alignment_changed', 'struct_kind_changed',
    'field_added', 'field_removed', 'field_renamed', 'field_moved',
    'field_type_changed', 'field_resized',
    'enum_added', 'enum_removed', 'enum_size_changed',
    'enum_value_added', 'enum_value_removed', 'enum_value_changed',
    'vtable_added', 'vtable_removed', 'vtable_slot_added',
    'vtable_slot_removed', 'vtable_slot_renamed', 'vtable_slot_moved',
    'count_changed',
)
REPORT_COLUMNS = ('category', 'owner', 'member', 'old', 'new', 'detail')

_MAPS = ('structs', 'enums', 'vtables')
_COUNT_KEYS = ('structs', 'struct_fields', 'enums', 'enum_values', 'vtables',
               'vtable_slots', 'symbols', 'fallback_symbols')

# Generated importer layout (see ghidra_import_gen.generate_script): each
# table is ``NAME = [`` + one ``    (...),`` line per entry + ``]`` at column 0,
# every other value one ``NAME = ...`` line.
_TABLES = ('VTABLES', 'ENUMS', 'STRUCTS')
_DECODED = ('VERSION', 'PROJECT_NAME', 'BGS_CLANG_VERSION', 'BGS_PROVENANCE')
# 10-20 MB JSON lines: only their record count is kept, so they are counted
# rather than decoded.  Each symbol record is a JSON object whose first key is
# "n"; a '{"n":' inside a string value would be escaped and cannot match.
_COUNTED = ('SYMBOLS', 'FALLBACK_SYMBOLS')
_SYMBOL_RECORD = b'{"n":'


# =====================================================================
#  Reading an importer (never executed)
# =====================================================================

def _literal(node):
    """Value of a literal AST node: constants, tuples, lists, signed numbers.

    Equivalent to ``ast.literal_eval`` for the shapes the generator emits,
    without its generic dispatch (the tables hold ~10 MB of literals).
    """
    kind = type(node)
    if kind is ast.Constant:
        return node.value
    if kind is ast.Tuple:
        return tuple([_literal(item) for item in node.elts])
    if kind is ast.List:
        return [_literal(item) for item in node.elts]
    if (kind is ast.UnaryOp and type(node.op) in (ast.USub, ast.UAdd)
            and type(node.operand) is ast.Constant
            and type(node.operand.value) in (int, float)):
        value = node.operand.value
        return -value if type(node.op) is ast.USub else value
    raise ValueError('not a plain literal: ' + type(node).__name__)


def _assignment_value(line):
    """Value of a generated ``NAME = ...`` line; ``x.loads('<json>')`` is decoded."""
    value = ast.parse(line).body[0].value
    if isinstance(value, ast.Call):
        func = value.func
        if (isinstance(func, ast.Attribute) and func.attr == 'loads'
                and len(value.args) == 1 and not value.keywords
                and isinstance(value.args[0], ast.Constant)
                and isinstance(value.args[0].value, str)):
            return json.loads(value.args[0].value)
        raise ValueError('unsupported generated assignment: ' + line[:80])
    return _literal(value)


_CODE_TO_JSON = str.maketrans('()', '[]')


def _plain_entries_as_json(texts):
    """Decode plain table entries (no backslash, no double quote) via ``json``.

    In such an entry every string is ``'...'`` with no quote inside, so
    splitting on ``'`` alternates code and string contents exactly.  Only the
    code parts are rewritten (tuples become lists, ``True``/``False``/``None``
    their JSON spellings); string contents are copied untouched.  This is the
    same value ``ast`` produces, at C speed instead of ~1 s per importer.
    """
    parts = ('[' + ','.join(texts) + ']').split("'")
    code = '\x00'.join(parts[0::2]).translate(_CODE_TO_JSON)
    code = code.replace('True', 'true').replace('False', 'false').replace('None', 'null')
    parts[0::2] = code.split('\x00')
    return json.loads('"'.join(parts))


def _decode_block(lines):
    """Entries of one table, given its lines between ``NAME = [`` and ``]``."""
    texts = []
    for line in lines:
        text = line.strip()
        if text:
            texts.append(text[:-1] if text.endswith(',') else text)
    plain = [i for i, text in enumerate(texts)
             if '\\' not in text and '"' not in text and '\x00' not in text]
    try:
        entries = [None] * len(texts)
        if plain:
            decoded = _plain_entries_as_json([texts[i] for i in plain])
            if len(decoded) != len(plain):
                raise ValueError('table lines do not hold one entry each')
            for i, value in zip(plain, decoded):
                entries[i] = value
        if len(plain) != len(texts):
            for i in sorted(set(range(len(texts))) - set(plain)):
                entries[i] = _literal(ast.parse(texts[i], mode='eval').body)
        return entries
    except (SyntaxError, ValueError):
        pass
    try:
        return [_literal(ast.parse(text, mode='eval').body) for text in texts]
    except (SyntaxError, ValueError):
        # Not one entry per line: decode the table as a whole.
        return list(ast.literal_eval('[' + '\n'.join(lines) + ']'))


def _line_span(data, prefix, exact=False):
    """``(start, end)`` of the first line that starts with ``prefix`` (column 0).

    With ``exact`` the line must be ``prefix`` alone.  ``end`` excludes the
    line break.  None when there is no such line.
    """
    pos = 0
    while True:
        if pos == 0 and data.startswith(prefix):
            start = 0
        else:
            found = data.find(b'\n' + prefix, pos)
            if found < 0:
                return None
            start = found + 1
        end = data.find(b'\n', start)
        if end < 0:
            end = len(data)
        if not exact or data[start:end].rstrip(b'\r') == prefix:
            return start, end
        pos = end


def read_importer(path):
    """``(sha256, size, values)`` of a generated importer, without running it.

    ``values`` maps the layout tables (STRUCTS, ENUMS, VTABLES) to their
    entries, the identity assignments (VERSION, BGS_PROVENANCE, ...) to their
    decoded values and SYMBOLS / FALLBACK_SYMBOLS to their record counts.  The
    file is sliced with ``bytes.find``; only the lines named here are decoded.
    An unterminated table or symbol line (a truncated file) is an error.
    """
    path = Path(path)
    data = path.read_bytes()
    values = {}
    was_enabled = gc.isenabled()
    gc.disable()   # hundreds of thousands of new containers; nothing to collect
    try:
        for name in _TABLES:
            span = _line_span(data, name.encode('ascii') + b' = [', exact=True)
            if span is None:
                continue
            close = data.find(b'\n]', span[1])
            if close < 0:
                raise ValueError('{}: the {} table is not terminated (truncated '
                                 'file?)'.format(path.name, name))
            body = data[span[1] + 1:close + 1].decode('utf-8')
            values[name] = _decode_block(body.splitlines())
        for name in _DECODED:
            span = _line_span(data, name.encode('ascii') + b' = ')
            if span is not None:
                line = data[span[0]:span[1]].decode('utf-8').rstrip('\r')
                values[name] = _assignment_value(line)
        if not (values.get('BGS_PROVENANCE') or {}).get('target_sha256'):
            span = _line_span(data, b'TARGET_MANIFESTS = ')
            if span is not None:
                line = data[span[0]:span[1]].decode('utf-8').rstrip('\r')
                values['TARGET_MANIFESTS'] = _assignment_value(line)
        for name in _COUNTED:
            span = _line_span(data, name.encode('ascii') + b' = ')
            if span is None:
                continue
            if not data[span[0]:span[1]].rstrip(b'\r').endswith(b')'):
                raise ValueError('{}: the {} line is incomplete (truncated '
                                 'file?)'.format(path.name, name))
            values[name] = data.count(_SYMBOL_RECORD, span[0], span[1])
    finally:
        if was_enabled:
            gc.enable()
    for required in ('STRUCTS', 'ENUMS'):
        if required not in values:
            raise ValueError('{}: no {} table; not a generated CommonLib '
                             'importer'.format(path.name, required))
    return hashlib.sha256(data).hexdigest(), len(data), values


# =====================================================================
#  Snapshot
# =====================================================================

def _unique_key(table, key):
    if key not in table:
        return key
    serial = 2
    while '{}#{}'.format(key, serial) in table:
        serial += 1
    return '{}#{}'.format(key, serial)


def _alignment(record):
    """Explicit alignment carried after the 8 standard STRUCTS columns, if any."""
    for extra in record[8:]:
        if isinstance(extra, int) and not isinstance(extra, bool):
            return extra
        if isinstance(extra, dict):
            for key in ('alignment', 'align'):
                if isinstance(extra.get(key), int):
                    return extra[key]
    return None


def _vtable_key(class_name, kind, offset):
    if kind == 'primary' and not offset:
        return class_name
    if kind in ('primary', 'secondary'):
        return '{}@{:#x}'.format(class_name, offset)
    return '{}@{}:{:#x}'.format(class_name, kind, offset)


def _pointer_size(values):
    """Slot stride of the vtables (4 on x86, 8 on x64), else the target's ABI."""
    for record in values.get('VTABLES') or []:
        slots = record[4]
        if len(slots) >= 2 and slots[1][0] - slots[0][0] in (4, 8):
            return slots[1][0] - slots[0][0]
    for manifest in values.get('TARGET_MANIFESTS') or []:
        if manifest.get('pointer_size') in (4, 8):
            return manifest['pointer_size']
    return 8


def build_snapshot(path, sha256, size, values):
    """The deterministic JSON-ready summary of decoded importer ``values``."""
    provenance = values.get('BGS_PROVENANCE') or {}
    targets = list(provenance.get('target_sha256') or [])
    if not targets:
        targets = [m['sha256'] for m in values.get('TARGET_MANIFESTS') or []
                   if m.get('sha256')]
    pointer_size = _pointer_size(values)

    structs = {}
    field_count = 0
    for record in values['STRUCTS']:
        full_name, kind, struct_size, fields = (
            record[1], record[2], record[3], record[5])
        entry = {'size': struct_size,
                 'fields': [[f[0], f[2], f[3], f[1]] for f in fields]}
        alignment = _alignment(record)
        if alignment is not None:
            entry['align'] = alignment
        if kind != 'struct':
            entry['kind'] = kind
        field_count += len(fields)
        structs[_unique_key(structs, full_name)] = entry

    enums = {}
    value_count = 0
    for record in values['ENUMS']:
        full_name, enum_size, members = record[1], record[2], record[4]
        enums[_unique_key(enums, full_name)] = {
            'size': enum_size, 'values': [[n, v] for n, v in members]}
        value_count += len(members)

    vtables = {}
    slot_count = 0
    for record in values.get('VTABLES') or []:
        name, class_name, vt_size, slots = (
            record[0], record[1], record[2], record[4])
        kind = record[5] if len(record) > 5 else 'primary'
        offset = record[6] if len(record) > 6 else 0
        vtables[_unique_key(vtables, _vtable_key(class_name, kind, offset))] = {
            'name': name, 'kind': kind, 'offset': offset, 'size': vt_size,
            'slots': [[slot[0] // pointer_size, slot[1]] for slot in slots]}
        slot_count += len(slots)

    counts = {
        'structs': len(structs), 'struct_fields': field_count,
        'enums': len(enums), 'enum_values': value_count,
        'vtables': len(vtables), 'vtable_slots': slot_count,
        'symbols': values.get('SYMBOLS', 0),
        'fallback_symbols': values.get('FALLBACK_SYMBOLS', 0),
    }
    return {
        'schema': SCHEMA,
        'importer': Path(path).name,
        'importer_sha256': sha256,
        'importer_bytes': size,
        'version': values.get('VERSION'),
        'project': values.get('PROJECT_NAME'),
        'clang_version': values.get('BGS_CLANG_VERSION'),
        'release_id': provenance.get('release_id'),
        'provenance_id': provenance.get('provenance_id'),
        'target_sha256': targets,
        'pointer_size': pointer_size,
        'counts': counts,
        'structs': structs,
        'enums': enums,
        'vtables': vtables,
    }


def snapshot(importer_path):
    """Snapshot one generated importer (read, never executed)."""
    sha256, size, values = read_importer(importer_path)
    return build_snapshot(importer_path, sha256, size, values)


def _encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'))


def dumps_snapshot(snap):
    """Deterministic JSON text: header keys first, one table entry per line.

    One line per struct/enum/vtable keeps the file grep-able and makes a plain
    text diff of two baselines readable.
    """
    keys = [k for k in snap if k not in _MAPS] + [k for k in _MAPS if k in snap]
    lines = ['{']
    for i, key in enumerate(keys):
        comma = ',' if i < len(keys) - 1 else ''
        value = snap[key]
        if key in _MAPS:
            lines.append(json.dumps(key) + ': {')
            items = sorted(value.items())
            for j, (name, entry) in enumerate(items):
                lines.append(json.dumps(name, ensure_ascii=False) + ': ' +
                             _encode(entry) + (',' if j < len(items) - 1 else ''))
            lines.append('}' + comma)
        else:
            lines.append(json.dumps(key) + ': ' + _encode(value) + comma)
    lines.append('}')
    return '\n'.join(lines) + '\n'


def write_snapshot(snap, path):
    """Atomically write ``snap`` to ``path``."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.tmp')
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(dumps_snapshot(snap))
    os.replace(tmp, path)
    return path


def load_snapshot(path):
    with open(path, encoding='utf-8') as f:
        snap = json.load(f)
    if snap.get('schema') != SCHEMA:
        raise ValueError('{}: not a {} snapshot'.format(path, SCHEMA))
    return snap


def read_header(path, max_lines=64):
    """The header keys of a snapshot written by :func:`write_snapshot`.

    Reads only the first lines, so the freshness check before a generation
    step does not decode megabytes of layout tables.
    """
    header = {}
    with open(path, encoding='utf-8') as f:
        for _ in range(max_lines):
            line = f.readline()
            if not line:
                break
            text = line.strip()
            if text == '{':
                continue
            if text.endswith(': {'):
                break
            try:
                header.update(json.loads('{' + text.rstrip(',') + '}'))
            except ValueError:
                break
    return header


def load_any(path):
    """A snapshot from a ``.json`` baseline or straight from an importer."""
    path = Path(path)
    if path.suffix.lower() == '.json':
        return load_snapshot(path)
    return snapshot(path)


def baseline_path(importer_path, baseline_dir=None):
    return Path(baseline_dir or BASELINE_DIR) / (Path(importer_path).stem + '.json')


# =====================================================================
#  Diff
# =====================================================================

def _hex(value):
    return '{:#x}'.format(value) if isinstance(value, int) else str(value)


def _delta(old, new):
    if isinstance(old, int) and isinstance(new, int):
        change = new - old
        return '{}{:#x}'.format('+' if change >= 0 else '-', abs(change))
    return ''


def _keyed(items, key_index):
    """``{name: item}``; repeated names get ``#2``, ``#3`` suffixes in order."""
    out = {}
    for item in items:
        out[_unique_key(out, item[key_index])] = item
    return out


def _pair_renames(removed, added, position):
    """Pair a lone removal with a lone addition at the same position."""
    by_old, by_new = {}, {}
    for name, item in removed.items():
        by_old.setdefault(position(item), []).append(name)
    for name, item in added.items():
        by_new.setdefault(position(item), []).append(name)
    pairs = []
    for where in sorted(set(by_old) & set(by_new)):
        if len(by_old[where]) == 1 and len(by_new[where]) == 1:
            pairs.append((by_old[where][0], by_new[where][0]))
    return pairs


def _diff_fields(owner, old_fields, new_fields, rows):
    old = _keyed(old_fields, 0)
    new = _keyed(new_fields, 0)
    removed = {n: f for n, f in old.items() if n not in new}
    added = {n: f for n, f in new.items() if n not in old}
    renamed = _pair_renames(removed, added, lambda f: f[1])
    compared = [(n, old[n], new[n]) for n in old if n in new]
    for old_name, new_name in renamed:
        f_old, f_new = removed.pop(old_name), added.pop(new_name)
        rows.append(('field_renamed', owner, new_name, old_name, new_name,
                     'at ' + _hex(f_new[1])))
        compared.append((new_name, f_old, f_new))
    for name, f in removed.items():
        rows.append(('field_removed', owner, name, '{} {}'.format(_hex(f[1]), f[3]),
                     '', 'size ' + _hex(f[2])))
    for name, f in added.items():
        rows.append(('field_added', owner, name, '',
                     '{} {}'.format(_hex(f[1]), f[3]), 'size ' + _hex(f[2])))
    for name, f_old, f_new in sorted(compared, key=lambda c: (c[2][1], c[0])):
        if f_old[1] != f_new[1]:
            rows.append(('field_moved', owner, name, _hex(f_old[1]),
                         _hex(f_new[1]), _delta(f_old[1], f_new[1])))
        if f_old[3] != f_new[3]:
            detail = 'at ' + _hex(f_new[1])
            if f_old[2] != f_new[2]:
                detail += ', size {} -> {}'.format(_hex(f_old[2]), _hex(f_new[2]))
            rows.append(('field_type_changed', owner, name, f_old[3], f_new[3], detail))
        elif f_old[2] != f_new[2]:
            rows.append(('field_resized', owner, name, _hex(f_old[2]),
                         _hex(f_new[2]), 'at ' + _hex(f_new[1])))


def _diff_structs(old, new, rows):
    for name in sorted(old.keys() - new.keys()):
        st = old[name]
        rows.append(('struct_removed', name, '', _hex(st['size']), '',
                     '{} fields'.format(len(st['fields']))))
    for name in sorted(new.keys() - old.keys()):
        st = new[name]
        rows.append(('struct_added', name, '', '', _hex(st['size']),
                     '{} fields'.format(len(st['fields']))))
    for name in sorted(old.keys() & new.keys()):
        a, b = old[name], new[name]
        if a == b:
            continue
        if a['size'] != b['size']:
            rows.append(('struct_size_changed', name, '', _hex(a['size']),
                         _hex(b['size']), _delta(a['size'], b['size'])))
        if a.get('align') != b.get('align'):
            rows.append(('struct_alignment_changed', name, '',
                         _hex(a.get('align', '')), _hex(b.get('align', '')), ''))
        if a.get('kind', 'struct') != b.get('kind', 'struct'):
            rows.append(('struct_kind_changed', name, '', a.get('kind', 'struct'),
                         b.get('kind', 'struct'), ''))
        if a['fields'] != b['fields']:
            _diff_fields(name, a['fields'], b['fields'], rows)


def _signed(value, size):
    """Enum value as the signed integer of its storage width.

    The generator once emitted ``4294967295`` where it now emits ``-1`` for a
    4-byte enum; both are the same constant and must not count as a change.
    """
    if not isinstance(value, int) or not isinstance(size, int) or not 1 <= size <= 8:
        return value
    bits = 8 * size
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _diff_enums(old, new, rows):
    for name in sorted(old.keys() - new.keys()):
        rows.append(('enum_removed', name, '', _hex(old[name]['size']), '',
                     '{} values'.format(len(old[name]['values']))))
    for name in sorted(new.keys() - old.keys()):
        rows.append(('enum_added', name, '', '', _hex(new[name]['size']),
                     '{} values'.format(len(new[name]['values']))))
    for name in sorted(old.keys() & new.keys()):
        a, b = old[name], new[name]
        if a == b:
            continue
        if a['size'] != b['size']:
            rows.append(('enum_size_changed', name, '', _hex(a['size']),
                         _hex(b['size']), ''))
        va, vb = _keyed(a['values'], 0), _keyed(b['values'], 0)
        for member in va:
            if member not in vb:
                rows.append(('enum_value_removed', name, member, str(va[member][1]), '', ''))
        for member in vb:
            if member not in va:
                rows.append(('enum_value_added', name, member, '', str(vb[member][1]), ''))
            elif (_signed(va[member][1], a['size'])
                    != _signed(vb[member][1], b['size'])):
                rows.append(('enum_value_changed', name, member,
                             str(va[member][1]), str(vb[member][1]), ''))


def _diff_vtables(old, new, rows):
    for name in sorted(old.keys() - new.keys()):
        rows.append(('vtable_removed', name, '', '', '',
                     '{} slots'.format(len(old[name]['slots']))))
    for name in sorted(new.keys() - old.keys()):
        rows.append(('vtable_added', name, '', '', '',
                     '{} slots'.format(len(new[name]['slots']))))
    for name in sorted(old.keys() & new.keys()):
        a, b = old[name]['slots'], new[name]['slots']
        if a == b:
            continue
        sa, sb = _keyed(a, 1), _keyed(b, 1)
        removed = {n: s for n, s in sa.items() if n not in sb}
        added = {n: s for n, s in sb.items() if n not in sa}
        for old_name, new_name in _pair_renames(removed, added, lambda s: s[0]):
            index = added.pop(new_name)[0]
            removed.pop(old_name)
            rows.append(('vtable_slot_renamed', name, new_name, old_name, new_name,
                         'slot {}'.format(index)))
        for slot_name, slot in removed.items():
            rows.append(('vtable_slot_removed', name, slot_name,
                         'slot {}'.format(slot[0]), '', ''))
        for slot_name, slot in added.items():
            rows.append(('vtable_slot_added', name, slot_name, '',
                         'slot {}'.format(slot[0]), ''))
        for slot_name, slot in sa.items():
            if slot_name in sb and sb[slot_name][0] != slot[0]:
                change = sb[slot_name][0] - slot[0]
                rows.append(('vtable_slot_moved', name, slot_name,
                             'slot {}'.format(slot[0]),
                             'slot {}'.format(sb[slot_name][0]),
                             '{:+d}'.format(change)))


def diff_snapshots(old, new):
    """Every change from ``old`` to ``new`` as ``REPORT_COLUMNS`` tuples."""
    rows = []
    _diff_structs(old.get('structs', {}), new.get('structs', {}), rows)
    _diff_enums(old.get('enums', {}), new.get('enums', {}), rows)
    _diff_vtables(old.get('vtables', {}), new.get('vtables', {}), rows)
    old_counts, new_counts = old.get('counts', {}), new.get('counts', {})
    for key in _COUNT_KEYS:
        if old_counts.get(key) != new_counts.get(key):
            a, b = old_counts.get(key), new_counts.get(key)
            change = '{:+d}'.format(b - a) if isinstance(a, int) and isinstance(b, int) else ''
            rows.append(('count_changed', key, '', str(a), str(b), change))
    order = {category: i for i, category in enumerate(CATEGORIES)}
    # Stable: within a class, rows keep owner order and field/slot order.
    rows.sort(key=lambda row: order[row[0]])
    return rows


def _short(sha):
    return sha[:12] if isinstance(sha, str) else str(sha)


def _identity(snap):
    targets = snap.get('target_sha256') or []
    shown = _short(targets[0]) if targets else '?'
    if len(targets) > 1:
        shown += '+{}'.format(len(targets) - 1)
    return '{} target {}'.format(snap.get('release_id') or '?', shown)


def _label(row):
    _category, owner, member, old, new, detail = row
    label = owner + ('::' + member if member else '')
    if old and new:
        text = '{}  {} -> {}'.format(label, old, new)
    else:
        text = '{}  {}'.format(label, old or new) if (old or new) else label
    return text + ('  ({})'.format(detail) if detail else '')


def format_summary(old, new, rows, top=TOP_N, report=None):
    """Short human summary: counts per class of change, top ``top`` examples."""
    lines = ['  Layout check: {}  ({} -> {})'.format(
        new.get('importer'), _identity(old), _identity(new))]
    if set(old.get('target_sha256') or ()) != set(new.get('target_sha256') or ()):
        lines.append('    NOTE: the target executable differs; layout changes are expected.')
    oc, nc = old.get('counts', {}), new.get('counts', {})
    parts = []
    for key in ('structs', 'enums', 'vtables', 'symbols'):
        a, b = oc.get(key), nc.get(key)
        parts.append('{} {}'.format(key, b) if a == b else
                     '{} {} -> {}'.format(key, a, b))
    lines.append('    ' + ', '.join(parts))
    layout_rows = [row for row in rows if row[0] != 'count_changed']
    if not layout_rows:
        lines.append('    no layout changes')
    grouped = {}
    for row in layout_rows:
        grouped.setdefault(row[0], []).append(row)
    for category in CATEGORIES:
        items = grouped.get(category)
        if not items:
            continue
        owners = len({row[1] for row in items})
        lines.append('    {:<26}{:>7}  in {} {}'.format(
            category, len(items), owners,
            'type' if owners == 1 else 'types'))
        for row in items[:top]:
            lines.append('        ' + _label(row))
        if len(items) > top:
            lines.append('        ... and {} more'.format(len(items) - top))
    if report:
        lines.append('    Full report: {}'.format(report))
    return lines


def write_report(rows, stem, old=None, new=None, evidence_dir=None, now=None):
    """Write ``rows`` to ``<evidence_dir>/<stem>.<UTC stamp>.csv``; never overwrites."""
    evidence_dir = Path(evidence_dir or DIFF_DIR)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = (now or datetime.now(timezone.utc)).strftime('%Y%m%dT%H%M%SZ')
    serial = 1
    while True:
        suffix = '' if serial == 1 else '-{}'.format(serial)
        path = evidence_dir / '{}.{}{}.csv'.format(stem, stamp, suffix)
        try:
            handle = open(path, 'x', encoding='utf-8', newline='')
        except FileExistsError:
            serial += 1
            continue
        break
    with handle:
        writer = csv.writer(handle)
        writer.writerow(REPORT_COLUMNS)
        for key in ('importer_sha256', 'release_id', 'provenance_id'):
            writer.writerow(('snapshot', key, '', (old or {}).get(key) or '',
                             (new or {}).get(key) or '', ''))
        writer.writerow(('snapshot', 'target_sha256', '',
                         ' '.join((old or {}).get('target_sha256') or []),
                         ' '.join((new or {}).get('target_sha256') or []), ''))
        writer.writerows(rows)
    return path


def compare(old, new, top=TOP_N, evidence_dir=None, out=print, write=True):
    """Diff two snapshots, print the summary, write the report if anything changed."""
    rows = diff_snapshots(old, new)
    report = None
    if rows and write:
        report = write_report(rows, Path(new.get('importer') or 'importer').stem,
                              old, new, evidence_dir)
    for line in format_summary(old, new, rows, top, report):
        out(line)
    return rows, report


# =====================================================================
#  Generation hook (run.py)
# =====================================================================

def importers_for(game, only_version=None, importers_dir=None):
    """Importer paths a generation step for ``game`` may rewrite."""
    from version_catalog import IMPORTER_ALIASES, VERSION_CATALOG, generation_target
    importers_dir = Path(importers_dir or IMPORTERS_DIR)
    names = [entry[4] for entry in VERSION_CATALOG] + sorted(IMPORTER_ALIASES)
    paths = []
    for name in names:
        target = generation_target(name)
        if target is None or target[0] != game:
            continue
        if only_version and target[1] is not None and target[1] != only_version:
            continue
        paths.append(importers_dir / name)
    return paths


def _stat(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_size, st.st_mtime_ns


def _file_sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _warn(out, what, exc):
    out('  WARNING: layout check {}: {}: {}'.format(what, type(exc).__name__, exc))


def begin(importer_paths, baseline_dir=None, out=print):
    """Baseline every existing importer a generation step is about to rewrite.

    A baseline already recording the importer's exact SHA-256 is reused; any
    other existing importer is snapshotted now, before it is overwritten.
    Returns the state :func:`finish` needs.  Never raises for one importer.
    """
    baseline_dir = Path(baseline_dir or BASELINE_DIR)
    state = []
    for path in importer_paths:
        path = Path(path)
        item = {'path': path, 'stat': _stat(path), 'previous': None,
                'previous_sha256': None}
        if item['stat'] is not None:
            target = baseline_path(path, baseline_dir)
            try:
                sha = _file_sha256(path)
                try:
                    header = read_header(target) if target.is_file() else {}
                except (OSError, ValueError):
                    header = {}   # unreadable baseline: rebuild it
                if header.get('schema') != SCHEMA or header.get('importer_sha256') != sha:
                    write_snapshot(snapshot(path), target)
                item['previous'] = target
                item['previous_sha256'] = sha
            except Exception as exc:  # advisory: never block generation
                _warn(out, 'baseline of ' + path.name + ' skipped', exc)
        state.append(item)
    return {'baseline_dir': baseline_dir, 'importers': state}


def finish(state, evidence_dir=None, top=TOP_N, out=print):
    """Diff each rewritten importer against its baseline and keep the new one.

    The new snapshot becomes ``<importer>.json``; the one it replaced is kept
    as ``<importer>.previous.json``.  Never raises for one importer.
    """
    if not state:
        return []
    baseline_dir = Path(state['baseline_dir'])
    results = []
    for item in state['importers']:
        path = item['path']
        now = _stat(path)
        if now is None or now == item['stat']:
            continue  # not (re)generated by this step
        try:
            new = snapshot(path)
            if new['importer_sha256'] == item['previous_sha256']:
                out('  Layout check: {}  regenerated byte-identical'.format(path.name))
                continue
            target = baseline_path(path, baseline_dir)
            if item['previous'] is not None and Path(item['previous']).is_file():
                old = load_snapshot(item['previous'])
                rows, report = compare(old, new, top, evidence_dir, out)
                os.replace(target, target.with_name(path.stem + '.previous.json'))
                results.append((path, rows, report))
            else:
                c = new['counts']
                out('  Layout baseline created for {} ({} structs, {} enums, '
                    '{} vtables)'.format(path.name, c['structs'], c['enums'],
                                         c['vtables']))
                results.append((path, None, None))
            write_snapshot(new, target)
        except Exception as exc:  # advisory: never block generation
            _warn(out, 'of ' + path.name + ' skipped', exc)
    return results


# =====================================================================
#  Command line
# =====================================================================

def _cmd_snapshot(args):
    paths = [Path(p) for p in args.importers] or sorted(
        IMPORTERS_DIR.glob('CommonLibImport_*.py'))
    if not paths:
        print('No importers found in ' + str(IMPORTERS_DIR))
        return 1
    failed = 0
    for path in paths:
        started = time.perf_counter()
        try:
            snap = snapshot(path)
            target = write_snapshot(snap, baseline_path(path, args.baseline_dir))
        except Exception as exc:
            print('  {}: FAILED {}: {}'.format(path.name, type(exc).__name__, exc))
            failed += 1
            continue
        c = snap['counts']
        print('  {:<32} {:>6} structs {:>5} enums {:>5} vtables  {:>5.2f}s  -> {}'.format(
            path.name, c['structs'], c['enums'], c['vtables'],
            time.perf_counter() - started, target))
    return 1 if failed else 0


def _cmd_diff(args):
    old = load_any(args.old)
    new = load_any(args.new)
    compare(old, new, args.top, args.evidence_dir, print, write=not args.no_report)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Layout regression baseline for generated CommonLib importers.')
    sub = parser.add_subparsers(dest='command', required=True)
    p_snap = sub.add_parser('snapshot', help='write layout baselines')
    p_snap.add_argument('importers', nargs='*',
                        help='importer .py files (default: ghidrascripts/CommonLibImport_*.py)')
    p_snap.add_argument('--baseline-dir', type=Path, default=BASELINE_DIR)
    p_diff = sub.add_parser('diff', help='compare two snapshots or importers')
    p_diff.add_argument('old', help='previous snapshot .json or importer .py')
    p_diff.add_argument('new', help='current snapshot .json or importer .py')
    p_diff.add_argument('--top', type=int, default=TOP_N,
                        help='examples shown per class of change')
    p_diff.add_argument('--evidence-dir', type=Path, default=DIFF_DIR)
    p_diff.add_argument('--no-report', action='store_true',
                        help='print the summary only')
    args = parser.parse_args(argv)
    if args.command == 'snapshot':
        return _cmd_snapshot(args)
    return _cmd_diff(args)


if __name__ == '__main__':
    sys.exit(main())
