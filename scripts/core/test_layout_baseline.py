"""Layout regression baseline: snapshot, diff, report and the generation hook."""

import ast
import json
import os
import sys
from datetime import datetime, timezone

import pytest

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _CORE_DIR)

import ghidra_import_gen as gen  # noqa: E402
import layout_baseline as lb  # noqa: E402

CAT = '/CommonLibTest/RE'


def _struct(full_name, fields=(), size=8, kind='struct', *extra):
    return (full_name.split('::')[-1], full_name, kind, size, CAT,
            list(fields), [], False) + tuple(extra)


def _enum(full_name, values, size=4):
    return (full_name.split('::')[-1], full_name, size, CAT, list(values))


def _vtable(class_name, slot_names, kind='primary', offset=0):
    leaf = class_name.split('::')[-1]
    name = leaf + '_vtbl' + ('_{}'.format(offset) if offset else '')
    slots = [(8 * i, slot, 'void', []) for i, slot in enumerate(slot_names)]
    return (name, class_name, 8 * len(slots), CAT, slots, kind, offset)


BASE_STRUCTS = [
    _struct('RE::Actor', [('__vftable', 'vtblptr:Actor_vtbl', 0, 8),
                          ('health', 'f32', 8, 4),
                          ('flags', 'u32', 12, 4),
                          ('unk10', 'u64', 16, 8)], size=0x18),
    _struct('RE::Gone', [('x', 'u32', 0, 4)], size=4),
    _struct('RE::Union', [('a', 'u32', 0, 4), ('b', 'f32', 0, 4)], 4, 'union'),
]
BASE_ENUMS = [
    _enum('RE::Flags', [('kNone', 0), ('kAll', 4294967295), ('kOld', 2)]),
    _enum('RE::Small', [('kA', 1)], size=1),
]
BASE_VTABLES = [
    _vtable('RE::Actor', ['~Actor', 'Update', 'Load', 'Save']),
    _vtable('RE::Actor', ['~Actor', 'HasKeyword'], 'secondary', 0x68),
]


def _importer_text(structs=BASE_STRUCTS, enums=BASE_ENUMS, vtables=BASE_VTABLES,
                   symbols=3, release='v1.0.0', targets=('a' * 64,),
                   newline='\n'):
    """A generated-importer look-alike whose top level refuses to run."""
    provenance = {'release_id': release, 'provenance_id': 'p' * 64,
                  'target_sha256': sorted(targets)}
    manifests = [{'sha256': t, 'pointer_size': 8} for t in targets]
    symbol_list = [{'n': 'F{}'.format(i), 't': 'func'} for i in range(symbols)]
    lines = [
        '# Ghidra import script: C++ types + symbols',
        "raise SystemExit('a layout snapshot must never execute an importer')",
        "VERSION = 'test'",
        "PROJECT_NAME = 'CommonLibTest'",
        'import json as _json_target',
        'TARGET_MANIFESTS = _json_target.loads({!r})'.format(json.dumps(manifests)),
        'BGS_PROVENANCE = _json_target.loads({!r})'.format(json.dumps(provenance)),
        "BGS_CLANG_VERSION = '20.1.8'",
        '',
        'VTABLES = [', *('    {!r},'.format(v) for v in vtables), ']', '',
        'ENUMS = [', *('    {!r},'.format(e) for e in enums), ']', '',
        'STRUCTS = [', *('    {!r},'.format(s) for s in structs), ']', '',
        'import json as _json_sym',
        'SYMBOLS = _json_sym.loads({!r})'.format(
            json.dumps(symbol_list, separators=(',', ':'))),
        '',
        'import json as _json',
        "FALLBACK_SYMBOLS = _json.loads('[]')",
        '',
        'def run():',
        "    STRUCTS = ['indented code is not a table']",
        'run()',
    ]
    return newline.join(lines) + newline


def _write(path, **kwargs):
    newline = kwargs.pop('newline', '\n')
    path.write_bytes(_importer_text(newline=newline, **kwargs).encode('utf-8'))
    return path


# --------------------------------------------------------------- snapshot
def test_snapshot_reads_what_the_real_generator_writes(tmp_path):
    """Drive generate_script itself, so a format drift breaks this test."""
    manifest = {
        'schema': 1, 'sha256': 'c' * 64, 'file_size': 0x4000,
        'pointer_size': 8, 'image_base': 0x140000000, 'image_size': 0x10000,
        'sections': [{'name': '.text', 'rva': 0x1000, 'virtual_size': 0x4000,
                      'raw_size': 0x4000, 'executable': True}],
        'anchors': [{'rva': 0x1000, 'bytes': '90' * 16}],
        'function_starts': [],
    }
    structs = {
        'RE::Actor': {'name': 'Actor', 'full_name': 'RE::Actor',
                      'record_kind': 'class', 'size': 0x18, 'category': CAT,
                      'fields': [{'name': 'health', 'type': 'f32', 'offset': 8, 'size': 4},
                                 {'name': '__vftable', 'type': 'vtblptr:Actor_vtbl',
                                  'offset': 0, 'size': 8}],
                      'bases': [], 'has_vtable': True},
    }
    enums = {'RE::Flags': {'name': 'Flags', 'full_name': 'RE::Flags', 'size': 4,
                           'category': CAT, 'values': [('kAll', 0xFFFFFFFF), ('kOne', 1)]}}
    vtables = {
        'Actor_vtbl': {'name': 'Actor_vtbl', 'class_full_name': 'RE::Actor',
                       'size': 16, 'category': CAT,
                       'slots': [(0, '~Actor', 'void', []), (8, 'Update', 'void', [])]},
        'Actor_vtbl_104': {'name': 'Actor_vtbl_104', 'class_full_name': 'RE::Actor',
                           'size': 8, 'category': CAT,
                           'slots': [(0, 'HasKeyword', 'bool', [])],
                           'vtable_kind': 'secondary', 'subobject_offset': 104},
    }
    output = tmp_path / 'CommonLibImport_Test.py'
    gen.generate_script(enums, structs, vtables, str(output), 'ae',
                        json.dumps([{'n': 'A::B', 't': 'func', 'a': 0x1000}]),
                        project_name='CommonLibTest', target_manifest=manifest)

    snap = lb.snapshot(output)

    assert snap['importer'] == 'CommonLibImport_Test.py'
    assert snap['target_sha256'] == ['c' * 64]
    assert snap['version'] == 'ae' and snap['project'] == 'CommonLibTest'
    assert snap['structs']['RE::Actor'] == {
        'size': 0x18, 'kind': 'class',
        'fields': [['__vftable', 0, 8, 'vtblptr:Actor_vtbl'], ['health', 8, 4, 'f32']]}
    assert snap['enums']['RE::Flags'] == {
        'size': 4, 'values': [['kAll', 0xFFFFFFFF], ['kOne', 1]]}
    assert snap['vtables']['RE::Actor']['slots'] == [[0, '~Actor'], [1, 'Update']]
    assert snap['vtables']['RE::Actor@0x68']['slots'] == [[0, 'HasKeyword']]
    assert snap['counts']['symbols'] == 1
    assert snap['pointer_size'] == 8


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_snapshot_never_executes_the_importer(tmp_path, newline):
    path = _write(tmp_path / 'CommonLibImport_SF.py', newline=newline)
    snap = lb.snapshot(path)          # the importer's top level would raise
    assert snap['release_id'] == 'v1.0.0'
    assert snap['target_sha256'] == ['a' * 64]
    assert snap['structs']['RE::Actor']['fields'][1] == ['health', 8, 4, 'f32']
    assert snap['structs']['RE::Union']['kind'] == 'union'
    assert snap['vtables']['RE::Actor@0x68']['slots'] == [[0, '~Actor'], [1, 'HasKeyword']]
    assert snap['counts'] == {
        'structs': 3, 'struct_fields': 7, 'enums': 2, 'enum_values': 4,
        'vtables': 2, 'vtable_slots': 6, 'symbols': 3, 'fallback_symbols': 0}


def _norm(value):
    if isinstance(value, (list, tuple)):
        return [_norm(item) for item in value]
    return value


PLAIN_ENTRIES = [
    ('operator()', 'RE::Foo<(1 > 0)>', 'struct', 0, CAT, [], [], False),
    ('True False None', 'café', None, True, -5, 1 << 70, [(), [1, -2], ('a', 'b')]),
]


def test_plain_table_lines_decode_without_the_python_parser(monkeypatch):
    lines = ['    {!r},'.format(e) for e in PLAIN_ENTRIES]
    expected = _norm([ast.literal_eval(repr(e)) for e in PLAIN_ENTRIES])

    def no_parser(*_args, **_kwargs):
        raise AssertionError('plain entries must take the json fast path')

    monkeypatch.setattr(lb.ast, 'parse', no_parser)
    assert _norm(lb._decode_block(lines)) == expected


@pytest.mark.parametrize('extra', [
    ("it's", 'a\\b', 'tab\tnew\nline', '\x00', '"q"', 'mixed \'"'),  # escapes
    ('x', ('one-tuple',)),                                            # not JSON-able
])
def test_table_lines_with_escapes_decode_like_literal_eval(extra):
    entries = PLAIN_ENTRIES + [extra]
    lines = ['    {!r},'.format(e) for e in entries]
    assert _norm(lb._decode_block(lines)) == _norm(
        [ast.literal_eval(repr(e)) for e in entries])


def test_alignment_is_kept_when_the_generator_emits_it(tmp_path):
    structs = [_struct('RE::Aligned', [('v', 'u64', 0, 8)], 16, 'struct', 16)]
    snap = lb.snapshot(_write(tmp_path / 'CommonLibImport_SF.py', structs=structs))
    assert snap['structs']['RE::Aligned']['align'] == 16
    assert 'align' not in lb.snapshot(_write(tmp_path / 'b.py'))['structs']['RE::Actor']


def test_snapshot_file_is_deterministic_and_its_header_cheap(tmp_path):
    snap = lb.snapshot(_write(tmp_path / 'CommonLibImport_SF.py'))
    first = lb.write_snapshot(snap, tmp_path / 'one.json')
    second = lb.write_snapshot(lb.load_snapshot(first), tmp_path / 'two.json')
    assert first.read_bytes() == second.read_bytes()
    assert json.loads(first.read_text(encoding='utf-8')) == snap
    header = lb.read_header(first)
    assert header['schema'] == lb.SCHEMA
    assert header['importer_sha256'] == snap['importer_sha256']
    assert 'structs' not in header
    # one table entry per line keeps the baseline grep-able
    assert any(line.startswith('"RE::Actor": {') for line in
               first.read_text(encoding='utf-8').splitlines())


def test_truncated_importer_is_rejected(tmp_path):
    text = _importer_text()
    cut_table = tmp_path / 'table.py'
    cut_table.write_text(text[:text.index("'RE::Union'")], encoding='utf-8')
    with pytest.raises(ValueError, match='STRUCTS table is not terminated'):
        lb.snapshot(cut_table)
    cut_symbols = tmp_path / 'symbols.py'
    cut_symbols.write_text(text[:text.index('"n":"F1"')], encoding='utf-8')
    with pytest.raises(ValueError, match='SYMBOLS line is incomplete'):
        lb.snapshot(cut_symbols)
    not_importer = tmp_path / 'other.py'
    not_importer.write_text("print('hello')\n", encoding='utf-8')
    with pytest.raises(ValueError, match='not a generated CommonLib importer'):
        lb.snapshot(not_importer)


# ------------------------------------------------------------------- diff
def _rows(old_kwargs, new_kwargs, tmp_path):
    old = lb.snapshot(_write(tmp_path / 'old.py', **old_kwargs))
    new = lb.snapshot(_write(tmp_path / 'new.py', **new_kwargs))
    return lb.diff_snapshots(old, new)


def test_diff_classifies_each_kind_of_change(tmp_path):
    structs = [
        _struct('RE::Actor', [('__vftable', 'vtblptr:Actor_vtbl', 0, 8),
                              ('maxHealth', 'f32', 8, 4),           # renamed
                              ('flags', 'enum:RE::Flags:4', 16, 4),  # moved + retyped
                              ('unk10', 'u32', 24, 4),               # moved + resized
                              ('added', 'u8', 28, 1)], size=0x20),   # added, grown
        _struct('RE::New', [('y', 'u8', 0, 1)], size=1),
        _struct('RE::Union', [('a', 'u32', 0, 4), ('b', 'f32', 0, 4)], 4, 'struct'),
    ]
    enums = [
        # 4294967295 and -1 are the same 4-byte constant: not a change.
        _enum('RE::Flags', [('kNone', 0), ('kAll', -1), ('kNew', 8)]),
        _enum('RE::Small', [('kA', 3)], size=2),
        _enum('RE::Added', [('kX', 0)]),
    ]
    vtables = [
        _vtable('RE::Actor', ['~Actor', 'Inserted', 'Update', 'Save']),
        _vtable('RE::Actor', ['~Actor', 'HasKeywordImpl'], 'secondary', 0x68),
        _vtable('RE::Other', ['~Other']),
    ]
    old_vtables = BASE_VTABLES + [_vtable('RE::Dropped', ['~Dropped'])]
    rows = _rows(dict(vtables=old_vtables),
                 dict(structs=structs, enums=enums, vtables=vtables, symbols=5),
                 tmp_path)
    found = {(row[0], row[1], row[2]): row for row in rows}

    assert found[('struct_added', 'RE::New', '')][4] == '0x1'
    assert ('struct_removed', 'RE::Gone', '') in found
    assert found[('struct_size_changed', 'RE::Actor', '')][3:5] == ('0x18', '0x20')
    assert found[('struct_kind_changed', 'RE::Union', '')][3:5] == ('union', 'struct')
    assert found[('field_renamed', 'RE::Actor', 'maxHealth')][3] == 'health'
    assert found[('field_moved', 'RE::Actor', 'flags')][3:6] == ('0xc', '0x10', '+0x4')
    assert found[('field_type_changed', 'RE::Actor', 'flags')][3:5] == (
        'u32', 'enum:RE::Flags:4')
    assert found[('field_moved', 'RE::Actor', 'unk10')][3:5] == ('0x10', '0x18')
    assert found[('field_type_changed', 'RE::Actor', 'unk10')][5] == (
        'at 0x18, size 0x8 -> 0x4')
    assert ('field_added', 'RE::Actor', 'added') in found
    assert ('enum_added', 'RE::Added', '') in found
    assert found[('enum_size_changed', 'RE::Small', '')][3:5] == ('0x1', '0x2')
    assert found[('enum_value_changed', 'RE::Small', 'kA')][3:5] == ('1', '3')
    assert ('enum_value_added', 'RE::Flags', 'kNew') in found
    assert ('enum_value_removed', 'RE::Flags', 'kOld') in found
    assert not any(row[0] == 'enum_value_changed' and row[2] == 'kAll' for row in rows)
    assert ('vtable_added', 'RE::Other', '') in found
    assert ('vtable_removed', 'RE::Dropped', '') in found
    assert found[('vtable_slot_added', 'RE::Actor', 'Inserted')][4] == 'slot 1'
    assert found[('vtable_slot_removed', 'RE::Actor', 'Load')][3] == 'slot 2'
    assert found[('vtable_slot_moved', 'RE::Actor', 'Update')][3:6] == (
        'slot 1', 'slot 2', '+1')
    assert found[('vtable_slot_renamed', 'RE::Actor@0x68', 'HasKeywordImpl')][3:6] == (
        'HasKeyword', 'HasKeywordImpl', 'slot 1')
    assert found[('count_changed', 'symbols', '')][3:6] == ('3', '5', '+2')
    # rows come out grouped in report order
    order = [lb.CATEGORIES.index(row[0]) for row in rows]
    assert order == sorted(order)


def test_inserted_vtable_slot_reads_as_one_addition_and_shifted_slots(tmp_path):
    """The secondary-base slot shift bug: everything after the insert moves."""
    shifted = [BASE_VTABLES[0],
               _vtable('RE::Actor', ['~Actor', 'Extra', 'HasKeyword'],
                       'secondary', 0x68)]
    rows = _rows({}, dict(vtables=shifted), tmp_path)
    assert rows == [
        ('vtable_slot_added', 'RE::Actor@0x68', 'Extra', '', 'slot 1', ''),
        ('vtable_slot_moved', 'RE::Actor@0x68', 'HasKeyword', 'slot 1', 'slot 2', '+1'),
        ('count_changed', 'vtable_slots', '', '6', '7', '+1'),
    ]


def test_identical_importers_have_no_changes(tmp_path):
    assert _rows({}, {}, tmp_path) == []


def test_summary_counts_and_limits_examples(tmp_path):
    old = lb.snapshot(_write(tmp_path / 'old.py'))
    structs = [_struct('RE::N{}'.format(i)) for i in range(4)] + BASE_STRUCTS
    new = lb.snapshot(_write(tmp_path / 'CommonLibImport_SF.py', structs=structs,
                             release='v2.0.0', targets=('b' * 64,)))
    rows = lb.diff_snapshots(old, new)
    text = '\n'.join(lb.format_summary(old, new, rows, top=2, report='r.csv'))
    assert 'CommonLibImport_SF.py' in text and 'v1.0.0' in text and 'v2.0.0' in text
    assert 'target executable differs' in text
    assert 'structs 3 -> 7' in text
    assert 'struct_added' in text and '4  in 4 types' in text
    assert '... and 2 more' in text
    assert 'Full report: r.csv' in text
    same = '\n'.join(lb.format_summary(old, old, []))
    assert 'no layout changes' in same and 'differs' not in same


def test_report_is_never_overwritten(tmp_path):
    rows = [('struct_added', 'RE::X', '', '', '0x8', '0 fields')]
    when = datetime(2026, 10, 31, 12, 0, 0, tzinfo=timezone.utc)
    first = lb.write_report(rows, 'CommonLibImport_SF', {}, {}, tmp_path, when)
    second = lb.write_report(rows, 'CommonLibImport_SF', {}, {}, tmp_path, when)
    assert first.name == 'CommonLibImport_SF.20261031T120000Z.csv'
    assert second.name == 'CommonLibImport_SF.20261031T120000Z-2.csv'
    lines = first.read_text(encoding='utf-8').splitlines()
    assert lines[0] == ','.join(lb.REPORT_COLUMNS)
    assert lines[-1] == 'struct_added,RE::X,,,0x8,0 fields'


# ----------------------------------------------------------- generation hook
def test_importers_for_names_only_what_the_step_rewrites(tmp_path):
    names = lambda *args: [p.name for p in lb.importers_for(*args, importers_dir=tmp_path)]
    assert names('skyrim') == [
        'CommonLibImport_VR.py', 'CommonLibImport_SE.py',
        'CommonLibImport_AE_1_6_640.py', 'CommonLibImport_AE.py',
        'CommonLibImport_AE_1_7_104.py', 'CommonLibImport_CLVR_VR.py']
    assert names('skyrim', '16640') == ['CommonLibImport_AE_1_6_640.py']
    assert names('f4', 'vr') == ['CommonLibImport_F4_VR.py', 'CommonLibImport_CLF4VR_VR.py']
    assert names('starfield') == ['CommonLibImport_SF_236.py', 'CommonLibImport_SF.py']
    assert names('starfield', '244') == ['CommonLibImport_SF.py']
    assert names('starfield', '236') == ['CommonLibImport_SF_236.py']
    assert names('fnv', 'og') == ['CommonLibImport_FNV.py']


def test_begin_and_finish_diff_a_regenerated_importer(tmp_path):
    importers, baselines, evidence = (tmp_path / 'ghidrascripts',
                                      tmp_path / 'baselines', tmp_path / 'evidence')
    importers.mkdir()
    sf = _write(importers / 'CommonLibImport_SF.py')
    se = _write(importers / 'CommonLibImport_SE.py')
    fnv = importers / 'CommonLibImport_FNV.py'          # does not exist yet
    out = []

    state = lb.begin([sf, se, fnv], baselines, out.append)
    assert out == []
    assert lb.read_header(baselines / 'CommonLibImport_SF.json')['importer_sha256'] \
        == lb.snapshot(sf)['importer_sha256']
    baseline_mtime = os.stat(baselines / 'CommonLibImport_SF.json').st_mtime_ns

    # A fresh baseline is reused, not rebuilt.
    state = lb.begin([sf, se, fnv], baselines, out.append)
    assert os.stat(baselines / 'CommonLibImport_SF.json').st_mtime_ns == baseline_mtime

    grown = [_struct('RE::Actor', BASE_STRUCTS[0][5], size=0x100)] + BASE_STRUCTS[1:]
    _write(sf, structs=grown)                           # regenerated
    _write(fnv)                                         # newly generated
    results = lb.finish(state, evidence, top=3, out=out.append)

    text = '\n'.join(out)
    assert 'Layout check: CommonLibImport_SF.py' in text
    assert 'struct_size_changed' in text and 'RE::Actor  0x18 -> 0x100' in text
    assert 'Layout baseline created for CommonLibImport_FNV.py' in text
    assert 'CommonLibImport_SE' not in text            # untouched: silent
    assert [p.name for p, _rows, _report in results] == [
        'CommonLibImport_SF.py', 'CommonLibImport_FNV.py']
    report = results[0][2]
    assert report.parent == evidence and report.name.startswith('CommonLibImport_SF.')
    assert lb.load_snapshot(baselines / 'CommonLibImport_SF.json')['structs'][
        'RE::Actor']['size'] == 0x100
    assert lb.load_snapshot(baselines / 'CommonLibImport_SF.previous.json')['structs'][
        'RE::Actor']['size'] == 0x18
    assert (baselines / 'CommonLibImport_FNV.json').is_file()


def test_finish_reports_a_byte_identical_rewrite(tmp_path):
    sf = _write(tmp_path / 'CommonLibImport_SF.py')
    state = lb.begin([sf], tmp_path / 'b')
    os.utime(sf, ns=(1, 1))
    out = []
    lb.finish(state, tmp_path / 'e', out=out.append)
    assert out == ['  Layout check: CommonLibImport_SF.py  regenerated byte-identical']
    assert not (tmp_path / 'e').exists()


def test_finish_warns_and_keeps_the_baseline_for_an_unreadable_importer(tmp_path):
    sf = _write(tmp_path / 'CommonLibImport_SF.py')
    baselines = tmp_path / 'b'
    state = lb.begin([sf], baselines)
    before = (baselines / 'CommonLibImport_SF.json').read_bytes()
    text = sf.read_text(encoding='utf-8')
    sf.write_text(text[:text.index("'RE::Union'")], encoding='utf-8')
    out = []
    assert lb.finish(state, tmp_path / 'e', out=out.append) == []
    assert len(out) == 1 and out[0].startswith('  WARNING: layout check of '
                                               'CommonLibImport_SF.py skipped')
    assert (baselines / 'CommonLibImport_SF.json').read_bytes() == before


def test_begin_rebuilds_a_stale_or_corrupt_baseline(tmp_path):
    sf = _write(tmp_path / 'CommonLibImport_SF.py')
    baselines = tmp_path / 'b'
    baselines.mkdir()
    (baselines / 'CommonLibImport_SF.json').write_bytes(b'\xff\xfe not json')
    out = []
    lb.begin([sf], baselines, out.append)
    assert out == []
    assert lb.load_snapshot(baselines / 'CommonLibImport_SF.json')[
        'importer_sha256'] == lb.snapshot(sf)['importer_sha256']


# --------------------------------------------------------------- command line
def test_command_line_snapshot_and_diff(tmp_path, capsys):
    old = _write(tmp_path / 'CommonLibImport_SF.py')
    assert lb.main(['snapshot', str(old), '--baseline-dir', str(tmp_path / 'b')]) == 0
    baseline = tmp_path / 'b' / 'CommonLibImport_SF.json'
    assert baseline.is_file()
    changed = tmp_path / 'changed' / 'CommonLibImport_SF.py'
    changed.parent.mkdir()
    _write(changed, enums=[_enum('RE::Flags', [('kNone', 0)])])
    assert lb.main(['diff', str(baseline), str(changed), '--top', '1',
                    '--evidence-dir', str(tmp_path / 'e')]) == 0
    out = capsys.readouterr().out
    assert 'enum_value_removed' in out and '... and 1 more' in out
    assert len(list((tmp_path / 'e').glob('CommonLibImport_SF.*.csv'))) == 1
