from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'core'))

import pdb_naming  # noqa: E402
import reconstructed_types as rt  # noqa: E402


def _layout_table(tmp_path, enums=None, structs=None):
    path = tmp_path / 'layouts.json'
    path.write_text(json.dumps({
        'schema': rt.SCHEMA, 'abi': 'x86-msvc',
        'enums': enums or {}, 'structs': structs or {},
    }), encoding='utf-8', newline='\n')
    return path


def _merge(tmp_path, debug_symbols=True, enums=None, structs=None, table_enums=None, table_structs=None):
    enums = {} if enums is None else enums
    structs = {} if structs is None else structs
    path = _layout_table(tmp_path, table_enums, table_structs)
    stats = rt.merge_type_layouts(enums, structs, debug_symbols=debug_symbols, path=path)
    return enums, structs, stats


def test_missing_classes_and_stubs_are_filled_real_layouts_kept(tmp_path):
    existing = {
        'Stub': {'name': 'Stub', 'full_name': 'Stub', 'size': 0, 'category': '/xNVSE',
                 'fields': [], 'bases': [], 'has_vtable': False,
                 'methods': {'Foo': ('void', [])}, 'vmethods': {}, '_overload_aliases': {}},
        'Real': {'name': 'Real', 'full_name': 'Real', 'size': 8, 'category': '/xNVSE',
                 'fields': [{'name': 'x', 'offset': 0, 'size': 4, 'type': 'i32'}],
                 'bases': [], 'has_vtable': False},
    }
    table = {
        'Stub': {'s': 12, 'f': [['m_a', 0, 4, 'i32']]},
        'Real': {'s': 16, 'f': [['other', 0, 16, 'bytes:16']]},
        'New': {'s': 4, 'k': 'class', 'v': 1, 'f': [['__vftable', 0, 4, 'ptr']]},
    }
    _enums, structs, stats = _merge(tmp_path, structs=dict(existing), table_structs=table)
    assert stats == {'enums_added': 0, 'structs_added': 1, 'stubs_filled': 1, 'real_kept': 1}
    assert structs['Real'] is existing['Real'] and structs['Real']['size'] == 8
    assert structs['Stub']['size'] == 12 and structs['Stub']['methods'] == {'Foo': ('void', [])}
    assert structs['New']['record_kind'] == 'class' and structs['New']['has_vtable'] is True


def test_derived_class_gains_base_fields_at_the_base_offset(tmp_path):
    table = {
        'Base': {'s': 8, 'f': [['m_base', 4, 4, 'i32']]},
        'Derived': {'s': 16, 'b': [['Base', 4]], 'f': [['m_own', 12, 4, 'f32']]},
    }
    _e, structs, _s = _merge(tmp_path, table_structs=table)
    fields = {(f['name'], f['offset']) for f in structs['Derived']['fields']}
    assert fields == {('m_base', 8), ('m_own', 12)}


def test_enums_never_replace_an_existing_definition(tmp_path):
    enums = {'E': {'name': 'E', 'full_name': 'E', 'size': 4, 'category': '/xNVSE', 'values': [('A', 1)]}}
    table = {'E': {'s': 4, 'v': [['A', 2]]}, 'F': {'s': 4, 'v': [['B', 3]]}}
    enums, _s, stats = _merge(tmp_path, enums=dict(enums), table_enums=table)
    assert stats['enums_added'] == 1
    assert enums['E']['values'] == [('A', 1)] and enums['F']['values'] == [('B', 3)]


@pytest.mark.parametrize('desc, size, known, known_enums, expected', [
    ('ptr:struct:Foo', 4, {'Foo'}, set(), 'ptr:struct:Foo'),
    ('ptr:struct:Gone', 4, set(), set(), 'ptr'),
    ('ptr:ptr:struct:Gone', 4, set(), set(), 'ptr'),
    ('struct:Gone', 12, set(), set(), 'bytes:12'),
    ('enum:Gone', 4, set(), set(), 'i32'),
    ('enum:E', 4, set(), {'E'}, 'enum:E'),
    ('arr:struct:Gone:3', 12, set(), set(), 'bytes:12'),
    ('arr:struct:Foo:3', 12, {'Foo'}, set(), 'arr:struct:Foo:3'),
    ('bf:8:4', 0, set(), set(), 'bf:8:4'),
])
def test_field_types_degrade_to_generics_of_the_same_size(desc, size, known, known_enums, expected):
    assert rt.usable_type(desc, size, known, known_enums) == expected


def test_without_debug_symbols_only_items_with_their_own_marker_remain(tmp_path):
    table = {
        'Marked': {'s': 8, 'o': 'HAVOK_SRC', 'f': [['p', 0, 4, 'ptr:struct:Plain'],
                                                   ['v', 4, 4, 'struct:Plain']]},
        'Plain': {'s': 4, 'f': [['x', 0, 4, 'i32']]},
    }
    enums_t = {'K': {'s': 4, 'o': 'HAVOK_SRC', 'v': [['A', 0]]}, 'L': {'s': 4, 'v': [['B', 0]]}}
    enums, structs, _s = _merge(tmp_path, debug_symbols=False, table_enums=enums_t, table_structs=table)
    assert set(structs) == {'Marked'} and set(enums) == {'K'}
    by_name = {f['name']: f for f in structs['Marked']['fields']}
    assert by_name['p']['type'] == 'ptr'             # Plain is not in this importer
    assert by_name['v']['type'] == 'bytes:4'
    # and with the switch on, both stay
    _e, full, _s2 = _merge(tmp_path, debug_symbols=True, table_structs=table)
    assert set(full) == {'Marked', 'Plain'}
    assert {f['type'] for f in full['Marked']['fields']} == {'ptr:struct:Plain', 'struct:Plain'}


def test_table_with_other_schema_is_ignored(tmp_path):
    path = tmp_path / 'old.json'
    path.write_text(json.dumps({'schema': 'other', 'structs': {'A': {'s': 1}}}), encoding='utf-8')
    assert rt.load_layouts(path) == ({}, {})


def test_data_labels_keep_known_non_debug_origins_when_off(tmp_path):
    path = tmp_path / 'labels.csv'
    path.write_text('# header\n'
                    '0x00000010|g_fromPdb|XBOX_PDB\n'
                    '0x00000020|g_unknown|UNTAGGED\n'
                    '0x00000030|g_known|COMMUNITY\n'
                    '0x00000040|g_fromExe|EXE\n',
                    encoding='utf-8', newline='\n')
    assert [n for _r, n in pdb_naming._load_data_labels(path, False)] == ['g_known', 'g_fromExe']
    assert len(pdb_naming._load_data_labels(path, True)) == 4


def _signature_table(tmp_path):
    path = tmp_path / 'sigs.json'
    data = {
        'schema': 'fnv-function-signatures-v1', 'ccs': ['__cdecl', '__thiscall', '__stdcall', '__fastcall'],
        'types': ['void', 'i32', 'ptr:struct:Foo', 'struct:Pt', 'enum:E', 'ptr:ptr:struct:Foo', 'struct:Big'],
        'byval': {'Pt': 12, 'Big': 64},
        'non_debug': [0x20],
        'rows': [
            [0x10, 1, 0, 0, 1, 2],             # member: this added by the importer
            [0x20, 0, 3, 1, 1],                # free varargs
            [0x30, 1, 5, 0, 1],                # invented class: untyped this
            [0x40, 2, 1, 0, 3],                # by-value record of known size
            [0x50, 3, 1, 0, 6],                # by-value record that does not exist here
            [0x60, 0, 1, 4, 4, 5],             # enum and nested pointer
        ],
    }
    path.write_text(json.dumps(data), encoding='utf-8', newline='\n')
    return path


def test_signature_rows_decode_to_the_structured_form(tmp_path):
    sigs = pdb_naming._load_function_signatures(_signature_table(tmp_path))
    assert sigs[0x10] == ['void', [['p0', 'i32'], ['p1', 'ptr:struct:Foo']], 0, '__thiscall']
    assert sigs[0x20] == ['i32', [['p0', 'i32']], 1, '__cdecl', 1]
    assert sigs[0x30] == ['void', [['this', 'ptr'], ['p0', 'i32']], 1, '__thiscall']
    assert sigs[0x40] == ['void', [['p0', 'struct:Pt']], 1, '__stdcall']


def test_signature_types_are_restricted_to_what_the_importer_has(tmp_path):
    sigs = pdb_naming._load_function_signatures(
        _signature_table(tmp_path), True, known_structs={'Pt': 12}, known_enums={})
    # pointer to an unknown record: generic pointer
    assert sigs[0x10][1][1] == ['p1', 'ptr']
    assert sigs[0x40][1][0] == ['p0', 'struct:Pt']
    # by-value record whose size cannot be confirmed: no prototype at all
    assert 0x50 not in sigs
    # unknown enum: its 4-byte integer, not a wrong type
    assert sigs[0x60][0] == 'i32' and sigs[0x60][1][1] == ['p1', 'ptr']
    wrong_size = pdb_naming._load_function_signatures(
        _signature_table(tmp_path), True, known_structs={'Pt': 16}, known_enums={})
    assert 0x40 not in wrong_size


def test_only_rows_with_a_proven_origin_survive_without_debug_symbols(tmp_path):
    sigs = pdb_naming._load_function_signatures(_signature_table(tmp_path), False)
    assert set(sigs) == {0x20}


def _named_signature_table(tmp_path):
    path = _signature_table(tmp_path)
    data = json.loads(path.read_text(encoding='utf-8'))
    data['names'] = ['aiCount', 'apTarget']
    data['pnames'] = [[0x10, 0, -1], [0x20, 1], [0x30, 0]]
    path.write_text(json.dumps(data), encoding='utf-8', newline='\n')
    return path


def test_declared_parameter_names_replace_the_positional_ones(tmp_path):
    sigs = pdb_naming._load_function_signatures(_named_signature_table(tmp_path))
    assert sigs[0x10][1] == [['aiCount', 'i32'], ['p1', 'ptr:struct:Foo']]
    # an untyped this stays first and is not a named parameter
    assert sigs[0x30][1] == [['this', 'ptr'], ['aiCount', 'i32']]
    assert sigs[0x40][1] == [['p0', 'struct:Pt']]


def test_parameter_names_are_left_out_without_debug_symbols(tmp_path):
    sigs = pdb_naming._load_function_signatures(_named_signature_table(tmp_path), False)
    assert sigs[0x20][1] == [['p0', 'i32']]


def _slot_table(tmp_path):
    path = tmp_path / 'layouts.json'
    path.write_text(json.dumps({
        'schema': rt.SCHEMA, 'enums': {}, 'slot_names': ['~Foo', 'Update', 'Draw'],
        'structs': {
            'Foo': {'s': 8, 'k': 'class', 'v': 1, 'm': [0, 1, -1, 1],
                    'f': [['__vftable', 0, 4, 'ptr'], ['x', 4, 4, 'i32']]},
            'NoSlots': {'s': 8, 'v': 1, 'f': [['__vftable', 0, 4, 'ptr']]},
            'Marked': {'s': 8, 'v': 1, 'o': 'HAVOK_SRC', 'm': [2],
                       'f': [['__vftable', 0, 4, 'ptr']]},
        },
    }), encoding='utf-8', newline='\n')
    return path


def test_proven_slot_order_becomes_a_named_vtable_struct(tmp_path):
    path = _slot_table(tmp_path)
    structs = {}
    rt.merge_type_layouts({}, structs, path=path)
    vtables = {}
    assert rt.merge_vtable_slots(structs, vtables, path=path) == 2
    foo = vtables['Foo']
    assert foo['vtable_kind'] == 'named_slots'
    assert foo['size'] == 32 and foo['class_full_name'] == 'Foo'
    assert foo['slots'] == [(0, '~Foo', None, None), (8, 'Update', None, None),
                            (16, 'fn_010', None, None), (24, 'Update_018', None, None)]
    assert structs['Foo']['fields'][0]['type'] == 'vtblptr:Foo_vtbl'
    assert 'NoSlots' not in vtables
    # the walk that creates and names functions only follows primary tables
    assert all(vt['vtable_kind'] != 'primary' for vt in vtables.values())


def test_slot_names_never_touch_xnvse_classes_or_existing_vtables(tmp_path):
    path = _slot_table(tmp_path)
    real = {'name': 'Foo', 'full_name': 'Foo', 'size': 8, 'category': '/xNVSE',
            'fields': [{'name': 'x', 'offset': 4, 'size': 4, 'type': 'i32'}],
            'bases': [], 'has_vtable': True}
    structs = {'Foo': real}
    rt.merge_type_layouts({}, structs, path=path)
    vtables = {'Marked': {'name': 'Marked_vtbl'}}
    assert rt.merge_vtable_slots(structs, vtables, path=path) == 0
    assert structs['Foo'] is real and set(vtables) == {'Marked'}


def test_slot_names_follow_the_debug_symbols_switch(tmp_path):
    path = _slot_table(tmp_path)
    structs = {}
    rt.merge_type_layouts({}, structs, debug_symbols=False, path=path)
    vtables = {}
    assert rt.merge_vtable_slots(structs, vtables, debug_symbols=False, path=path) == 1
    assert set(vtables) == {'Marked'}


def test_named_slot_vtable_struct_is_built_but_not_walked(tmp_path):
    import fake_ghidra as fg
    import test_import_gen_fixes as gen_tests
    path = _slot_table(tmp_path)
    structs = {}
    rt.merge_type_layouts({}, structs, path=path)
    vtables = {}
    rt.merge_vtable_slots(structs, vtables, path=path)
    vtable_rva = 0x8010
    manifest = gen_tests._manifest([0x1000])
    program = fg.Program(manifest)
    program.add_function(0x1000)
    program.memory.qwords[gen_tests.BASE + vtable_rva] = gen_tests.BASE + 0x1000
    records = [dict(st, full_name=name) for name, st in structs.items()]
    _program, ns = gen_tests._run(
        tmp_path, program=program, manifest=manifest, structs=records, vtables=vtables,
        symbols=[{'n': 'VTABLE_Foo', 't': 'label', 'a': vtable_rva}])
    table = ns['created']['vtbl:Foo_vtbl']
    assert table.field('Update') is not None and table.field('_dtor_Foo') is not None
    # the class's declared slot names did not name or type the function: only
    # the unchanged label-only walk touched it, with its Func<N> placeholder
    function = program.function_at(0x1000)
    assert function.getName() != 'Foo::~Foo' and function.fdef is None


def test_signatures_attach_to_function_table_names_only(monkeypatch):
    table = {0xC0: ['void', [], 1, '__cdecl'], 0xD0: ['void', [], 1, '__cdecl']}
    monkeypatch.setattr(pdb_naming, '_load_function_names',
                        lambda _path, _debug=True: [(0xC0, 'Listed::Name'), (0xD0, 'Listed::Other')])
    monkeypatch.setattr(pdb_naming, '_load_xbox_vtable_methods',
                        lambda: [(0xD0, 'Xbox::Winner')])
    monkeypatch.setattr(pdb_naming, '_load_function_signatures', lambda *_a, **_k: table)
    for name in ('_load_nvse_known', '_load_string_anchored', '_load_string_xref_names',
                 '_load_matched_vtable_methods', '_load_wrapper_targets', '_load_global_labels',
                 '_load_pc_vtable_labels'):
        monkeypatch.setattr(pdb_naming, name, lambda *_a, **_k: [])
    monkeypatch.setattr(pdb_naming, '_load_constructor_names', lambda *_a, **_k: [])
    monkeypatch.setattr(pdb_naming, '_load_data_labels', lambda *_a, **_k: [])
    monkeypatch.setattr(pdb_naming, '_load_pdb_sig_index', lambda: {})
    monkeypatch.setattr(pdb_naming, '_load_pdb_compiland_index', lambda: {})
    monkeypatch.setattr(pdb_naming, '_build_rva_to_sig_index', lambda _i: {})
    monkeypatch.delenv('BGS_FNV_INCLUDE_EXPERIMENTAL', raising=False)
    symbols = {s['a']: s for s in pdb_naming.build_fallback_symbols()}
    assert symbols[0xC0]['sd'] == ['void', [], 1, '__cdecl']
    # 0xD0 is named by a stronger source: nothing is attached to another source's name
    assert symbols[0xD0]['n'] == 'Xbox::Winner' and 'sd' not in symbols[0xD0]


def test_data_labels_rank_below_every_label_source_and_never_become_functions(monkeypatch):
    monkeypatch.setattr(pdb_naming, '_load_function_names', lambda *_a, **_k: [])
    monkeypatch.setattr(pdb_naming, '_load_function_signatures', lambda *_a, **_k: {})
    monkeypatch.setattr(pdb_naming, '_load_xbox_vtable_methods', lambda: [])
    for name in ('_load_string_anchored', '_load_string_xref_names',
                 '_load_matched_vtable_methods', '_load_wrapper_targets', '_load_global_labels'):
        monkeypatch.setattr(pdb_naming, name, lambda *_a, **_k: [])
    monkeypatch.setattr(pdb_naming, '_load_constructor_names', lambda *_a, **_k: [])
    monkeypatch.setattr(pdb_naming, '_load_nvse_known',
                        lambda path, *_a, **_k: [(0x10, 'nvse_name')] if 'pc_symbols' in str(path) else [])
    monkeypatch.setattr(pdb_naming, '_load_pc_vtable_labels',
                        lambda path, *_a, **_k: [(0x20, 'VTABLE_Foo')] if 'rtti' not in str(path) else [])
    monkeypatch.setattr(pdb_naming, '_load_data_labels', lambda *_a, **_k: [
        (0x10, 'g_loses'), (0x20, 'Foo::vftable'), (0x30, 'g_wins')])
    monkeypatch.setattr(pdb_naming, '_load_pdb_sig_index', lambda: {})
    monkeypatch.setattr(pdb_naming, '_load_pdb_compiland_index', lambda: {})
    monkeypatch.setattr(pdb_naming, '_build_rva_to_sig_index', lambda _i: {})
    monkeypatch.delenv('BGS_FNV_INCLUDE_EXPERIMENTAL', raising=False)
    symbols = {s['a']: s for s in pdb_naming.build_fallback_symbols()}
    assert symbols[0x10]['n'] == 'nvse_name'
    assert symbols[0x20]['n'] == 'VTABLE_Foo'
    assert symbols[0x30]['n'] == 'g_wins'
    assert symbols[0x30]['t'] == 'label' and symbols[0x30]['src'] == 'data_table'
    assert 'verified_entry' not in symbols[0x30]


def test_vtable_label_spelling_cannot_trigger_the_importer_vtable_walk():
    """The importer walks any ``VTABLE_*`` label and creates functions at its slots."""
    path = HERE / 'refs' / 'fnv_data_labels.csv'
    if not path.is_file():
        pytest.skip('table not present')
    names = [ln.split('|')[1] for ln in path.read_text(encoding='utf-8').splitlines()
             if ln and not ln.startswith('#')]
    assert names and not any(name.startswith('VTABLE_') for name in names)
