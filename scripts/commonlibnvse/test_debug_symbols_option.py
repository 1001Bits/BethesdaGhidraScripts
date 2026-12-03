from __future__ import annotations

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pdb_naming  # noqa: E402

# One row per refs file, so every source shows up in the merged list.
_FILES = {
    'fnv_pc_symbols.txt': 0x10, 'fnv_jip_addresses.txt': 0x20,
    'fnv_commonlib_vtable_methods.csv': 0x30, 'fnv_pdb_matched_classes.txt': 0x40,
    'fnv_string_anchored.csv': 0x50, 'fnv_string_xref_names.csv': 0x60,
    'fnv_thunk_names.csv': 0x70, 'fnv_wrapper_targets.txt': 0x80,
    'fnv_global_label_names.csv': 0x90, 'fnv_pc_vtables.txt': 0xA0,
}


def _row(path, *_args):
    rva = _FILES.get(Path(path).name)
    return [(rva, 'Name{:X}'.format(rva))] if rva else []


@pytest.fixture
def stubbed(monkeypatch):
    for loader in ('_load_nvse_known', '_load_constructor_names',
                   '_load_matched_vtable_methods', '_load_string_anchored',
                   '_load_string_xref_names', '_load_wrapper_targets',
                   '_load_global_labels', '_load_pc_vtable_labels'):
        monkeypatch.setattr(pdb_naming, loader, _row)
    monkeypatch.setattr(pdb_naming, '_load_function_names',
                        lambda _path, _debug=True: [(0xC0, 'Listed::Name')])
    monkeypatch.setattr(pdb_naming, '_load_data_labels',
                        lambda _path, _debug=True: [])
    monkeypatch.setattr(pdb_naming, '_load_function_signatures',
                        lambda *_a, **_k: {})
    monkeypatch.setattr(pdb_naming, '_load_function_source_files',
                        lambda *_a, **_k: {})
    monkeypatch.setattr(pdb_naming, '_load_xbox_vtable_methods',
                        lambda: [(0xB0, 'Xbox::Method')])
    monkeypatch.setattr(pdb_naming, '_load_pdb_sig_index', lambda: {})
    monkeypatch.setattr(pdb_naming, '_load_pdb_compiland_index', lambda: {})
    monkeypatch.setattr(pdb_naming, '_build_rva_to_sig_index', lambda _index: {})
    monkeypatch.delenv('BGS_FNV_INCLUDE_EXPERIMENTAL', raising=False)


def _sources(symbols):
    return {s['src'].split(' ')[0] for s in symbols}


def test_debug_symbol_sources_are_left_out_on_request(stubbed):
    with_debug = _sources(pdb_naming.build_fallback_symbols())
    without = _sources(pdb_naming.build_fallback_symbols(debug_symbols=False))
    assert {'xbox_vtable', 'xbox_pdb_matched', 'string_anchor', 'string_xref',
            'thunk_jmp', 'global_label'} <= with_debug
    assert not without & pdb_naming.DEBUG_SYMBOL_SOURCES
    # commonlib_vtable joins once its refs file is in the RVA format
    assert {'nvse_known', 'jip_known', 'nvse_wrapper', 'pc_vtable'} <= without <= {
        'nvse_known', 'jip_known', 'commonlib_vtable', 'nvse_wrapper', 'pc_vtable',
        'function_table'}


def test_no_pdb_signature_or_locals_is_loaded_without_debug_symbols(stubbed, monkeypatch):
    def refuse():
        raise AssertionError('debug-build data loaded')
    monkeypatch.setattr(pdb_naming, '_load_pdb_sig_index', refuse)
    monkeypatch.setattr(pdb_naming, '_load_pdb_compiland_index', refuse)
    monkeypatch.setattr(pdb_naming, '_load_xbox_vtable_methods', refuse)
    symbols = pdb_naming.build_fallback_symbols(debug_symbols=False)
    assert symbols and not any(s.get('sig') or s.get('sd') for s in symbols)


def test_function_table_keeps_only_known_non_debug_origins_when_off(tmp_path):
    path = tmp_path / 'names.csv'
    path.write_text('# header\n'
                    '0x00000010|A::FromPdb|XBOX_PDB|\n'
                    '0x00000020|B::Unknown|UNTAGGED|\n'
                    '0x00000030|C::Scraped|COMMUNITY|\n'
                    '0x00000040|D::FromExe|EXE|\n', encoding='utf-8')
    assert [n for _r, n in pdb_naming._load_function_names(path, False)] == ['C::Scraped', 'D::FromExe']
    assert len(pdb_naming._load_function_names(path, True)) == 4


@pytest.mark.parametrize('origin', ['XBOX_PDB', 'XBOX_RETAIL_PDB', 'XBOX_DEBUG_PDB', 'UNTAGGED'])
def test_every_xbox_origin_is_a_debug_origin(origin):
    assert pdb_naming.is_debug_origin(origin)
    assert not pdb_naming.is_debug_origin('COMMUNITY')
    assert not pdb_naming.is_debug_origin('GENERATED')


def test_xbox_names_fall_back_to_their_public_name_when_off(tmp_path):
    path = tmp_path / 'names.csv'
    path.write_text('# 0xRVA|qualified_name|origin|confidence|source_file|public_name|public_origin\n'
                    '0x00000010|A::Retail|XBOX_RETAIL_PDB||a.cpp|A::Community|COMMUNITY\n'
                    '0x00000020|B::Debug|XBOX_DEBUG_PDB||b.cpp\n'
                    '0x00000030|C::Retail|XBOX_RETAIL_PDB||c.cpp|C::Unknown|UNTAGGED\n'
                    '0x00000040|D::Scraped|COMMUNITY||d.cpp\n', encoding='utf-8')
    assert pdb_naming._load_function_names(path, True) == [
        (0x10, 'A::Retail'), (0x20, 'B::Debug'), (0x30, 'C::Retail'), (0x40, 'D::Scraped')]
    # without debug symbols an Xbox name gives way to its public name, if it has one
    assert pdb_naming._load_function_names(path, False) == [
        (0x10, 'A::Community'), (0x40, 'D::Scraped')]
    assert pdb_naming._load_function_source_files(path, False) == {0x10: 'a.cpp', 0x40: 'd.cpp'}


def test_data_labels_from_the_xbox_builds_are_left_out_when_off(tmp_path):
    path = tmp_path / 'labels.csv'
    path.write_text('0x00000010|A::ms_RTTI|XBOX_RETAIL_PDB\n'
                    '0x00000020|g_Debug|XBOX_DEBUG_PDB\n'
                    '0x00000030|g_Scraped|COMMUNITY\n', encoding='utf-8')
    assert [n for _r, n in pdb_naming._load_data_labels(path, False)] == ['g_Scraped']
    assert len(pdb_naming._load_data_labels(path, True)) == 3


def test_function_table_accepts_a_source_file_column(tmp_path):
    path = tmp_path / 'names.csv'
    path.write_text('0x00000010|A::FromPdb|XBOX_PDB||actor.cpp\n'
                    '0x00000020|B::Scraped|COMMUNITY||\n'
                    '0x00000030|C::FromExe|EXE||tesform.cpp\n'
                    '0x00000040|D::OldRow|EXE|\n'
                    '0x00000050|E::Generated|GENERATED||init.cpp\n', encoding='utf-8')
    assert pdb_naming._load_function_source_files(path, True) == {
        0x10: 'actor.cpp', 0x30: 'tesform.cpp', 0x50: 'init.cpp'}
    # the switch filters the column exactly as it filters the rows
    assert pdb_naming._load_function_source_files(path, False) == {
        0x30: 'tesform.cpp', 0x50: 'init.cpp'}
    assert [n for _r, n in pdb_naming._load_function_names(path, False)] == [
        'B::Scraped', 'C::FromExe', 'D::OldRow', 'E::Generated']


def test_function_table_source_file_reaches_the_plate_comment_path(stubbed, monkeypatch):
    monkeypatch.setattr(pdb_naming, '_load_function_source_files',
                        lambda *_a, **_k: {0xC0: 'actor.cpp', 0xB0: 'other.cpp'})
    symbols = {s['a']: s for s in pdb_naming.build_fallback_symbols()}
    assert symbols[0xC0]['src'] == 'function_table / actor.cpp'
    # another source's name at the address gets no source file
    assert symbols[0xB0]['src'] == 'xbox_vtable'


@pytest.mark.parametrize('value, expected', [
    (None, True), ('1', True), ('0', False), ('off', False), ('No', False)])
def test_environment_switch(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv('BGS_FNV_DEBUG_SYMBOLS', raising=False)
    else:
        monkeypatch.setenv('BGS_FNV_DEBUG_SYMBOLS', value)
    assert pdb_naming.debug_symbols_enabled() is expected
