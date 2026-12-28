"""Unit tests for scripts/commonlibnvse/pdb_sig_to_structured.py & pdb_types_to_pipeline.py."""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import pdb_sig_to_structured as sigs  # noqa: E402
import pdb_types_to_pipeline as ptypes  # noqa: E402


def test_split_helpers_respect_nested_angles_and_parens():
    assert sigs._strip_modifiers('virtual void __thiscall Actor::Update(int a)') == 'void Actor::Update(int a)'
    assert sigs._split_top_level_commas('int a, BSTArray<int, float> b, char* c') == [
        'int a', 'BSTArray<int, float> b', 'char* c']
    assert sigs._split_outermost_parens('bool TESForm::HasFlag(unsigned int flag)') == (
        'bool TESForm::HasFlag', 'unsigned int flag')


def test_parse_sig_converts_member_and_static_prototypes():
    known_structs = {'Actor': 0x100, 'TESForm': 0x40}
    known_enums = {'FormType': 4}
    res = sigs.parse_sig(
        'bool __thiscall Actor::AddSpell(TESForm* a_form, int count)',
        known_structs, known_enums, {})
    assert res is not None
    ret, params, is_static = res
    assert ret == 'bool'
    assert is_static is False
    assert [p[0] for p in params] == ['a_form', 'count']

    static_res = sigs.parse_sig(
        'static int __cdecl Actor::GetTotalCount(void)',
        known_structs, known_enums, {})
    assert static_res is not None
    assert static_res[2] is True
    assert static_res[1] == []


def test_normalize_struct_name_and_convert_pdb_types(tmp_path):
    assert ptypes.normalize_struct_name('RE::BSTArray<Actor>') == 'RE_BSTArray_Actor'
    assert ptypes.normalize_struct_name('TESForm::Data') == 'TESForm_Data'
    sample = tmp_path / 'types.json'
    sample.write_text(
        '{"Actor": {"size": 16, "fields": ['
        '{"off": 0, "size": 4, "type": "unsigned int", "name": "flags"},'
        '{"off": 4, "size": 4, "type": "float", "name": "health"}]}}',
        encoding='utf-8')
    structs, skipped, n_fields = ptypes.convert_pdb_types(sample)
    assert skipped == 0 and n_fields == 2
    assert structs['Actor']['size'] == 16
    assert [f['type'] for f in structs['Actor']['fields']] == ['u32', 'f32']
