"""Optional per-struct descriptions in generated importers.

Executed end-to-end against ``fake_ghidra`` like ``test_import_gen_fixes``.
"""

import os
import sys

import pytest

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _CORE_DIR)

import fake_ghidra as fg  # noqa: E402
import ghidra_import_gen as gen  # noqa: E402
from test_import_gen_fixes import PREFIX, _generate, _manifest, _struct  # noqa: E402

STAMP = 'BGS layout check: VERIFIED size 0x10 against abcdefabcdef'


@pytest.fixture
def descriptions(monkeypatch):
    """Give the fake datatypes Ghidra's description accessors."""
    monkeypatch.setattr(fg.DataType, 'getDescription',
                        lambda self: getattr(self, '_description', None), raising=False)
    monkeypatch.setattr(fg.DataType, 'setDescription',
                        lambda self, text: setattr(self, '_description', text),
                        raising=False)


def _structs():
    return [_struct('RE::Foo', PREFIX + '/RE', [('x', 'u32', 8, 4)], size=0x10),
            _struct('RE::Bar', PREFIX + '/RE', [('y', 'u64', 0, 8)], size=8)]


def test_without_descriptions_the_importer_is_unchanged(tmp_path):
    plain = _generate(tmp_path, structs=_structs())
    assert _generate(tmp_path, structs=_structs(), struct_descriptions=None) == plain
    assert _generate(tmp_path, structs=_structs(), struct_descriptions={}) == plain
    # only descriptions for records that are not emitted: nothing to apply
    assert _generate(tmp_path, structs=_structs(),
                     struct_descriptions={'RE::Absent': STAMP}) == plain
    assert 'STRUCT_DESCRIPTIONS' not in plain and '_apply_struct_descriptions' not in plain


def test_descriptions_are_emitted_once_per_record_and_run_stays_last(tmp_path):
    source = _generate(tmp_path, structs=_structs(),
                       struct_descriptions={'RE::Foo': STAMP, 'RE::Absent': STAMP})
    assert "STRUCT_DESCRIPTIONS = {\n    'RE::Foo': " + repr(STAMP) + ',\n}' in source
    assert "'RE::Absent'" not in source
    assert source.rstrip().endswith('\nrun()')
    assert source.count('\nrun()') == 1


def test_a_description_must_be_one_line(tmp_path):
    with pytest.raises(ValueError, match='one line'):
        _generate(tmp_path, structs=_structs(),
                  struct_descriptions={'RE::Foo': 'a\nb'})


def test_footer_without_import_types_or_final_run_is_rejected():
    with pytest.raises(ValueError):
        gen._footer_with_struct_descriptions('def run():\n    pass\n')
    with pytest.raises(ValueError):
        gen._footer_with_struct_descriptions(
            '\ndef _import_types():\n    pass\nrun()\nprint(1)\n')


def _import(tmp_path, program, stamps):
    source = _generate(tmp_path, structs=_structs(), struct_descriptions=stamps)
    return fg.run_importer(source, program)


def test_descriptions_are_applied_inside_the_type_transaction(tmp_path, descriptions):
    program = fg.Program(_manifest())
    namespace = _import(tmp_path, program, {'RE::Foo': STAMP})
    created = namespace['created']
    assert created['RE::Foo'].getDescription() == STAMP
    assert created['RE::Bar'].getDescription() is None
    assert program.committed('Atomic CommonLib import') == [True]


def test_an_analyst_description_is_kept_and_our_stamp_is_replaced(tmp_path, descriptions):
    program = fg.Program(_manifest())
    analyst = program.dtm.seed(fg.StructureDataType('/Demangler/RE', 'Foo', 0x10))
    analyst.setDescription('Owned by the save system\n'
                           'BGS layout check: MISMATCH: game uses 0x18 (old run)')
    namespace = _import(tmp_path, program, {'RE::Foo': STAMP})
    assert namespace['created']['RE::Foo'] is analyst
    assert analyst.getDescription() == 'Owned by the save system\n' + STAMP

    # a second import with the same verdict changes nothing
    _import(tmp_path, program, {'RE::Foo': STAMP})
    assert analyst.getDescription() == 'Owned by the save system\n' + STAMP
