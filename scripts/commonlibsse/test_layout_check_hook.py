"""The opt-in ``BGS_LAYOUT_CHECK`` hook of the Skyrim generator."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'core'))

import layout_binary_check  # noqa: E402

_GENERATOR = []


def _generator():
    if _GENERATOR:
        return _GENERATOR[0]
    shadowed = ('address_library', 'reloc_parser', 'vtable_policy')
    saved = {name: sys.modules.pop(name) for name in shadowed if name in sys.modules}
    sys.path.insert(0, str(HERE))
    try:
        spec = importlib.util.spec_from_file_location(
            'sse_parse_commonlib_types_layout_hook', HERE / 'parse_commonlib_types.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(HERE))
        for name in shadowed:
            sys.modules.pop(name, None)
        sys.modules.update(saved)
    _GENERATOR.append(module)
    return module


STRUCTS = {'RE::Foo': {'full_name': 'RE::Foo', 'size': 0x48, 'has_vtable': True,
                       'record_kind': 'class'}}


def test_hook_is_off_by_default(monkeypatch):
    generator = _generator()
    monkeypatch.delenv('BGS_LAYOUT_CHECK', raising=False)

    def unexpected(*_args, **_kwargs):
        raise AssertionError('the layout check must not run by default')
    monkeypatch.setattr(generator, '_target_binding', unexpected)
    monkeypatch.setattr(layout_binary_check, 'check_runtime', unexpected)
    assert generator.layout_check_descriptions(
        'se', STRUCTS, {}, 'out/CommonLibImport_SE.py') is None
    monkeypatch.setenv('BGS_LAYOUT_CHECK', '0')
    assert generator.layout_check_descriptions(
        'se', STRUCTS, {}, 'out/CommonLibImport_SE.py') is None


def test_hook_checks_the_staged_runtime_and_returns_descriptions(monkeypatch, tmp_path):
    generator = _generator()
    monkeypatch.setenv('BGS_LAYOUT_CHECK', '1')
    monkeypatch.setattr(generator, '_target_binding',
                        lambda version: ({'sha256': 'ab' * 32}, 'staged.exe'))
    monkeypatch.setattr(layout_binary_check, 'REPORT_DIR', str(tmp_path))
    seen = {}

    def fake_check(runtime, records, exe_path, repo_dir, log=print):
        seen.update(runtime=runtime, records=records, exe_path=exe_path)
        check = layout_binary_check.ClassCheck(
            'RE::Foo', 0x48, 0x50, layout_binary_check.MISMATCH,
            layout_binary_check.DELETING_DTOR, 0x1234, 1, 0x9000, '.?AVFoo@@', '')
        return layout_binary_check.LayoutCheckResult([check], 'cd' * 32, 0x10, 0)
    monkeypatch.setattr(layout_binary_check, 'check_runtime', fake_check)

    descriptions = generator.layout_check_descriptions(
        '17104', STRUCTS, {}, 'out/CommonLibImport_AE_1_7_104.py')
    assert seen['runtime'].allocator_id == 68115
    assert seen['exe_path'] == 'staged.exe'
    assert seen['records'] == [layout_binary_check.GeneratedRecord(
        'RE::Foo', 0x48, True, 'class', None)]
    assert descriptions == {'RE::Foo': (
        'BGS layout check: MISMATCH: game uses 0x50, header gives 0x48 '
        '(deleting_dtor at 0x1234, 1 site(s)) against ' + 'cd' * 6)}
    assert (tmp_path / 'CommonLibImport_AE_1_7_104.csv').is_file()


def test_generate_call_passes_the_hook_result():
    source = (HERE / 'parse_commonlib_types.py').read_text(encoding='utf-8')
    assert 'struct_descriptions=layout_check_descriptions(' in source
