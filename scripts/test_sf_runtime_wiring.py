"""Every Starfield consumer follows sf_runtimes: 1.16.244 by default, 1.16.236 kept."""
import importlib
import importlib.util
import sys
from pathlib import Path

import pytest

import run

HERE = Path(__file__).resolve().parent
for path in (HERE, HERE / 'core', HERE / 'commonlibsf'):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import run_headless  # noqa: E402
import sf_runtimes  # noqa: E402
import version_catalog  # noqa: E402


@pytest.mark.parametrize('key', sf_runtimes.KEYS)
def test_catalog_checker_and_headless_follow_the_registry(key):
    runtime = sf_runtimes.get(key)
    entry = version_catalog.entry_for_importer(runtime.importer)
    assert entry[1] == 'starfield' and entry[3] == '/'.join(runtime.exe_dir)
    assert version_catalog.generation_target(runtime.importer) == ('starfield', key)
    checker = importlib.import_module('layout_binary_check')
    rt = checker.runtime_for(runtime.importer)
    assert rt.exe_dir == runtime.exe_dir
    assert rt.addrlib == ('starfield', runtime.versionlib)
    assert run_headless.script_for('starfield', runtime.exe_dir[1]).name == runtime.importer
    assert run._COMMONLIB_APPLY_SCRIPTS[runtime.importer][0] == 'apply_sf_to_user_project.py'


def test_program_names_pick_their_importer():
    assert run._infer_commonlib_script('Starfield 1.16.244') == 'CommonLibImport_SF.py'
    assert run._infer_commonlib_script('Starfield.exe') == 'CommonLibImport_SF.py'
    assert run._infer_commonlib_script('Starfield 1.16.236') == 'CommonLibImport_SF_236.py'
    assert run._infer_commonlib_script('Starfield_1_16_236.exe') == 'CommonLibImport_SF_236.py'


def test_selectors_of_other_games_mean_the_default_runtime():
    assert run._sf_runtime(None).key == sf_runtimes.DEFAULT_KEY
    assert run._sf_runtime('236').key == '236'
    assert run._sf_runtime('se').key == sf_runtimes.DEFAULT_KEY


def test_name_table_tools_stage_both_builds():
    for module in ('self_naming_strings', 'binary_roles'):
        staged = importlib.import_module(module).STAGED
        for runtime in sf_runtimes.RUNTIMES:
            assert runtime.exe_dir in staged, (module, runtime.key)


def test_evidence_passes_accept_every_validated_build():
    sizes = importlib.import_module('sf_layout_sizes')
    assert set(sizes.VALIDATED) == set(sf_runtimes.validated_shas())
    assert sizes.EVIDENCE_SHA256 == sf_runtimes.get(sf_runtimes.DEFAULT_KEY).sha256
    for runtime in sf_runtimes.RUNTIMES:
        assert sizes.checker_runtime(runtime.sha256).addrlib[1] == runtime.versionlib
    with pytest.raises(sizes.LayoutSizeError):
        sizes.checker_runtime('0' * 64)
    harvest = importlib.import_module('sf_reflection_harvest')
    assert harvest.VALIDATED_SHA256 == frozenset(sf_runtimes.validated_shas())
    assert Path(harvest.DEFAULT_EXE).parent.name == '244'


def _sf_generator():
    # Every game has a parse_commonlib_types module; load Starfield's by path
    # so another game's copy already in sys.modules cannot answer.
    spec = importlib.util.spec_from_file_location(
        'sf_parse_commonlib_types', HERE / 'commonlibsf' / 'parse_commonlib_types.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_generator_selects_the_runtime(monkeypatch):
    parser = _sf_generator()
    monkeypatch.setattr(parser, 'RUNTIME', parser.RUNTIME)
    monkeypatch.setattr(parser, 'EXES_DIR', parser.EXES_DIR)
    assert parser.select_runtime('236').importer == 'CommonLibImport_SF_236.py'
    assert Path(parser.EXES_DIR).parts[-2:] == ('starfield', 'sf')
    assert parser._report_dir().endswith('commonlibsf')
    assert parser.select_runtime(None).key == sf_runtimes.DEFAULT_KEY
    assert Path(parser.EXES_DIR).parts[-2:] == ('starfield', '244')
    assert parser._report_dir().endswith('244')
