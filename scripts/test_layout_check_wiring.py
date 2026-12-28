"""run.py generation hook: layout baseline before, layout diff after, never blocking."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

import run

sys.path.insert(0, str(Path(__file__).resolve().parent / "core"))
import layout_baseline  # noqa: E402


def _importer(actor_size):
    struct = ("Actor", "RE::Actor", "struct", actor_size, "/CommonLibSF/RE",
              [("health", "f32", 8, 4)], [], False)
    provenance = {"release_id": "v1.0.0", "target_sha256": ["a" * 64]}
    return "\n".join([
        "raise SystemExit('an importer must never be executed by run.py')",
        "VERSION = 'sf'",
        "BGS_PROVENANCE = _json_target.loads({!r})".format(json.dumps(provenance)),
        "VTABLES = [", "]",
        "ENUMS = [", "]",
        "STRUCTS = [", "    {!r},".format(struct), "]",
        "SYMBOLS = _json_sym.loads('[]')",
        "",
    ])


@pytest.fixture
def staged(tmp_path, monkeypatch):
    """A repo with one existing Starfield importer and generation stubbed out."""
    scripts = tmp_path / "ghidrascripts"
    scripts.mkdir()
    importer = scripts / "CommonLibImport_SF.py"
    importer.write_text(_importer(0x10), encoding="utf-8")
    monkeypatch.setattr(run, "REPO_DIR", tmp_path)
    monkeypatch.setattr(run, "EXES_ROOT", tmp_path / "exes")
    monkeypatch.setattr(run, "GHIDRA_SCRIPTS_DIR", scripts)
    monkeypatch.setattr(run, "_assert_submodules_clean", lambda: None)
    monkeypatch.setattr(run, "_prepare_binary_artifacts", lambda _games: None)
    monkeypatch.setattr(run, "_prepare_generation", lambda _games, _only=None: 0)
    monkeypatch.setattr(run, "_ensure_clang", lambda: None)
    return importer


def _regenerate(importer, actor_size, calls, fail=False):
    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        importer.write_text(_importer(actor_size), encoding="utf-8")
        if fail:
            raise subprocess.CalledProcessError(1, cmd)
    return fake_run


def test_generation_prints_the_layout_diff_and_keeps_the_new_baseline(
        staged, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(run.subprocess, "run", _regenerate(staged, 0x120, calls))

    run.generate_scripts({"starfield"})

    out = capsys.readouterr().out
    assert len(calls) == 1 and "commonlibsf" in str(calls[0][1])
    assert "Layout check: CommonLibImport_SF.py" in out
    assert "RE::Actor  0x10 -> 0x120" in out
    build = run.REPO_DIR / "build"
    baseline = layout_baseline.load_snapshot(
        build / "layout_baselines" / "CommonLibImport_SF.json")
    assert baseline["structs"]["RE::Actor"]["size"] == 0x120
    assert (build / "layout_baselines" / "CommonLibImport_SF.previous.json").is_file()
    assert len(list((build / "evidence" / "layout_diff").glob(
        "CommonLibImport_SF.*.csv"))) == 1


@pytest.mark.parametrize("stage", ["begin", "finish"])
def test_a_failing_layout_check_never_blocks_generation(
        staged, monkeypatch, capsys, stage):
    calls = []
    monkeypatch.setattr(run.subprocess, "run", _regenerate(staged, 0x120, calls))

    def broken(*_args, **_kwargs):
        raise RuntimeError("layout check exploded")

    monkeypatch.setattr(layout_baseline, stage, broken)
    run.generate_scripts({"starfield"})
    assert len(calls) == 1
    assert "WARNING: layout check skipped: RuntimeError: layout check exploded" in \
        capsys.readouterr().out


def test_a_failed_generation_step_still_reports_and_reraises(
        staged, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(run.subprocess, "run",
                        _regenerate(staged, 0x120, calls, fail=True))
    with pytest.raises(subprocess.CalledProcessError):
        run.generate_scripts({"starfield"})
    assert "RE::Actor  0x10 -> 0x120" in capsys.readouterr().out


def test_fnv_debug_symbols_choice(monkeypatch):
    monkeypatch.setenv("BGS_FNV_DEBUG_SYMBOLS", "0")
    assert run._fnv_debug_symbols() is False
    monkeypatch.delenv("BGS_FNV_DEBUG_SYMBOLS")
    monkeypatch.setattr(run, "_INTERACTIVE", False)
    assert run._fnv_debug_symbols() is True          # build/all never prompt
    monkeypatch.setattr(run, "_INTERACTIVE", True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert run._fnv_debug_symbols() is False         # asked once ...
    monkeypatch.setattr("builtins.input", lambda _prompt: pytest.fail("asked twice"))
    assert run._fnv_debug_symbols() is False         # ... then remembered


def test_an_unchanged_importer_is_silent(staged, monkeypatch, capsys):
    monkeypatch.setattr(run.subprocess, "run", lambda *_args, **_kwargs: None)
    run.generate_scripts({"starfield"})
    assert "Layout" not in capsys.readouterr().out
    # The pre-generation baseline was still recorded for the next run.
    assert (run.REPO_DIR / "build" / "layout_baselines" /
            "CommonLibImport_SF.json").is_file()
