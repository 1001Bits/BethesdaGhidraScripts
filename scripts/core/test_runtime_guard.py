# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import run  # noqa: E402
import runtime_guard as rg  # noqa: E402


@pytest.mark.parametrize("python", [(3, 11), (3, 12), (3, 13), (3, 14)])
def test_the_lock_and_run_py_agree_on_the_tested_jpype(python):
    assert "JPype1==" + rg.tested_jpype_version(python) == run._jpype_requirement(python)


@pytest.mark.parametrize("python", [(3, 10), (3, 15)])
def test_pythons_outside_the_lock_have_no_tested_jpype(python):
    assert rg.tested_jpype_version(python) is None
    assert "outside the tested range" in rg.jpype_problem("1.5.2", None, python)


def test_the_tested_build_passes():
    assert rg.jpype_problem("1.5.2", "1.5.2", (3, 12)) is None


def test_jpype_1_8_is_refused_with_the_known_issue_and_the_fix():
    problem = rg.jpype_problem("1.8.1", "1.7.1", (3, 14))
    assert "JPype1 1.8.1 is installed" in problem
    assert "Java slot is" in problem and "jpype-project/jpype#1637" in problem
    assert "python run.py" in problem and "JPype1==1.7.1" in problem


def test_another_untested_build_is_refused_without_the_1_8_note():
    problem = rg.jpype_problem("1.6.0", "1.5.2", (3, 12))
    assert "JPype1 1.6.0 is installed" in problem and "#1637" not in problem


def test_a_missing_jpype_is_reported():
    assert rg.jpype_problem(None, "1.5.2", (3, 12)).startswith("JPype1 is not installed")


def test_require_exits_on_an_untested_build(monkeypatch, capsys):
    monkeypatch.setattr(rg, "installed_jpype_version", lambda: "1.8.0")
    monkeypatch.setattr(rg, "tested_jpype_version", lambda _python: "1.5.2")
    monkeypatch.delenv(rg.OVERRIDE_ENV, raising=False)
    with pytest.raises(SystemExit) as stop:
        rg.require_tested_jpype()
    assert stop.value.code == 2
    out = capsys.readouterr().out
    assert out.startswith("ERROR: JPype1 1.8.0") and rg.OVERRIDE_ENV + "=1" in out


def test_the_override_only_warns(monkeypatch, capsys):
    monkeypatch.setattr(rg, "installed_jpype_version", lambda: "1.8.0")
    monkeypatch.setattr(rg, "tested_jpype_version", lambda _python: "1.5.2")
    monkeypatch.setenv(rg.OVERRIDE_ENV, "1")
    rg.require_tested_jpype()
    assert capsys.readouterr().out.startswith("WARNING: JPype1 1.8.0")


def test_require_is_silent_on_the_tested_build(monkeypatch, capsys):
    monkeypatch.setattr(rg, "installed_jpype_version", lambda: "1.5.2")
    monkeypatch.setattr(rg, "tested_jpype_version", lambda _python: "1.5.2")
    rg.require_tested_jpype()
    assert capsys.readouterr().out == ""
