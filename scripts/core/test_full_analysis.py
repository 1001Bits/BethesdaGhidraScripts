# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import full_analysis as fa  # noqa: E402


class _Options:
    def __init__(self, missing=()):
        self.values, self.missing = {}, set(missing)

    def setBoolean(self, name, value):
        if name in self.missing:
            raise RuntimeError("no such option")
        self.values[name] = value

    def getBoolean(self, name, default):
        return self.values.get(name, default)


class _Program:
    def __init__(self, missing=()):
        self.options = {"analysis": _Options(missing), "info": _Options()}
        self.events = []

    def getOptions(self, which):
        return self.options[which]

    def startTransaction(self, label):
        self.events.append(("start", label))
        return 7


class _Monitor:
    def __init__(self, cancelled=False):
        self.cancelled = cancelled

    def isCancelled(self):
        return self.cancelled


@pytest.fixture
def ghidra(monkeypatch):
    """Just enough of the Ghidra packages full_analysis imports.

    Like Ghidra's AutoAnalysisManager, initializeOptions reads the on/off
    options once; the fake records what it read."""
    log = []

    class Manager:
        def __init__(self, program):
            self.program = program

        def initializeOptions(self):
            read = dict(self.program.options["analysis"].values)
            log.append(("initializeOptions", read))

        def getTimedTasks(self):
            return ["ASCII Strings", "Stack"]

        def reAnalyzeAll(self, address_set):
            log.append(("reAnalyzeAll", address_set))

        def startAnalysis(self, monitor):
            log.append("startAnalysis")

    class AutoAnalysisManager:
        @staticmethod
        def getAnalysisManager(program):
            return Manager(program)

    class GhidraScriptUtil:
        @staticmethod
        def acquireBundleHostReference():
            log.append("acquire")

        @staticmethod
        def releaseBundleHostReference():
            log.append("release")

    class _Installed:
        def __init__(self, name):
            self.name = name

        def getName(self):
            return self.name

    class Analyzer:
        class_ = "Analyzer.class"

    class ClassSearcher:
        @staticmethod
        def getInstances(cls):
            assert cls == "Analyzer.class"
            return [_Installed(name) for name in fa.ANALYZERS_OFF if name != "Function ID"]

    program_class = type("Program", (), {"ANALYSIS_PROPERTIES": "analysis",
                                         "PROGRAM_INFO": "info"})
    modules = {
        "ghidra": {}, "ghidra.program": {}, "ghidra.program.model": {},
        "ghidra.program.model.listing": {"Program": program_class},
        "ghidra.app": {}, "ghidra.app.plugin": {}, "ghidra.app.plugin.core": {},
        "ghidra.app.plugin.core.analysis": {"AutoAnalysisManager": AutoAnalysisManager},
        "ghidra.app.script": {"GhidraScriptUtil": GhidraScriptUtil},
        "ghidra.app.services": {"Analyzer": Analyzer},
        "ghidra.util": {}, "ghidra.util.classfinder": {"ClassSearcher": ClassSearcher},
    }
    for name, attrs in modules.items():
        module = types.ModuleType(name)
        module.__dict__.update(attrs)
        monkeypatch.setitem(sys.modules, name, module)
    return log


def test_policy_turns_off_the_harmful_analyzers_and_tolerates_missing_ones(ghidra):
    program = _Program(missing=("Demangler Microsoft",))
    fa.set_analysis_policy(program)
    values = program.options["analysis"].values
    assert values == {name: False for name in fa.ANALYZERS_OFF if name != "Demangler Microsoft"}
    assert {"Function ID", "Decompiler Parameter ID", "Aggressive Instruction Finder"} <= set(values)


def test_full_analysis_runs_every_analyzer_once_and_marks_the_program(ghidra):
    program, ended = _Program(), []
    assert not fa.is_analyzed(program)
    ran = fa.run_full_analysis(program, _Monitor(), lambda *args: ended.append(args))
    assert ran == ["ASCII Strings", "Stack"]
    assert [entry if isinstance(entry, str) else entry[0] for entry in ghidra] == [
        "acquire", "initializeOptions", "reAnalyzeAll", "startAnalysis", "release"]
    assert ended == [(program, 7, True, "full auto-analysis")]
    assert fa.is_analyzed(program)


def test_the_policy_is_in_place_when_ghidra_reads_the_options(ghidra):
    # Ghidra reads each analyzer's switch once, in initializeOptions: a policy
    # written after it would leave Function ID running.
    fa.run_full_analysis(_Program(), _Monitor(), lambda *args: None)
    read = next(entry[1] for entry in ghidra if entry[0] == "initializeOptions")
    assert all(read.get(name) is False for name in fa.ANALYZERS_OFF)


def test_a_policy_name_no_installed_analyzer_has_is_reported(ghidra):
    # The fake installation has no "Function ID", as after a rename.
    assert fa.unknown_policy_analyzers() == ["Function ID"]


def test_a_cancelled_analysis_rolls_back(ghidra):
    program, ended = _Program(), []
    with pytest.raises(RuntimeError, match="cancelled"):
        fa.run_full_analysis(program, _Monitor(cancelled=True), lambda *args: ended.append(args))
    assert ended == [(program, 7, False, "full auto-analysis")]
    assert not fa.is_analyzed(program)
    assert ghidra[-1] == "release"
