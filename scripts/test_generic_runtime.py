"""Runtimes without CommonLib headers (Fallout 76, ESO) in the catalog, launcher,
headless runner and the header-less pipeline -- and every importer-based
runtime routed exactly as before."""
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import discover_combined
import enrich_combined
import generic_pipeline
import import_combined_runtime
import run
import run_headless

sys.path.insert(0, str(Path(__file__).resolve().parent / "core"))
import binary_roles  # noqa: E402
import layout_baseline  # noqa: E402
import self_naming_strings  # noqa: E402
import version_catalog  # noqa: E402

FO76 = version_catalog.entry_for_key("fo76")
FO76_COMBINED = "/Fallout76/Project76Profile.exe"


def _write_pe(path, section=b".text", pointer_size=8):
    """A minimal valid PE (one section) that ``inspect_pe`` accepts."""
    pe_offset = 0x80
    opt_size = 0xF0 if pointer_size == 8 else 0xE0
    section_offset = pe_offset + 24 + opt_size
    raw_offset = 0x200
    data = bytearray(raw_offset + 0x200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset:pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, pe_offset + 4,
                     0x8664 if pointer_size == 8 else 0x14C, 1, 0x627A3F27, 0, 0,
                     opt_size, 0x22)
    optional = pe_offset + 24
    struct.pack_into("<H", data, optional, 0x20B if pointer_size == 8 else 0x10B)
    if pointer_size == 8:
        struct.pack_into("<Q", data, optional + 24, 0x140000000)
    else:
        struct.pack_into("<I", data, optional + 28, 0x400000)
    struct.pack_into("<I", data, optional + 56, 0x3000)
    data[section_offset:section_offset + 8] = section.ljust(8, b"\0")
    struct.pack_into("<IIII", data, section_offset + 8, 0x180, 0x1000, 0x200, raw_offset)
    struct.pack_into("<I", data, section_offset + 36, 0x60000020)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(data))
    return path


def _stage(root, subdir, name):
    path = Path(root) / subdir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"MZ")
    return path


# ---------------------------------------------------------------------------
# Catalog
# ---------------------------------------------------------------------------

def test_fallout76_is_a_header_less_catalog_entry():
    assert FO76 == ("fo76", "fo76", FO76[2], "fo76/profile", None, "fork")
    assert not version_catalog.has_importer(FO76)
    spec = version_catalog.generic_runtime(FO76)
    assert spec.combined_program == FO76_COMBINED
    assert spec.max_heap == "12g"
    assert version_catalog.entry_for_exe_dir("fo76", "profile") is FO76
    assert version_catalog.pipeline_program_path(FO76, "Project76Profile.exe") == \
        "/fo76/profile/Project76Profile.exe"


def test_every_entry_has_an_importer_or_a_generic_pipeline():
    for entry in version_catalog.VERSION_CATALOG:
        if version_catalog.has_importer(entry):
            assert version_catalog.generic_runtime(entry) is None
        else:
            assert version_catalog.generic_runtime(entry) is not None, entry
    for key in version_catalog.GENERIC_RUNTIMES:
        assert not version_catalog.has_importer(version_catalog.entry_for_key(key))


def test_no_importer_never_resolves_to_the_header_less_entry():
    """``entry[4] is None`` must not answer a lookup for "no importer"."""
    assert version_catalog.entry_for_importer(None) is None
    assert version_catalog.entry_for_importer("") is None
    assert version_catalog.target_for_importer(None) is None
    assert version_catalog.generation_target(None) is None
    assert run._catalog_entry_for_program("/Skyrim/SkyrimAE_GOG Edition.exe") is None
    assert run._catalog_entry_for_program("unknown.exe") is None


@pytest.mark.parametrize(("program", "expected"), [
    (FO76_COMBINED, "fo76"),
    ("/fo76/profile/Project76Profile.exe", "fo76"),
    ("C:\\games\\PROJECT76PROFILE.EXE", "fo76"),
    # The retail client is another build and must not borrow this pipeline.
    ("/Fallout76/Fallout76.exe", None),
    ("/Fallout4/Fallout4_1_11_240.exe", None),
    ("/Skyrim/SkyrimSE_1_5_97.exe", None),
])
def test_generic_programs_are_recognised_by_their_exact_hints(program, expected):
    entry = version_catalog.generic_entry_for_program(program)
    assert (entry[0] if entry else None) == expected


def test_layout_check_never_baselines_a_missing_importer(tmp_path):
    assert layout_baseline.importers_for("fo76", None, tmp_path) == []
    names = [p.name for p in layout_baseline.importers_for("skyrim", None, tmp_path)]
    assert "CommonLibImport_SE.py" in names and "None" not in names


# ---------------------------------------------------------------------------
# Launcher status, generation and the build flow
# ---------------------------------------------------------------------------

def test_status_marks_the_header_less_script_column_not_applicable(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "EXES_ROOT", tmp_path)
    monkeypatch.setattr(run, "GHIDRA_SCRIPTS_DIR", tmp_path / "generated")
    exe = _stage(tmp_path, "fo76/profile", "Project76Profile.exe")
    assert run._version_status(FO76) == (True, None, exe)
    assert run._script_mark(None) == "n/a"
    assert run._script_mark(True) == "✓" and run._script_mark(False) == "·"
    # A staged header-less runtime never makes the generated set incomplete.
    assert run._scripts_exist({"fo76"}) is True


def test_generation_skips_header_less_games_without_touching_toolchains(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("a header-less game needs no generation toolchain")

    for name in ("_assert_submodules_clean", "_prepare_binary_artifacts",
                 "_prepare_generation", "_ensure_clang"):
        monkeypatch.setattr(run, name, refuse)
    run.generate_scripts({"fo76"})


def test_generation_keeps_importer_games_next_to_a_header_less_one(monkeypatch):
    seen = []

    class Stop(Exception):
        pass

    monkeypatch.setattr(run, "_assert_submodules_clean", lambda: None)

    def prepare(games):
        seen.append(set(games))
        raise Stop()

    monkeypatch.setattr(run, "_prepare_binary_artifacts", prepare)
    with pytest.raises(Stop):
        run.generate_scripts({"fo76", "skyrim"})
    assert seen == [{"skyrim"}]


def _headless_fixture(tmp_path, monkeypatch, step_rc=0, importer_rc=0):
    calls = []
    monkeypatch.setattr(run, "EXES_ROOT", tmp_path / "exes")
    monkeypatch.setattr(run, "PROJECTS_DIR", tmp_path / "projects")
    monkeypatch.setattr(run, "_configure_java_home_override", lambda: None)
    monkeypatch.setattr(run, "_header", lambda *_args: None)
    monkeypatch.setattr(run, "_wait_for_unlock", lambda *_args: True)
    monkeypatch.setattr(
        run.subprocess, "run",
        lambda args, **_kw: calls.append(("headless", args[2:])) or
        SimpleNamespace(returncode=importer_rc))
    monkeypatch.setattr(
        run, "_run_project_step",
        lambda cmd, pdir, pname, label, **_kw: calls.append(("generic", cmd, pdir, pname))
        or step_rc)
    return calls


def test_headless_runs_the_generic_pipeline_for_a_header_less_target(tmp_path, monkeypatch):
    calls = _headless_fixture(tmp_path, monkeypatch)
    exe = _stage(tmp_path / "exes", "fo76/profile", "Project76Profile.exe")

    assert run.run_headless("fo76", "profile") == 0
    assert [c[0] for c in calls] == ["generic"]      # run_headless.py is not asked
    _kind, cmd, pdir, pname = calls[0]
    assert cmd[1].endswith("generic_pipeline.py")
    assert cmd[cmd.index("--runtime") + 1] == "fo76"
    assert cmd[cmd.index("--exe") + 1] == str(exe)
    assert cmd[cmd.index("--program-path") + 1] == "/fo76/profile/Project76Profile.exe"
    assert cmd[cmd.index("--project-dir") + 1] == str(pdir)
    assert pname == run.GHIDRA_PROJECT_NAME == cmd[cmd.index("--project-name") + 1]
    assert {"--import", "--create-project", "--apply"} <= set(cmd)


def test_headless_runs_both_kinds_and_reports_either_failure(tmp_path, monkeypatch):
    calls = _headless_fixture(tmp_path, monkeypatch, step_rc=5)
    _stage(tmp_path / "exes", "fo76/profile", "Project76Profile.exe")
    _stage(tmp_path / "exes", "skyrim/se", "SkyrimSE.exe")

    assert run.run_headless() == 5
    assert calls[0] == ("headless", [])
    assert [c[0] for c in calls] == ["headless", "generic"]


def test_headless_import_only_and_importer_targets_are_unchanged(tmp_path, monkeypatch):
    calls = _headless_fixture(tmp_path, monkeypatch)
    _stage(tmp_path / "exes", "fo76/profile", "Project76Profile.exe")
    _stage(tmp_path / "exes", "starfield/244", "Starfield.exe")

    assert run.run_headless("starfield", "244", import_only=True) == 0
    assert calls == [("headless", ["starfield", "244", "--import-only"])]
    calls.clear()
    # Nothing staged for the selection: run_headless.py still says so itself.
    assert run.run_headless("f4") == 0
    assert calls == [("headless", ["f4"])]


def test_per_version_menu_runs_a_header_less_runtime_without_generation(monkeypatch):
    calls = []
    monkeypatch.setattr(run, "VERSION_CATALOG", [FO76])
    monkeypatch.setattr(run, "_version_status",
                        lambda _entry: (True, None, Path("Project76Profile.exe")))
    monkeypatch.setattr(run, "generate_scripts",
                        lambda *args, **kwargs: calls.append("generate"))
    monkeypatch.setattr(run, "run_headless",
                        lambda game=None, version=None:
                        calls.append(("headless", game, version)) or 0)
    monkeypatch.setattr(run, "_finalize_build",
                        lambda rc, games: calls.append(("finalize", rc, games)) or rc)
    monkeypatch.setattr("builtins.input", lambda _prompt: "1")

    run._version_submenu()
    assert calls == [("headless", "fo76", "profile"), ("finalize", 0, {"fo76"})]


# ---------------------------------------------------------------------------
# Option 9 on an existing project
# ---------------------------------------------------------------------------

def test_option9_runs_the_header_less_passes_instead_of_commonlib(monkeypatch):
    calls = []
    monkeypatch.setattr(run, "_wait_for_unlock", lambda *_args: True)
    monkeypatch.setattr(run, "_local_target_pe_candidates", lambda _path: [])
    monkeypatch.setattr(run, "_header", lambda *_args: None)
    monkeypatch.setattr(run, "_run_project_step",
                        lambda *_args, **_kw: calls.append("rtti") or 0)
    monkeypatch.setattr(run, "_offer_commonlib_apply",
                        lambda *_a, **_k: calls.append("commonlib") or True)
    monkeypatch.setattr(run, "_run_vtable_reconciler",
                        lambda *_a, **_k: calls.append("reconcile") or True)
    monkeypatch.setattr(run, "_offer_generic_passes",
                        lambda entry, *_args: calls.append(("generic", entry[0])) or True)

    assert run._run_enrichment_sequence(
        "Combined", "C:/GhidraProjects", "Combined", FO76_COMBINED) is True
    assert calls == ["rtti", ("generic", "fo76")]


@pytest.mark.parametrize(("answer", "applies"), [("", True), ("y", True), ("d", False)])
def test_option9_generic_passes_skip_rtti_and_honour_dry_run(answer, applies, monkeypatch):
    commands = []
    monkeypatch.setattr("builtins.input", lambda _prompt: answer)
    monkeypatch.setattr(run, "_wait_for_unlock", lambda *_args: True)
    monkeypatch.setattr(run, "_header", lambda *_args: None)
    monkeypatch.setattr(run, "_run_project_step",
                        lambda cmd, *_args, **_kw: commands.append(cmd) or 0)

    assert run._offer_generic_passes(FO76, "C:/GhidraProjects", "Combined",
                                     FO76_COMBINED) is True
    (cmd,) = commands
    assert cmd[cmd.index("--skip") + 1] == "rtti"
    assert cmd[cmd.index("--program-path") + 1] == FO76_COMBINED
    assert ("--apply" in cmd) is applies
    assert "--import" not in cmd


def test_option9_generic_passes_can_be_declined(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    monkeypatch.setattr(run, "_run_project_step",
                        lambda *_args, **_kw: pytest.fail("declined"))
    assert run._offer_generic_passes(FO76, "d", "n", FO76_COMBINED) is True


def test_option9_target_candidates_and_recovery_use_the_fallout76_folder(
        tmp_path, monkeypatch):
    monkeypatch.setattr(run, "EXES_ROOT", tmp_path)
    assert run._recovery_dir(FO76_COMBINED) == tmp_path / "fo76" / "profile"
    staged = _stage(tmp_path, "fo76/profile", "Project76Profile.exe")
    other = _stage(tmp_path, "skyrim/se", "SkyrimSE.exe")
    assert run._local_target_pe_candidates(FO76_COMBINED) == [staged]
    assert run._recovery_dir(FO76_COMBINED) == \
        tmp_path / "fo76" / "profile" / run.RECOVERED_DIR_NAME
    # An unknown program still gets every local executable as a candidate.
    assert run._local_target_pe_candidates("/Other/Unknown.exe") == sorted([staged, other])


def test_run_headless_script_skips_the_header_less_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run_headless, "EXES_ROOT", tmp_path)
    _stage(tmp_path, "fo76/profile", "Project76Profile.exe")
    skyrim = _stage(tmp_path, "skyrim/se", "SkyrimSE.exe")
    assert run_headless.discover_targets() == [("skyrim", "se", skyrim)]
    assert "generic_pipeline.py" in capsys.readouterr().out
    assert run_headless.discover_targets("fo76") == []


# ---------------------------------------------------------------------------
# Combined sequencers
# ---------------------------------------------------------------------------

def test_enrich_combined_has_a_fallout76_generic_step():
    step = next(s for s in enrich_combined.APPLY_STEPS if s[0] == "fallout76")
    _name, _label, script, extra = step
    assert (enrich_combined.SCRIPTS_DIR / script).is_file()
    assert script == "generic_pipeline.py"
    assert extra[extra.index("--runtime") + 1] == "fo76"
    assert extra[extra.index("--program-path") + 1] == FO76_COMBINED
    assert "--apply" in extra and "--import" not in extra
    assert FO76_COMBINED not in enrich_combined.RTTI_TARGETS   # the step walks RTTI itself


def test_discovery_defaults_cover_the_fallout76_program():
    assert FO76_COMBINED in discover_combined.DEFAULT_PROGRAMS


# ---------------------------------------------------------------------------
# The header-less pipeline
# ---------------------------------------------------------------------------

SHA = "ab" * 32


def _plan(tmp_path, **kwargs):
    defaults = dict(apply=False, databases=["vs2017_x64.fidbf"], table_dir=tmp_path,
                    python="py")
    defaults.update(kwargs)
    return generic_pipeline.plan("game.exe", SHA, FO76_COMBINED, "C:/GP", "Combined",
                                 **defaults)


def _args(step, flag):
    return step.argv[step.argv.index(flag) + 1]


def test_plan_orders_every_step_and_is_a_dry_run_by_default(tmp_path):
    steps = _plan(tmp_path)
    assert [s.name for s in steps] == list(generic_pipeline.STEP_NAMES)
    by = {s.name: s for s in steps}
    assert by["analyze"].argv is None                  # only with --import
    assert by["rtti"].argv[-1] == "--dry-run"
    assert _args(by["rtti"], "--target-pe") == "game.exe"
    for name in ("reset-fid", "name-tables", "fid-names", "discover"):
        assert "--apply" not in by[name].argv
        assert "--max-heap" not in by[name].argv     # no heap given: tool default
    assert not set(generic_pipeline.DISCOVERY_APPLY) & set(by["discover"].argv)
    tables = [by["name-tables"].argv[i + 1] for i, a in enumerate(by["name-tables"].argv)
              if a == "--table"]
    assert tables == [str(tmp_path / SHA[:12] / "self_naming.csv"),
                      str(tmp_path / SHA[:12] / "binary_roles.csv"),
                      str(tmp_path / SHA[:12] / "err_func.csv"),
                      str(tmp_path / SHA[:12] / "lua_reg.csv"),
                      str(tmp_path / SHA[:12] / "xor_names.csv")]
    assert _args(by["name-tables"], "--target-pe") == "game.exe"
    assert _args(by["fid-names"], "--fidb") == "vs2017_x64.fidbf"
    assert _args(by["discover"], "--programs") == FO76_COMBINED
    assert "--no-audit" in by["self-naming"].argv
    assert not any(by[name].ghidra
                   for name in ("self-naming", "binary-roles", "err-func", "lua-reg", "xor-names"))
    assert "--suffix" not in by["xor-names"].argv                # no suffix given
    assert all(s.ghidra for s in steps if s.name not in generic_pipeline.TABLE_STEPS)


def test_plan_apply_and_import(tmp_path):
    by = {s.name: s for s in _plan(tmp_path, apply=True, analyze=True,
                                   create_project=True, max_heap="12g")}
    assert by["analyze"].argv[2] == "ensure"
    for name in ("analyze", "rtti", "reset-fid", "name-tables", "fid-names"):
        assert _args(by[name], "--max-heap") == "12g"
    assert "--max-heap" not in by["discover"].argv
    assert "--create-project" in by["analyze"].argv
    assert "--dry-run" not in by["rtti"].argv
    for name in ("reset-fid", "name-tables", "fid-names"):
        assert by[name].argv[-1] == "--apply"
    assert set(generic_pipeline.DISCOVERY_APPLY) <= set(by["discover"].argv)
    # Reviewer-gated proposals are never applied by the pipeline.
    assert not {"--apply-ctors", "--apply-globals", "--apply-all-reviewed"} & \
        set(by["discover"].argv)


def test_existing_tables_are_reused_unless_refreshed(tmp_path):
    table = tmp_path / SHA[:12] / "binary_roles.csv"
    table.parent.mkdir()
    table.write_text("# bgs-name-table v1\n", encoding="ascii")
    by = {s.name: s for s in _plan(tmp_path)}
    assert by["binary-roles"].argv is None and by["self-naming"].argv is not None
    by = {s.name: s for s in _plan(tmp_path, refresh_tables=True)}
    assert by["binary-roles"].argv is not None


def test_selection_and_table_dependency(tmp_path):
    steps = generic_pipeline.select(_plan(tmp_path), only={"name-tables"})
    assert [s.name for s in steps if s.argv] == ["name-tables"]
    assert generic_pipeline.check_tables(steps, tmp_path, SHA) == [
        "self-naming", "binary-roles", "err-func", "lua-reg", "xor-names"]
    steps = generic_pipeline.select(_plan(tmp_path), skip={"discover", "rtti"})
    assert {s.name for s in steps if s.argv} == {
        "reset-fid", "self-naming", "binary-roles", "err-func", "lua-reg", "xor-names",
        "name-tables", "fid-names"}
    assert generic_pipeline.check_tables(steps, tmp_path, SHA) == []


def test_library_match_tables_are_applied_with_the_others(tmp_path):
    folder = tmp_path / SHA[:12]
    folder.mkdir()
    for name in ("lib_openssl.csv", "lib_havok.csv", "notes.csv"):
        (folder / name).write_text("# bgs-name-table v1\n", encoding="ascii")
    by = {s.name: s for s in _plan(tmp_path)}
    tables = [by["name-tables"].argv[i + 1] for i, part in enumerate(by["name-tables"].argv)
              if part == "--table"]
    assert [Path(t).name for t in tables] == [
        "self_naming.csv", "binary_roles.csv", "err_func.csv", "lua_reg.csv", "xor_names.csv",
        "lib_havok.csv", "lib_openssl.csv"]
    # Library matches win a disagreement with the inferred names.
    prefer = [by["name-tables"].argv[i + 1] for i, part in enumerate(by["name-tables"].argv)
              if part == "--prefer"]
    assert prefer == ["lib_havok", "lib_openssl"]
    assert by["err-func"].argv[1].endswith("err_func_names.py")
    assert by["lua-reg"].argv[1].endswith("lua_reg_names.py")


def _runner(codes):
    seen = []

    def run_step(argv):
        seen.append(argv[0])
        return SimpleNamespace(returncode=codes.pop(0))
    return seen, run_step


def test_runner_stops_at_the_first_failure():
    steps = [generic_pipeline.Step("a", "", ["a"], True),
             generic_pipeline.Step("b", "", None, True),
             generic_pipeline.Step("c", "", ["c"], False),
             generic_pipeline.Step("d", "", ["d"], True)]
    seen, runner = _runner([0, 7])
    rc, results = generic_pipeline.run_steps(steps, "dir", "name", runner=runner,
                                             out=lambda _text: None)
    assert rc == 7 and seen == ["a", "c"]
    assert [r[1] for r in results] == ["OK", "skipped", "FAIL (rc=7)"]


def test_runner_retries_a_lock_race_but_not_a_held_lock(monkeypatch):
    locked = generic_pipeline.PROJECT_LOCKED_EXIT
    step = [generic_pipeline.Step("rtti", "", ["rtti"], True)]
    monkeypatch.setattr(generic_pipeline, "lock_files", lambda *_args: [])
    seen, runner = _runner([locked, locked, 0])
    waits = []
    rc, _results = generic_pipeline.run_steps(step, "dir", "name", runner=runner,
                                              sleep=waits.append, out=lambda _t: None)
    assert rc == 0 and len(seen) == 3 and len(waits) == 2

    monkeypatch.setattr(generic_pipeline, "lock_files", lambda *_args: ["Combined.lock"])
    seen, runner = _runner([locked])
    rc, _results = generic_pipeline.run_steps(step, "dir", "name", runner=runner,
                                              sleep=waits.append, out=lambda _t: None)
    assert rc == locked and len(seen) == 1


def test_main_lists_the_plan_for_an_exact_x64_exe(tmp_path, monkeypatch, capsys):
    exe = _write_pe(tmp_path / "exes" / "Project76Profile.exe")
    monkeypatch.setattr(generic_pipeline, "TABLE_DIR", tmp_path / "tables")
    assert generic_pipeline.main(["--runtime", "fo76", "--exe", str(exe), "--fidb", "x.fidbf",
                                  "--import", "--list"]) == 0
    out = capsys.readouterr().out
    assert "import_combined_runtime.py ensure" in out
    assert "xor_string_names.py" in out and "--suffix" not in out
    assert str(tmp_path / "tables") in out
    assert FO76_COMBINED in out and "dry run" in out


@pytest.mark.parametrize(("section", "pointer_size", "message"), [
    (b".bind", 8, "SteamStub"),
    (b".text", 4, "x64"),
])
def test_main_refuses_packed_or_x86_executables(tmp_path, capsys, section, pointer_size,
                                                message):
    exe = _write_pe(tmp_path / "game.exe", section, pointer_size)
    with pytest.raises(SystemExit):
        generic_pipeline.main(["--runtime", "fo76", "--exe", str(exe), "--fidb", "x",
                               "--list"])
    assert message in capsys.readouterr().err


def test_main_rejects_unknown_steps(tmp_path):
    exe = _write_pe(tmp_path / "game.exe")
    with pytest.raises(SystemExit):
        generic_pipeline.main(["--runtime", "fo76", "--exe", str(exe), "--only", "bogus"])


def test_staged_executable_refuses_an_ambiguous_folder(tmp_path):
    assert generic_pipeline.staged_executable(FO76, tmp_path) is None
    exe = _stage(tmp_path, "fo76/profile", "Project76Profile.exe")
    _stage(tmp_path, "fo76/profile", "Project76Profile.unpacked.exe")
    assert generic_pipeline.staged_executable(FO76, tmp_path) == exe
    _stage(tmp_path, "fo76/profile", "Other.exe")
    with pytest.raises(RuntimeError, match="ambiguous"):
        generic_pipeline.staged_executable(FO76, tmp_path)


# ---------------------------------------------------------------------------
# import_combined_runtime: nested pipeline folders and the ensure action
# ---------------------------------------------------------------------------

class _Folder:
    def __init__(self, name=""):
        self.name, self.children = name, {}

    def getFolder(self, name):
        return self.children.get(name)

    def createFolder(self, name):
        self.children[name] = _Folder(name)
        return self.children[name]


def test_program_folders_are_created_for_both_project_layouts():
    root = _Folder()
    folder, path, name = import_combined_runtime._folder(root, "/Fallout76/Project76Profile.exe")
    assert (path, name, folder.name) == ("/Fallout76", "Project76Profile.exe", "Fallout76")
    folder, path, name = import_combined_runtime._folder(
        root, "/fo76/profile/Project76Profile.exe")
    assert (path, name, folder.name) == ("/fo76/profile", "Project76Profile.exe", "profile")
    assert root.getFolder("fo76").getFolder("profile") is folder
    with pytest.raises(ValueError):
        import_combined_runtime._folder(root, "/Project76Profile.exe")


def test_ensure_analyzes_only_a_fresh_import(monkeypatch):
    assert import_combined_runtime.needs_analysis("imported-v1")
    for stage in ("generic-v2", "", "enriched-v2:" + SHA):
        assert not import_combined_runtime.needs_analysis(stage)
    monkeypatch.setattr(sys, "argv", ["import_combined_runtime.py", "ensure", "--source", "x",
                                      "--program-path", "/A/b.exe", "--force-reanalyze"])
    with pytest.raises(SystemExit):
        import_combined_runtime.main()


def test_an_analyzed_packed_copy_is_past_the_analysis_step():
    assert import_combined_runtime.packed_stage(True) == "generic-v2"
    assert not import_combined_runtime.needs_analysis(import_combined_runtime.packed_stage(True))
    assert import_combined_runtime.needs_analysis(import_combined_runtime.packed_stage(False))


@pytest.mark.parametrize("action", ["analyze", "all"])
def test_a_packed_copy_goes_only_with_import_or_ensure(action, tmp_path, monkeypatch, capsys):
    packed = tmp_path / "copy.gzf"
    packed.write_bytes(b"x")
    monkeypatch.setattr(sys, "argv", ["import_combined_runtime.py", action, "--source", "x",
                                      "--program-path", "/A/b.exe", "--packed", str(packed)])
    with pytest.raises(SystemExit):
        import_combined_runtime.main()
    assert "--packed goes with import or ensure" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# PE-only name tables
# ---------------------------------------------------------------------------

def test_pe_only_tables_stage_the_fallout76_executable(tmp_path):
    exe = _stage(tmp_path / "exes", "fo76/profile", "Project76Profile.exe")
    assert binary_roles.staged_executables(str(tmp_path)) == [str(exe)]
    assert binary_roles.runtime_for_exe(str(exe), str(tmp_path)) is None
    assert self_naming_strings.staged_executables(str(tmp_path)) == [str(exe)]


def test_self_naming_owners_for_fallout76_are_its_own_rtti_classes():
    assert self_naming_strings.game_of("Project76Profile.exe") == "fo76"
    assert self_naming_strings.game_of("Fallout76.exe") == "fo76"
    assert self_naming_strings.IMPORTER_GAMES.get("fo76", ()) == ()


# ---------------------------------------------------------------------------
# The Elder Scrolls Online: a second header-less runtime
# ---------------------------------------------------------------------------

ESO = version_catalog.entry_for_key("eso")
ESO_COMBINED = "/ESO/eso64_12_1_7.exe"


def test_eso_is_a_header_less_catalog_entry(tmp_path):
    assert ESO == ("eso", "eso", ESO[2], "eso/live", None, "fork")
    assert not version_catalog.has_importer(ESO)
    assert version_catalog.generic_runtime(ESO).combined_program == ESO_COMBINED
    assert version_catalog.entry_for_exe_dir("eso", "live") is ESO
    assert version_catalog.pipeline_program_path(ESO, "eso64.exe") == "/eso/live/eso64.exe"
    # The 32-bit 2014 client is not catalogued: the generic tools are x64 only.
    assert version_catalog.entry_for_exe_dir("eso", "2014") is None
    assert layout_baseline.importers_for("eso", None, tmp_path) == []
    assert "eso" in run._generic_games()
    assert "eso" in generic_pipeline.GENERIC_RUNTIMES


@pytest.mark.parametrize(("program", "expected"), [
    (ESO_COMBINED, "eso"),
    ("/eso/live/eso64.exe", "eso"),
    ("C:\\Games\\ESO\\game\\client\\ESO64.EXE", "eso"),
    ("/ESO/eso_2014_gold_master.exe", None),
    (FO76_COMBINED, "fo76"),
])
def test_eso_programs_are_recognised_by_their_hint(program, expected):
    entry = version_catalog.generic_entry_for_program(program)
    assert (entry[0] if entry else None) == expected


def test_status_and_generation_treat_eso_as_header_less(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "EXES_ROOT", tmp_path)
    monkeypatch.setattr(run, "GHIDRA_SCRIPTS_DIR", tmp_path / "generated")
    exe = _stage(tmp_path, "eso/live", "eso64.exe")
    assert run._version_status(ESO) == (True, None, exe)
    assert run._scripts_exist({"eso"}) is True

    def refuse(*_args, **_kwargs):
        raise AssertionError("a header-less game needs no generation toolchain")

    for name in ("_assert_submodules_clean", "_prepare_binary_artifacts",
                 "_prepare_generation", "_ensure_clang"):
        monkeypatch.setattr(run, name, refuse)
    run.generate_scripts({"eso"})


def test_headless_runs_the_generic_pipeline_for_eso(tmp_path, monkeypatch):
    calls = _headless_fixture(tmp_path, monkeypatch)
    exe = _stage(tmp_path / "exes", "eso/live", "eso64.exe")

    assert run.run_headless("eso", "live") == 0
    ((kind, cmd, _pdir, _pname),) = calls
    assert kind == "generic"
    assert cmd[cmd.index("--runtime") + 1] == "eso"
    assert cmd[cmd.index("--exe") + 1] == str(exe)
    assert cmd[cmd.index("--program-path") + 1] == "/eso/live/eso64.exe"


def test_the_uncatalogued_2014_eso_client_is_skipped(tmp_path, monkeypatch, capsys):
    calls = _headless_fixture(tmp_path, monkeypatch)
    _stage(tmp_path / "exes", "eso/live", "eso64.exe")
    _stage(tmp_path / "exes", "eso/2014", "eso.exe")

    # Neither run_headless.py (no importer) nor the generic pipeline gets it.
    assert run.run_headless("eso") == 0
    assert [(c[0], c[1][c[1].index("--runtime") + 1]) for c in calls] == [("generic", "eso")]
    assert "exes/eso/2014: not a supported version; skipped" in capsys.readouterr().out
    monkeypatch.setattr(run_headless, "EXES_ROOT", tmp_path / "exes")
    assert run_headless.discover_targets("eso") == []


def test_per_version_menu_lists_eso_last_and_runs_it(monkeypatch):
    assert run.VERSION_CATALOG[-1] is ESO
    calls = []
    monkeypatch.setattr(run, "_version_status", lambda _entry: (True, None, Path("eso64.exe")))
    monkeypatch.setattr(run, "generate_scripts",
                        lambda *args, **kwargs: calls.append("generate"))
    monkeypatch.setattr(run, "run_headless",
                        lambda game=None, version=None:
                        calls.append(("headless", game, version)) or 0)
    monkeypatch.setattr(run, "_finalize_build",
                        lambda rc, games: calls.append(("finalize", rc, games)) or rc)
    monkeypatch.setattr("builtins.input", lambda _prompt: str(len(run.VERSION_CATALOG)))

    run._version_submenu()
    assert calls == [("headless", "eso", "live"), ("finalize", 0, {"eso"})]


def test_generic_pipeline_plans_eso_and_refuses_the_32_bit_client(tmp_path, monkeypatch,
                                                                  capsys):
    live = _write_pe(tmp_path / "eso" / "live" / "eso64.exe")
    old = _write_pe(tmp_path / "eso" / "2014" / "eso.exe", pointer_size=4)
    monkeypatch.setattr(generic_pipeline, "TABLE_DIR", tmp_path / "tables")
    assert generic_pipeline.main(["--runtime", "eso", "--exe", str(live), "--fidb", "x.fidbf",
                                  "--import", "--list"]) == 0
    out = capsys.readouterr().out
    assert ESO_COMBINED in out and "--max-heap 10g" in out and "dry run" in out
    assert "xor_string_names.py" in out and "--suffix _lua" in out
    with pytest.raises(SystemExit):
        generic_pipeline.main(["--runtime", "eso", "--exe", str(old), "--fidb", "x.fidbf",
                               "--list"])
    assert "x64" in capsys.readouterr().err
    # A smaller heap for a run beside other work.
    assert generic_pipeline.main(["--runtime", "eso", "--exe", str(live), "--fidb", "x.fidbf",
                                  "--max-heap", "6g", "--list"]) == 0
    out = capsys.readouterr().out
    assert "--max-heap 6g" in out and "--max-heap 10g" not in out


def test_enrich_and_discovery_cover_the_eso_program():
    _name, _label, script, extra = next(s for s in enrich_combined.APPLY_STEPS if s[0] == "eso")
    assert script == "generic_pipeline.py"
    assert extra[extra.index("--runtime") + 1] == "eso"
    assert extra[extra.index("--program-path") + 1] == ESO_COMBINED
    assert "--apply" in extra and "--import" not in extra
    assert ESO_COMBINED not in enrich_combined.RTTI_TARGETS
    assert ESO_COMBINED in discover_combined.DEFAULT_PROGRAMS


def test_pe_only_tables_cover_eso_with_its_own_classes_only(tmp_path):
    exe = _stage(tmp_path / "exes", "eso/live", "eso64.exe")
    assert binary_roles.staged_executables(str(tmp_path)) == [str(exe)]
    assert binary_roles.runtime_for_exe(str(exe), str(tmp_path)) is None
    assert self_naming_strings.staged_executables(str(tmp_path)) == [str(exe)]
    assert self_naming_strings.game_of("eso64.exe") == "eso"
    assert self_naming_strings.IMPORTER_GAMES.get("eso", ()) == ()
