import importlib.util
import json
import os
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent


def _load_driver():
    path = HERE / "analyze_fallout4_creationkit.py"
    spec = importlib.util.spec_from_file_location("f4ck_analysis_driver", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _lock(name):
    return json.loads((HERE / "refs" / name).read_text(encoding="utf-8"))


def test_analysis_driver_identity_matches_ckpe_lock():
    driver = _load_driver()
    for key, version in (("137", "1.11.137.0"), ("246", "1.11.246.0")):
        runtime = driver.select_runtime(key)
        target = _lock(runtime["ckpe_lock"])["target"]
        expected = driver._expected_identity()
        for field in (
                "sha256", "file_size", "machine", "pointer_size", "image_base",
                "image_size", "timestamp", "file_version"):
            assert expected[field] == target[field]
        assert target["version_string"] == version
        assert driver.PROGRAM_NAME == "CreationKit Fallout 4 {}.exe".format(version)


def test_analysis_driver_uses_unique_combined_path():
    driver = _load_driver()
    assert driver.PROGRAM_PATH == (
        "/Creation Kit/CreationKit Fallout 4 1.11.246.0.exe")
    assert "Skyrim" not in driver.PROGRAM_PATH
    driver.select_runtime("137")
    assert driver.PROGRAM_PATH == (
        "/Creation Kit/CreationKit Fallout 4 1.11.137.0.exe")


def test_every_runtime_offers_ckpe_stages_through_its_lock(capsys, monkeypatch):
    driver = _load_driver()
    spec = importlib.util.spec_from_file_location(
        "f4ck_ckpe_wrapper", HERE / "apply_fallout4_ckpe_evidence.py")
    wrapper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrapper)
    locks = {runtime["ckpe_lock"] for runtime in driver.RUNTIMES.values()}
    assert locks == {Path(path).name for path in wrapper.LOCK_PATHS}
    monkeypatch.setitem(driver.RUNTIMES["246"], "ckpe_lock", None)
    try:
        driver.main(["ckpe-dry"])
    except SystemExit as stop:
        assert stop.code == 2
    else:
        raise AssertionError("ckpe-dry ran without a lock")
    assert "no CKPE evidence lock" in capsys.readouterr().err


def test_default_temp_dir_is_not_a_removable_drive(monkeypatch):
    driver = _load_driver()
    seen = {}
    monkeypatch.setattr(driver, "_inspect_source", lambda _path: {})
    def stop(temp_dir, _cpu, _heap=None):
        seen["temp"] = temp_dir
        raise SystemExit(0)
    monkeypatch.setattr(driver, "_start_ghidra", stop)
    try:
        driver.main(["metrics"])
    except SystemExit:
        pass
    assert not str(seen["temp"]).upper().startswith("D:")


def test_ckpe_root_prefers_explicit_then_environment(tmp_path, monkeypatch):
    driver = _load_driver()
    explicit = tmp_path / "explicit"
    configured = tmp_path / "configured"
    explicit.mkdir()
    configured.mkdir()
    monkeypatch.setenv("BGS_CKPE_ROOT", os.fspath(configured))
    assert driver._resolve_ckpe_root(explicit) == explicit.resolve()
    assert driver._resolve_ckpe_root(None) == configured.resolve()


def _java_targets():
    source = (HERE / "VerifyAndFinalizeFallout4CreationKit.java").read_text(
        encoding="utf-8")
    start = source.index("TARGETS = {")
    table = source[start:source.index("};", start)]
    targets = {}
    for block in table.split("new Target(")[1:]:
        strings = re.findall(r'"((?:[^"\\]|\\.)*)"', block)
        rvas = re.findall(r"0x([0-9A-F]+)L", block[
            block.index("new long[]"):block.index("new String[]")])
        anchors = re.findall(r'"([0-9a-f]+)"', block[block.index("new String[]"):])
        assert len(rvas) == len(anchors)
        targets[strings[0].lower()] = {
            "path": strings[1],
            "category": strings[2],
            "min_bookmarks": int(re.search(
                r'"BGS CKPE FO4 [^"]+",\s*(\d+)', block).group(1)),
            "anchors": [(int(rva, 16), value) for rva, value in zip(rvas, anchors)],
        }
    return targets


def test_java_finalizer_targets_agree_with_ckpe_locks():
    driver = _load_driver()
    spec = importlib.util.spec_from_file_location(
        "f4ck_ckpe_evidence", HERE / "ckpe_evidence.py")
    evidence = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evidence)
    java = _java_targets()
    assert set(java) == {runtime["sha256"] for runtime in driver.RUNTIMES.values()}
    for key, runtime in driver.RUNTIMES.items():
        lock = _lock(runtime["ckpe_lock"])
        target = java[lock["target"]["sha256"]]
        assert target["path"] == driver.FOLDER_PATH + "/" + runtime["program_name"]
        assert target["category"] == evidence.annotation_profile(lock)["bookmark_type"]
        assert target["anchors"] == [
            (anchor["rva"], anchor["bytes"]) for anchor in lock["target"]["anchors"]]
    assert java[driver.RUNTIMES["137"]["sha256"]]["min_bookmarks"] == 392
