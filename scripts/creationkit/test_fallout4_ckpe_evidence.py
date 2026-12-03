import ast
import importlib.util
import json
import sys
import types
from pathlib import Path


SCRIPT_DIR = Path(__file__).parent
MODULE_PATH = SCRIPT_DIR / "ckpe_evidence.py"
SPEC = importlib.util.spec_from_file_location("ckpe_evidence_fo4_tested", MODULE_PATH)
ckpe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ckpe)


def _lock(name):
    return json.loads((SCRIPT_DIR / "refs" / name).read_text(encoding="utf-8"))


def test_fallout4_lock_pins_exact_editor_and_ckpe_snapshot():
    lock = _lock("ckpe_fo4_1_11_137_0.lock.json")
    assert lock["schema"] == ckpe.LOCK_SCHEMA
    assert lock["target"]["version_string"] == "1.11.137.0"
    assert lock["target"]["file_version"] == [1, 11, 137, 0]
    assert lock["target"]["file_size"] == 69017440
    assert lock["target"]["sha256"] == \
        "222fd0aad949e76721d85c922ae508ada6816ba2f3e1fc11647c7239c24c2e13"
    assert lock["source"]["commit"] == \
        "cfd8533d7522822242d0b0602fe77d17bc929cea"
    assert lock["source"]["database"] == {
        "canonical_tree_sha256":
            "0e42fa72021012e12403f9cbb63e13c6bc85cc5764e487053d27fff5f1aafd54",
        "file_count": 87,
        "path": "Database/FO4/1_11_137_0",
    }
    assert lock["source"]["patch_sources"] == {
        "canonical_tree_sha256":
            "ade689c2f29a281025ac80217c96889d757b94651a4e46319250c1d3abd3fa62",
        "file_count": 76,
        "path": "CKPE.Fallout4/Src/Patches",
    }


def test_fallout4_246_lock_remaps_the_pinned_137_database():
    lock = _lock("ckpe_fo4_1_11_246_0.lock.json")
    old = _lock("ckpe_fo4_1_11_137_0.lock.json")
    assert lock["schema"] == ckpe.LOCK_SCHEMA
    for key in ("commit", "database", "patch_sources", "repository", "license"):
        assert lock["source"][key] == old["source"][key]
    assert lock["target"]["version_string"] == "1.11.246.0"
    assert lock["target"]["file_version"] == [1, 11, 246, 0]
    assert lock["target"]["file_size"] == 69108576
    assert lock["target"]["sha256"] == \
        "88abbb8dd6cb9e3f81df62e25b7878463ccf22b2d56a656d92074dda20127e1a"
    tables = lock["source"]["address_tables"]
    assert tables["commit"] == "16b367ffdf696b56079697ed0857af9d83811901"
    assert tables["from"] == {
        "git_blob": "78712e693089282b08506608fe1901d03100e824",
        "id_count": 1102933,
        "incremental_link_first_stub_rva": 0x1005,
        "path": "Database/FO4/CKPEBins/version-1-11-137-0.txt",
        "sha256": "97702a60148114093b0e83ac081d8a0c9603bc32adffaaee27b727fcfc272226",
        "version_string": "1.11.137.0",
    }
    assert tables["to"] == {
        "git_blob": "89df15b535701021a3d0ec3b84faeec5340a89c9",
        "id_count": 1104217,
        "path": "Database/FO4/CKPEBins/version-1-11-246-0.txt",
        "sha256": "1419cf73675c1569a199e24f63122c48901f8adea2a2b10a272a5581b26cc0d7",
        "version_string": "1.11.246.0",
    }
    profile = ckpe.annotation_profile(lock)
    assert profile["label_prefix"] == "CKPE_FO4_1_11_246_0"
    assert profile["marker_prefix"] == "[BGS:ckpe:fo4:1.11.246.0:"
    assert profile["bookmark_type"] == "BGS CKPE FO4 1.11.246.0"
    assert profile["report_stem"] == "ckpe_fo4_1_11_246_0"
    old_profile = ckpe.annotation_profile(old)
    for key in ("label_prefix", "marker_prefix", "bookmark_type", "report_stem"):
        assert profile[key] != old_profile[key]


def test_source_stub_grid_starts_at_the_137_incremental_link_table():
    # 1.11.137.0 is incrementally linked too: its .text starts with int3
    # padding and then the first 5-byte jmp stub at RVA 0x1005.
    anchor = next(anchor for anchor in
                  _lock("ckpe_fo4_1_11_137_0.lock.json")["target"]["anchors"]
                  if anchor["rva"] == 0x1000)
    raw = bytes.fromhex(anchor["bytes"])
    assert raw[:5] == b"\xcc" * 5 and raw[5] == 0xE9 and raw[10] == 0xE9
    spec = ckpe.address_remap_spec(_lock("ckpe_fo4_1_11_246_0.lock.json"))
    assert spec["from"]["incremental_link_first_stub_rva"] == 0x1005


def test_cross_version_lock_requires_matching_address_tables():
    assert ckpe.address_remap_spec(_lock("ckpe_fo4_1_11_137_0.lock.json")) is None
    assert ckpe.address_remap_spec(_lock("ckpe_sse_1_6_1378_1.lock.json")) is None
    spec = ckpe.address_remap_spec(_lock("ckpe_fo4_1_11_246_0.lock.json"))
    assert spec["from"]["version_string"] == "1.11.137.0"
    assert spec["to"]["version_string"] == "1.11.246.0"

    def refused(edit):
        lock = _lock("ckpe_fo4_1_11_246_0.lock.json")
        edit(lock)
        try:
            ckpe.address_remap_spec(lock)
        except ckpe.CKPEEvidenceError:
            return True
        return False

    assert refused(lambda lock: lock["source"].pop("address_tables"))
    assert refused(lambda lock: lock["source"]["address_tables"]["to"].update(
        version_string="1.11.240.0"))
    assert refused(lambda lock: lock["source"]["address_tables"]["from"].update(
        path="../outside.txt"))
    assert refused(lambda lock: lock["source"]["address_tables"]["to"].update(
        sha256="not-a-hash"))
    assert refused(lambda lock: lock["target"].update(version_string="1.11.137.0"))


def test_fallout4_wrapper_selects_the_lock_by_import_sha256():
    spec = importlib.util.spec_from_file_location(
        "apply_fallout4_ckpe_evidence_tested",
        SCRIPT_DIR / "apply_fallout4_ckpe_evidence.py")
    wrapper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrapper)

    class Program:
        def __init__(self, sha256):
            self.sha256 = sha256

        def getExecutableSHA256(self):
            return self.sha256

    for name in ("ckpe_fo4_1_11_137_0.lock.json", "ckpe_fo4_1_11_246_0.lock.json"):
        sha256 = _lock(name)["target"]["sha256"].upper()
        assert Path(wrapper.lock_for(Program(sha256))).name == name
    for sha256 in (None, "", _lock("ckpe_sse_1_6_1378_1.lock.json")["target"]["sha256"]):
        try:
            wrapper.lock_for(Program(sha256))
        except wrapper.evidence.CKPEEvidenceError:
            continue
        raise AssertionError("accepted a non-Fallout 4 Program")


class _Space:
    def getAddress(self, offset):
        return _Address(offset)

    def equals(self, other):
        return isinstance(other, _Space)


class _Address:
    def __init__(self, offset):
        self.offset = int(offset)

    def getOffset(self):
        return self.offset

    def add(self, delta):
        return _Address(self.offset + int(delta))

    def getAddressSpace(self):
        return _SPACE


_SPACE = _Space()
_BASE = 0x140000000


class _FakeProgram:
    """Just the Program surface ``_plan_rows`` and ``_apply_rows`` touch."""

    def __init__(self, text, functions):
        self.text = text
        self.functions = functions
        self.labels = {}
        self.comments = {}
        self.bookmarks = {}

    def _inside(self, address):
        return 0 <= address.offset - (_BASE + 0x1000) < len(self.text)

    # Memory, address factory and managers are all this object.
    def getMemory(self):
        return self

    def getAddressFactory(self):
        return self

    def getDefaultAddressSpace(self):
        return _SPACE

    def getBlock(self, address):
        return self if self._inside(address) else None

    def contains(self, address):
        return self._inside(address)

    def getName(self):
        return ".text"

    def isExecute(self):
        return True

    def getByte(self, address):
        value = self.text[address.offset - _BASE - 0x1000]
        return value - 256 if value > 127 else value

    def getSymbolTable(self):
        return self

    def getFunctionManager(self):
        return self

    def getListing(self):
        return self

    def getBookmarkManager(self):
        return self

    def getSymbols(self, name):
        if name not in self.labels:
            return []
        address = _Address(self.labels[name])
        return [types.SimpleNamespace(getAddress=lambda: address)]

    def createLabel(self, address, name, _source):
        self.labels[name] = address.offset
        return types.SimpleNamespace(getAddress=lambda: address)

    def getFunctionAt(self, address):
        name = self.functions.get(address.offset)
        return types.SimpleNamespace(getName=lambda: name) if name else None

    def getComment(self, _kind, address):
        return self.comments.get(address.offset)

    def setComment(self, address, _kind, text):
        self.comments[address.offset] = text

    def setBookmark(self, address, kind, category, text):
        self.bookmarks[address.offset] = (kind, category, text)

    def getCurrentTransactionInfo(self):
        return None

    def startTransaction(self, _name):
        return 1

    def endTransaction(self, _transaction, _success):
        return True


def test_remapped_rows_are_verified_and_annotated_in_the_246_namespace(
        monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "apply_ckpe_evidence_remap_tested", SCRIPT_DIR / "apply_ckpe_evidence.py")
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    ghidra = {name: types.ModuleType(name) for name in (
        "ghidra", "ghidra.program", "ghidra.program.model",
        "ghidra.program.model.symbol", "ghidra.program.model.listing")}
    ghidra["ghidra.program.model.symbol"].SourceType = types.SimpleNamespace(
        IMPORTED="IMPORTED")
    ghidra["ghidra.program.model.listing"].CodeUnit = types.SimpleNamespace(
        PLATE_COMMENT="PLATE")
    for name, module in ghidra.items():
        monkeypatch.setitem(sys.modules, name, module)

    text = bytearray(0x1000)
    text[0x200:0x204] = bytes.fromhex("48895C24")
    text[0x300:0x302] = b"\x90\x90"
    for stub in (0x5, 0xA, 0xF):
        text[stub] = 0xE9
    # ID tables: 2130 has two IDs, 15 is absent from the target, 2120 has none.
    tables = {
        "from": {"blob": b"10\t2100\n11\t2110\n13\t2130\n14\t2130\n15\t2140\n"
                         b"16\t1005\n17\t2151\n"},
        "to": {"blob": b"10\t1200\n11\t1300\n16\t100A\n17\t100F\n"},
    }
    remap_spec = {"from": {"id_count": 7}, "to": {"id_count": 4}}
    rvas = (0x2100, 0x2110, 0x2120, 0x2130, 0x2140, 0x1005, 0x2151, 0)
    signatures = ("48895C24", "48895C24", "90", "90", "90", "<nope>", "<nope>", "90")
    patch = {
        "file": "Patch.relb", "patch_name": "Patch", "version": 1,
        "format": "extended",
        "rows": [{
            "index": index, "rva": rva, "declared_mask_length": 0,
            "signature": signature, "signature_length_consistent": True,
            "database_line": index + 4,
        } for index, (rva, signature) in enumerate(zip(rvas, signatures))],
    }
    remap = {
        "by_rva": driver.evidence.build_address_remap(tables, remap_spec, rvas),
        "stubs": {0x100A: 0x1200, 0x100F: 0x1300},
        "first_stub_rva": 0x1005,
    }
    profile = ckpe.annotation_profile(_lock("ckpe_fo4_1_11_246_0.lock.json"))
    program = _FakeProgram(text, {_BASE + 0x100A: "thunk_FUN_14000100a"})
    rows = driver._plan_rows(
        program, {"image_base": _BASE, "image_size": 0x3000}, [patch], {},
        profile, remap)
    assert [row["action"] for row in rows] == [
        "would_apply",
        "skipped_signature_mismatch",
        "skipped_remap_no_source_id",
        "skipped_remap_ambiguous_source_id",
        "skipped_remap_missing_target_id",
        "would_apply",
        "skipped_remap_stub_kind_mismatch",
        "skipped_invalid_rva",
    ]
    assert rows[0]["rva"] == 0x1200 and rows[0]["source_rva"] == 0x2100
    assert rows[3]["address_ids"] == [13, 14]
    assert rows[6]["remap_status"] == "stub_kind_mismatch"
    # A stub target is checked and annotated at the stub, never its body.
    assert rows[5]["rva"] == 0x100A
    assert rows[5]["incremental_stub_body_rva"] == 0x1200

    driver._apply_rows(program, rows, "c" * 40, profile, "1.11.137.0")
    assert program.labels == {"CKPE_FO4_1_11_246_0_Patch_000": _BASE + 0x1200}
    assert rows[5]["action"] == "applied_label_skipped_function_entry"
    assert sorted(program.bookmarks) == [_BASE + 0x100A, _BASE + 0x1200]
    assert {category for _kind, category, _text in program.bookmarks.values()} == {
        "BGS CKPE FO4 1.11.246.0"}
    stub_note = program.comments[_BASE + 0x100A]
    assert stub_note.startswith("[BGS:ckpe:fo4:1.11.246.0:Patch.relb:5] ")
    assert "remapped_from=1.11.137.0:0x1005 ID=16" in stub_note
    assert "incremental_stub_body=0x1200" in stub_note
    assert ":5]" not in program.comments[_BASE + 0x1200]
    assert _BASE + 0x1300 not in program.comments


def test_fallout4_annotation_namespace_is_distinct_from_skyrim():
    fallout = ckpe.annotation_profile(_lock("ckpe_fo4_1_11_137_0.lock.json"))
    skyrim = ckpe.annotation_profile(_lock("ckpe_sse_1_6_1378_1.lock.json"))
    assert fallout == {
        "family": "FO4",
        "version": "1.11.137.0",
        "display_name": "Fallout 4 Creation Kit",
        "label_prefix": "CKPE_FO4_1_11_137_0",
        "marker_prefix": "[BGS:ckpe:fo4:1.11.137.0:",
        "bookmark_type": "BGS CKPE FO4 1.11.137.0",
        "report_stem": "ckpe_fo4_1_11_137_0",
    }
    assert fallout["label_prefix"] != skyrim["label_prefix"]
    assert fallout["marker_prefix"] != skyrim["marker_prefix"]
    assert ckpe.safe_label("Add Change Ref.relb", 3,
                           fallout["label_prefix"]) == \
        "CKPE_FO4_1_11_137_0_Add_Change_Ref_003"


def test_cross_game_target_manifests_are_not_interchangeable():
    core_path = SCRIPT_DIR.parent / "core" / "binary_identity.py"
    spec = importlib.util.spec_from_file_location("binary_identity_fo4_tested",
                                                  core_path)
    binary_identity = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(binary_identity)
    fallout = _lock("ckpe_fo4_1_11_137_0.lock.json")["target"]
    skyrim = _lock("ckpe_sse_1_6_1378_1.lock.json")["target"]
    matches, reasons = binary_identity.manifest_matches(fallout, skyrim)
    assert matches is False
    assert any(reason.startswith("sha256:") for reason in reasons)
    assert any(reason.startswith("file_version:") for reason in reasons)


def test_fallout4_legacy_recipes_fail_closed():
    unsupported = [
        '!_0_48895C240857',
        's_find_"DestructionNode"',
        'h_"create func"',
        '48895C240857+37',
        'E8????????_REMOVED',
    ]
    for recipe in unsupported:
        parsed = ckpe.parse_signature(recipe)
        assert parsed["kind"] == "unsupported"
        assert ckpe.match_signature(lambda _rva, size: b"\0" * size,
                                    0x1000, recipe)["status"] == "unsupported"


def test_fallout4_wrapper_and_shared_driver_have_no_function_mutators():
    forbidden = {
        "createFunction", "setName", "setNameAndNamespace", "setPrimary",
    }
    called = set()
    for name in ("apply_ckpe_evidence.py", "apply_fallout4_ckpe_evidence.py"):
        tree = ast.parse((SCRIPT_DIR / name).read_text(encoding="utf-8"))
        called.update(
            node.func.attr for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        )
    assert called.isdisjoint(forbidden)
