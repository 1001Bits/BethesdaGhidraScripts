"""RTTI_ labels for runtimes whose address library lacks the header's IDs.

Regression for 2026-10-31: CommonLibF4's IDs_RTTI.h carries 1.11.x
TypeDescriptor IDs only, NG 1.10.984 numbers its TypeDescriptors differently,
and the NG importer therefore placed no RTTI_ label at all (F4SE confirms 3,829
of them).  Also: the community 1.11.221 / 1.11.240 PDB publics reached the
importers as declarations (``BSReadWriteLock::UnlockRead(void)``).
Everything runs on synthetic images -- no game executable needed.
"""
from __future__ import annotations

import csv
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "core"
for directory in (HERE, CORE, HERE.parent / "commonlibsf"):
    if str(directory) not in sys.path:
        sys.path.append(str(directory))

import rtti_port  # noqa: E402
from vtable_label_check import SectionImage  # noqa: E402

IMAGE_BASE = 0x140000000
DATA = 0x1000
TYPE_INFO_VFTABLE = IMAGE_BASE + 0x999


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class _Image:
    def __init__(self, pad=0x40):
        self.data = bytearray(pad)       # a different pad = a different build

    def append(self, blob):
        while len(self.data) % 8:
            self.data.append(0)
        rva = DATA + len(self.data)
        self.data += blob
        return rva

    def td(self, decorated, vftable=TYPE_INFO_VFTABLE):
        return self.append(struct.pack("<QQ", vftable, 0)
                           + decorated.encode("latin-1") + b"\0")

    def image(self):
        return SectionImage(IMAGE_BASE, 0x100000, [(DATA, bytes(self.data))])

    def write(self, path):
        """Smallest PE32+ ``pe_layout.PELayout`` accepts: one .data section."""
        pe_layout = _load("pe_layout_rtti_port_test",
                          HERE.parent / "commonlibsf" / "pe_layout.py")
        raw_offset = 0x400
        dos = bytearray(0x80)
        dos[:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
        optional = bytearray(240)
        struct.pack_into("<H", optional, 0, 0x20B)
        struct.pack_into("<Q", optional, 24, IMAGE_BASE)
        struct.pack_into("<I", optional, 56, 0x100000)
        section = struct.pack("<8sIIIIIIHHI", b".data", len(self.data), DATA,
                              len(self.data), raw_offset, 0, 0, 0, 0, 0xC0000040)
        blob = bytes(dos) + b"PE\0\0" + coff + bytes(optional) + section
        blob += b"\0" * (raw_offset - len(blob)) + bytes(self.data)
        path.write_bytes(blob)
        return pe_layout.PELayout.read(str(path))


def _rtti(name, **offsets):
    return dict({"n": name, "t": "label", "sig": "", "src": "CommonLibF4"}, **offsets)


def test_type_descriptors_are_found_by_the_type_info_vftable():
    b = _Image()
    actor = b.td(".?AVActor@@")
    form = b.td(".?AVTESForm@@")
    first, second = b.td(".?AVDup@@"), b.td(".?AVDup@@")
    b.td(".?AVStray@@", vftable=IMAGE_BASE + 0x123)      # not a TypeDescriptor
    b.append(b"text .?AVLoose@@\0")                      # a bare string
    assert rtti_port.scan_type_descriptors(b.image()) == {
        ".?AVActor@@": [actor], ".?AVTESForm@@": [form], ".?AVDup@@": [first, second]}


def test_labels_are_placed_only_by_an_exact_confirmed_unique_name():
    sibling, target = _Image(), _Image(pad=0x80)
    s_actor, t_actor = sibling.td(".?AVActor@@"), target.td(".?AVActor@@")
    s_form, t_form = sibling.td(".?AVTESForm@@"), target.td(".?AVTESForm@@")
    s_dup = sibling.td(".?AVDup@@")
    target.td(".?AVDup@@"), target.td(".?AVDup@@")
    s_nested, t_nested = (sibling.td(".?AVB@A@@"), target.td(".?AVB@A@@"))
    s_lambda = sibling.td(".?AV<lambda_0123456789abcdef0123456789abcdef>@@")
    target.td(".?AV<lambda_0123456789abcdef0123456789abcdef>@@")
    symbols = [
        _rtti("RTTI_Actor", **{"240": s_actor}),
        _rtti("RTTI_PlayerCharacter", **{"240": s_form}),      # sibling refutes it
        _rtti("RTTI_Dup", **{"240": s_dup}),                   # two in the target
        _rtti("RTTI_TESForm", **{"240": s_form, "ng": t_form}),  # placed by ID
        _rtti("RTTI_TESForm", **{"240": s_form}),              # its TD is taken
        _rtti("RTTI_A__B", **{"240": s_nested}),               # one ID, two names:
        _rtti("RTTI_A_B", **{"240": s_nested}),                # contested
        _rtti("RTTI__lambda_0123456789abcdef0123456789abcdef_", **{"240": s_lambda}),
        _rtti("RTTI_Rejected", **{"240": s_actor, "rejected_offsets": {"ng": "data"}}),
        {"n": "Actor::Update", "t": "func", "240": s_actor},
    ]
    lines = []
    placed = rtti_port.port_rtti_labels(
        symbols, {"240": sibling.image(), "ng": target.image()},
        targets=("ng",), log=lines.append)
    assert [(s["n"], key) for s, key in placed] == [("RTTI_Actor", "ng")]
    assert symbols[0]["ng"] == t_actor
    assert symbols[0]["ported_offsets"] == {"ng": "rtti:240"}
    assert all("ng" not in s for s in symbols[1:3] + symbols[4:])
    assert symbols[3]["ng"] == t_form and "ported_offsets" not in symbols[3]
    assert t_nested not in [s.get("ng") for s in symbols]
    assert lines == ["RTTI_ labels placed by TypeDescriptor name [ng]: 1 "
                     "(6 TypeDescriptors scanned, 2 contested left out)"]


def test_two_siblings_must_agree_on_the_name():
    first, second, target = _Image(), _Image(pad=0x50), _Image(pad=0x80)
    a = first.td(".?AV?$BSTArray@M@@")
    b = second.td(".?AV?$BSTArray@H@@")
    target.td(".?AV?$BSTArray@M@@")
    symbols = [_rtti("RTTI_BSTArray_float_", **{"240": a, "221": b})]
    assert rtti_port.port_rtti_labels(
        symbols, {"240": first.image(), "221": second.image(), "ng": target.image()},
        targets=("ng",), log=lambda _l: None) == []


def test_generator_places_ng_labels_and_checks_desktop_rtti(tmp_path, monkeypatch):
    gen = _load("f4_parser_rtti_port_test", HERE / "parse_commonlib_types.py")
    monkeypatch.setattr(gen, "SCRIPT_DIR", str(tmp_path / "commonlibf4"))
    monkeypatch.setattr(gen, "PROJECT_DIR", str(tmp_path))
    reports = tmp_path / "build" / "evidence" / "vtable_labels" / "commonlibf4"
    b240, bng = _Image(), _Image(pad=0x80)
    actor_240, actor_ng = b240.td(".?AVActor@@"), bng.td(".?AVActor@@")
    form_240 = b240.td(".?AVTESForm@@")
    func_240 = b240.td(".$$A6AXXZ")                        # a function type
    runtime_ni = b240.append(bytes(16))                     # NiRTTI, zero in image
    layouts = {"240": b240.write(tmp_path / "240.exe"), "ng": bng.write(tmp_path / "ng.exe")}
    symbols = [_rtti("RTTI_Actor", id=4839606, **{"240": actor_240}),
               _rtti("RTTI_PlayerCharacter", id=4839610, **{"240": form_240}),
               _rtti("RTTI_void___", id=4839612, **{"240": func_240}),
               _rtti("NiRTTI_NiNode", id=4797767, **{"240": runtime_ni})]

    gen.place_rtti_labels(symbols, layouts)
    assert symbols[0]["ng"] == actor_ng
    assert symbols[0]["sections"] == {"ng": ".data"}
    assert symbols[0]["target_sha256"] == {"ng": layouts["ng"].sha256}

    gen.validate_vtable_labels(symbols, layouts)
    assert symbols[0]["240"] == actor_240 and symbols[0]["ng"] == actor_ng
    assert "240" not in symbols[1]                          # TESForm, not ours
    assert symbols[1]["rejected_offsets"] == {"240": "rtti_mismatch"}
    assert symbols[2]["240"] == func_240                    # not comparable: kept
    assert symbols[3]["240"] == runtime_ni                  # runtime-filled: kept
    rows = list(csv.DictReader(
        (reports / "vtable_labels_dropped_240_rtti.csv").open(encoding="utf-8")))
    assert [(r["label"], r["id"]) for r in rows] == [("RTTI_PlayerCharacter", "4839610")]
    for name in ("vtable_labels_dropped_ng_rtti.csv",
                 "vtable_labels_dropped_240_nirtti.csv"):
        assert (reports / name).is_file()


def test_fallback_names_become_plain_and_keep_their_text():
    gen = _load("f4_parser_plain_names_test", HERE / "parse_commonlib_types.py")
    entries = [
        {"n": "BSReadWriteLock::UnlockRead(void)", "t": "func", "240": 0x10},
        {"n": "public: virtual void __cdecl CXAPOBase::UnlockForProcess(void)",
         "t": "func", "240": 0x20},
        {"n": "TESFile::GetChunkData(char*)", "t": "func", "240": 0x30},
        {"n": "TESFile::GetChunkData(uint)", "t": "func", "240": 0x40},
        {"n": "PlayerCameraTransitionState::Update(BSTSmartPointer<TESCameraState,BSTSm",
         "t": "func", "240": 0x50},
        {"n": "inflate", "t": "func", "240": 0x60},
        {"n": "Actor::Update", "t": "func", "240": 0x70},
        {"n": "Actor::Update", "t": "func", "240": 0x80},     # not the stripping's doing
    ]
    out, stats = gen.plain_symbol_names(entries, "240")
    assert [e["n"] for e in out] == [
        "BSReadWriteLock::UnlockRead", "CXAPOBase::UnlockForProcess",
        "TESFile::GetChunkData", "TESFile::GetChunkData",
        "PlayerCameraTransitionState::Update", "inflate", "Actor::Update",
        "Actor::Update"]
    assert out[0]["symbol_text"] == "BSReadWriteLock::UnlockRead(void)"
    assert out[3]["symbol_text"] == "TESFile::GetChunkData(uint)"
    assert "symbol_text" not in out[5] and entries[0]["n"].endswith("(void)")
    assert stats == {"renamed": 5, "shared_names": 1, "shared_addresses": 2}
    again, stats = gen.plain_symbol_names(out, "240")
    assert again == out and stats["renamed"] == 0
