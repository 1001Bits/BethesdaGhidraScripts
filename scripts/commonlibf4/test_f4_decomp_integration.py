"""Tests for D1-D8 adoption from momusdigital/f4_decomp and fnv_decomp."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

F4_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = F4_DIR.parent
CORE_DIR = SCRIPTS_DIR / "core"
FNV_DIR = SCRIPTS_DIR / "commonlibnvse"
for d in (CORE_DIR, F4_DIR, FNV_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import audit_fnv_decomp  # noqa: E402
import binary_identity  # noqa: E402
import f4_decomp_corpus  # noqa: E402
import f4_decomp_layouts  # noqa: E402
import pe_unwind  # noqa: E402
import symbol_normalize  # noqa: E402


def test_d7_steady_normalizer_and_wrapper_stripping():
    steady = symbol_normalize.SteadyNormalizer()
    a = steady("?Foo@?A0x1234abcd@@YAXV<lambda_0123456789abcdef0123456789abcdef>@@@Z")
    b = steady("?Foo@?A0xdeadbeef@@YAXV<lambda_0123456789abcdef0123456789abcdef>@@@Z")
    assert a == b
    assert "?A0x@" in a and "<lambda_1>" in a

    assert symbol_normalize.strip_decomp_wrappers(
        "f4m_140001080::BGSAIWorldLocation::RecycleChildren_140001080"
    ) == "BGSAIWorldLocation::RecycleChildren"
    assert symbol_normalize.has_decomp_wrapper("f4m_140001080::Actor::Update")
    assert not symbol_normalize.has_decomp_wrapper("Actor::Update")
    assert symbol_normalize.is_placeholder_symbol("FUN_140001230")
    assert symbol_normalize.is_placeholder_symbol("??_C@_05ABCD@hello?$AA@")
    assert not symbol_normalize.is_placeholder_symbol("PowerArmor::SwitchToPowerArmor")
    assert symbol_normalize.bare_qualified_name(
        "public: void __cdecl NiTransform::Invert(class NiTransform &) const"
    ) == "NiTransform::Invert"
    assert symbol_normalize.bare_qualified_name(
        "class hkClass const hkpVehicleInstanceClass"
    ) == "hkpVehicleInstanceClass"


def test_d7_collect_split_function_chunks_handles_multi_hop_and_cycles():
    rows = [
        {"begin_rva": 0x1000, "end_rva": 0x1100, "unwind": {}},
        {"begin_rva": 0x2000, "end_rva": 0x2040, "unwind": {"chained": {"begin_rva": 0x1000}}},
        {"begin_rva": 0x2100, "end_rva": 0x2120, "unwind": {"chained": {"begin_rva": 0x2000}}},
        # Defensive cycle
        {"begin_rva": 0x3000, "end_rva": 0x3010, "unwind": {"chained": {"begin_rva": 0x3020}}},
        {"begin_rva": 0x3020, "end_rva": 0x3030, "unwind": {"chained": {"begin_rva": 0x3000}}},
    ]
    chunks = pe_unwind.collect_split_function_chunks(rows)
    assert [c["begin_rva"] for c in chunks[0x1000]] == [0x2000, 0x2100]
    assert 0x3000 not in chunks and 0x3020 not in chunks


def test_d7_text_probes_helper_validates_on_real_pe():
    pe = SCRIPTS_DIR.parent / "exes" / "fnv" / "og" / "FalloutNV.exe"
    if not pe.is_file():
        pytest.skip("FalloutNV.exe not staged")
    # Hash 64 bytes inside .text and verify match_text_probes returns True
    manifest = binary_identity.inspect_pe(str(pe), include_sha256=False)
    text_sec = next(s for s in manifest["sections"] if s["executable"])
    rva = int(text_sec["rva"]) + 0x100
    probed = binary_identity.compute_text_probes(str(pe), [{"rva": hex(rva), "size": 64}])
    assert len(probed) == 1 and len(probed[0]["sha256"]) == 64
    ok, hits, need = binary_identity.match_text_probes(
        str(pe), {"need": 1, "probes": probed}
    )
    assert ok and hits == 1 and need == 1


def test_d1_d2_d4_d6_cc0_f4_decomp_refs_load_and_build_og_json(tmp_path):
    t1 = f4_decomp_corpus.load_tier1_entries()
    st = f4_decomp_corpus.load_pdb_staging_entries()
    assert len(t1) > 10000
    assert len(st) > 5000
    # Zero f4m_ wrapper pollution in loaded display names
    assert all("f4m_" not in r["name"] for r in t1[:2000])
    assert all("f4m_" not in r["name"] for r in st[:2000])
    # Third-party library range classification (D6)
    tp = f4_decomp_corpus.load_third_party_ranges()
    assert set(tp["libraries"]) >= {"vs2005", "vs2008", "vs2010"}
    assert "nvapi" in (f4_decomp_corpus.classify_third_party_rva(0x29380c0, tp) or "").lower()
    # D4 OG JSON generator
    out = tmp_path / "fallout4_og_funcs.json"
    stats = f4_decomp_corpus.build_og_funcs_json(out, include_unnamed_bounds=False)
    assert stats["named"] > 15000
    loaded = json.loads(out.read_text(encoding="utf-8"))
    assert loaded["image_base"] == "0x140000000"
    assert len(loaded["functions"]) == stats["total"]


def test_d5_f4_decomp_layouts_fill_opaque_stubs_and_never_clobber_real_structs():
    structs = {
        "RE::BSFaceGenAnimationData": {
            "name": "BSFaceGenAnimationData", "full_name": "RE::BSFaceGenAnimationData",
            "size": 0, "record_kind": "class", "fields": [], "bases": [], "has_vtable": False,
        },
        "RE::hkAabb16": {
            "name": "hkAabb16", "full_name": "RE::hkAabb16",
            "size": 0, "record_kind": "struct", "fields": [], "bases": [], "has_vtable": False,
        },
        "RE::Actor": {
            "name": "Actor", "full_name": "RE::Actor",
            "size": 0x490, "record_kind": "class",
            "fields": [{"name": "existing", "type": "u32", "offset": 0, "size": 4}],
            "bases": [], "has_vtable": True,
        },
    }
    enums = {}
    res = f4_decomp_layouts.apply_f4_decomp_enrichments(structs, enums, verbose=False)
    assert res["filled"] == 2
    assert res["added"] == 2  # hkbContext + hkbGeneratorOutput
    assert structs["RE::BSFaceGenAnimationData"]["size"] == 0x2E8
    assert structs["RE::hkAabb16"]["size"] == 0x10
    assert structs["RE::hkbContext"]["size"] == 0x60
    assert structs["RE::hkbGeneratorOutput"]["size"] == 0x10
    assert "RE::BSFaceGenAnimationData::LIP_SYNC_STATE" in enums
    # Never overwrites real non-zero layout, only adds header-path description
    assert structs["RE::Actor"]["size"] == 0x490
    assert structs["RE::Actor"]["fields"][0]["name"] == "existing"
    assert "game/ai/actor.h" in structs["RE::Actor"].get("description", "")
    assert len(f4_decomp_layouts.IVIRTUALMACHINE_VTABLE_SLOTS) == 62


def test_d8_fnv_decomp_extra_loads_cleanly():
    extra = audit_fnv_decomp.load_fnv_decomp_extra()
    assert len(extra) > 500
    assert all(not symbol_normalize.is_placeholder_symbol(e["n"]) for e in extra)
    assert all(e["src"] == "fnv_decomp-cc0" for e in extra)


def test_symbol_hygiene_and_length_truncation():
    import ghidra_import_gen as gig
    import msvc_sig_parser as msp
    import port_names_fuzzy as pnf
    import collections
    from types import SimpleNamespace

    # Name hygiene
    assert symbol_normalize.clean_ported_symbol_name("::scrt_initialize_onexit_tables") == "scrt_initialize_onexit_tables"
    assert symbol_normalize.clean_ported_symbol_name("GameScript::`anonymous_namespace&apos;::Foo") == "GameScript::`anonymous_namespace'::Foo"
    assert symbol_normalize.clean_ported_symbol_name("BGSStoryTeller::BGSStoryTeller::ProcessEvent") == "BGSStoryTeller::ProcessEvent"
    # Constructors must NEVER be collapsed
    assert symbol_normalize.clean_ported_symbol_name("Actor::Actor") == "Actor::Actor"
    assert symbol_normalize.clean_ported_symbol_name("RE::Actor::Actor") == "RE::Actor::Actor"

    # Ghidra 2,000-char symbol length cap in sanitizer
    long_name = "Scaleform::HashSetBase<" + ",".join(f"TypeArg{i}" for i in range(260)) + ">::Add"
    assert len(long_name) > 2000
    sanitized = gig.sanitize_symbol_name(long_name)
    assert len(sanitized) <= 1900
    assert sanitized == gig.sanitize_symbol_name(long_name)  # deterministic

    # MSVC prototype -> structured sd parser
    s_set, s_al, e_set, e_al = msp.build_type_index({"RE::Actor", "RE::BGSActionData"}, {"RE::FORM_TYPE"})
    sd = msp.parse_msvc_prototype(
        "public: bool __cdecl BGSActionData::CopyTo(class BGSActionData const &, enum FORM_TYPE) const",
        s_set, s_al, e_set, e_al, pointer_size=8,
    )
    assert sd == ["bool", [["p0", "ptr:struct:RE::BGSActionData"], ["p1", "enum:RE::FORM_TYPE"]], 0]
    # Deleting destructor returns ptr; return-less non-ctor/dtor fails closed
    assert msp.parse_msvc_prototype("Scaleform::SysAlloc::`scalar_deleting_destructor'(uint)", s_set, s_al, e_set, e_al) == ["ptr", [["p0", "u32"]], 0]
    assert msp.parse_msvc_prototype("CXAPOBase::IsInputFormatSupported(tWAVEFORMATEX*)", s_set, s_al, e_set, e_al) is None

    # Automated per-kind precision gating in port_names_fuzzy
    matcher = SimpleNamespace(info={1: ("string", "", 1), 2: ("tokenset", "", 1), 3: ("tokenset", "", 1)})
    rows = [(0x100, "A::Foo", 1), (0x200, "B::Bar", 2), (0x300, "C::Baz", 3)]
    report = collections.Counter({
        ("string", "same"): 95, ("string", "differs"): 5,
        ("tokenset", "same"): 60, ("tokenset", "differs"): 40,
    })
    kept, gated = pnf.gate_kinds_by_precision(rows, matcher, report, 0.90, min_samples=10)
    assert kept == [(0x100, "A::Foo", 1)]
    assert "tokenset" in gated and gated["tokenset"][2] == 2
