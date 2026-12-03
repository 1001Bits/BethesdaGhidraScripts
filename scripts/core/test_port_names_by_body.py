import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_name_table as ant  # noqa: E402
import port_names_by_body as pb  # noqa: E402


def _index(functions):
    """functions: {rva: (hash, size, refs)}"""
    return SimpleNamespace(hash={r: f[0] for r, f in functions.items()},
                           size={r: f[1] for r, f in functions.items()},
                           refs={r: list(f[2]) for r, f in functions.items()})


def test_portable_names_exclude_placeholders_slots_generic_and_addresses():
    assert pb.portable_name("Actor::Update")
    assert pb.portable_name("BSTriShape::AddFace")
    for name in ("FUN_140001000", "Actor::Func12", "TESModel::vf000", "X::vFunc_3",
                 "`scalar_deleting_destructor'", "AlarmPackage::dtor_14070DB80",
                 "NiTPrimitiveArray::vf_sub_140CD4690", "FID_conflict:memcpy", "TES::sub",
                 "??_7HUDActiveEffectsModel@@6B@"):
        assert not pb.portable_name(name), name


def test_equivalent_spellings_count_as_agreement():
    eq = pb.names_equivalent
    assert eq("ImageSpaceEffectHDR::ImageSpaceEffectHDR", "ImageSpaceEffectHDR::ctor")
    assert eq("AnimationStreamLoadGame::AnimationStreamLoadGame_dtor",
              "AnimationStreamLoadGame::~AnimationStreamLoadGame")
    assert eq("hkString::MemCpy", "hkString::memCpy")
    assert eq("BSScript::NativeFunction1<Actor,bool,BGSKeyword_*>::ctor",
              "BSScript::NativeFunction1<Actor,bool,BGSKeyword*>::ctor")
    assert eq("ProcessLists::ForAllProcessArrays<`anonymous_namespace_::Visitor>",
              "ProcessLists::ForAllProcessArrays<`anonymous_namespace'::Visitor>")
    long = "BSResource::RHandleType<BSResource::Entry<NiPointer<NiNode>,BSResource::EntryDBTraits<X>>>::op"
    assert eq(long + "erator=(int)", long[:95])
    assert not eq("TES::CullMarkers", "TES::CullMultibounds")
    assert not eq("ExtraDataList::GetAcousticSpace", "ExtraDataList::SetAcousticSpace")


def test_unique_bodies_match_and_references_name_their_callees():
    source = _index({
        0x1000: (b"A", 64, [0x5000, 0x6000]),   # unique body calling two functions
        0x2000: (b"B", 64, []),                 # same body twice in the source
        0x2100: (b"B", 64, []),
        0x3000: (b"C", 8, []),                  # too small to match on its own
        0x5000: (b"X", 64, []), 0x6000: (b"Y", 64, [])})
    target = _index({
        0x1100: (b"A", 64, [0x5500, 0x6600]),
        0x2200: (b"B", 64, []),
        0x3300: (b"C", 8, []),
        0x5500: (b"X2", 64, []), 0x6600: (b"Y2", 64, [])})
    pairs, stats = pb.match_bodies(source, target, set(source.hash), set(target.hash))
    assert pairs[0x1000] == (0x1100, "body")
    assert pairs[0x5000] == (0x5500, "ref") and pairs[0x6000] == (0x6600, "ref")
    assert 0x2000 not in pairs and stats["body-not-unique"] == 2
    assert 0x3000 not in pairs and stats["body-too-small"] == 1


def test_disagreeing_votes_and_contradictions_are_refused():
    source = _index({
        0x1000: (b"A", 64, [0x5000]), 0x2000: (b"B", 64, [0x5000]),
        0x5000: (b"X", 64, [])})
    target = _index({
        0x1100: (b"A", 64, [0x5500]), 0x2200: (b"B", 64, [0x5600]),
        0x5500: (b"X2", 64, []), 0x5600: (b"X3", 64, [])})
    pairs, stats = pb.match_bodies(source, target, set(source.hash), set(target.hash))
    assert 0x5000 not in pairs and stats["ref-votes-disagree"] == 1
    # a body match wins over a reference vote that points elsewhere
    source = _index({0x1000: (b"A", 64, [0x5000]), 0x5000: (b"X", 64, [])})
    target = _index({0x1100: (b"A", 64, [0x5600]), 0x5500: (b"X", 64, []),
                     0x5600: (b"Z", 64, [])})
    pairs, stats = pb.match_bodies(source, target, set(source.hash), set(target.hash))
    assert pairs[0x5000] == (0x5500, "body") and stats["ref-contradicts-match"] == 1


def test_port_skips_shared_and_unnamed_sources_and_reports_precision():
    pairs = {0x1000: (0x1100, "body"), 0x2000: (0x2200, "body"),
             0x3000: (0x3300, "ref"), 0x4000: (0x4400, "body")}
    source_names = {0x1000: ("Actor::Update", "USER_DEFINED", False),
                    0x2000: ("Shared::Name", "ANALYSIS", False),
                    0x2500: ("Shared::Name", "ANALYSIS", False),
                    0x3000: ("Actor::Kill", "IMPORTED", False),
                    0x4000: ("FUN_140004000", "DEFAULT", False)}
    target_names = {0x1100: ("Actor::Update", "USER_DEFINED", False),
                    0x3300: ("FUN_140003300", "DEFAULT", False)}
    rows, stats, precision = pb.port(pairs, source_names, target_names)
    assert [(r, n) for r, n, _e in rows] == [(0x1100, "Actor::Update"), (0x3300, "Actor::Kill")]
    assert stats["source-name-shared"] == 1 and stats["source-unnamed"] == 1
    assert precision["body", "same"] == 1 and precision["ref", "target-placeholder"] == 1
    # a Function ID guess in the source is never spread
    rows, stats, _ = pb.port(pairs, source_names, target_names, source_fid={0x3000})
    assert [n for _r, n, _e in rows] == ["Actor::Update"] and stats["source-fid-guess"] == 1


def test_pair_files_bind_both_executables_and_refuse_anything_else(tmp_path):
    path = tmp_path / "pairs.csv"
    pb.write_pairs(str(path), "a" * 64, "b" * 64, {0x2000: (0x2200, "ref"),
                                                   0x1000: (0x1100, "body")}, "test")
    meta, rows = pb.read_pairs(str(path))
    assert meta["source_exe_sha256"] == "b" * 64 and meta["target_exe_sha256"] == "a" * 64
    assert rows == [(0x1000, 0x1100, "body"), (0x2000, 0x2200, "ref")]
    table = tmp_path / "t.csv"
    pb.write_table(str(table), "a" * 64, "b" * 64, [])
    unbound = tmp_path / "u.csv"
    unbound.write_text(pb.PAIRS_MAGIC + "\n# source_exe_sha256=x\nsource_rva,target_rva,how\n",
                       encoding="utf-8")
    for bad in (table, unbound):
        try:
            pb.read_pairs(str(bad))
        except ValueError:
            continue
        raise AssertionError(bad)


def test_written_table_is_a_valid_name_table(tmp_path):
    path = tmp_path / "t.csv"
    pb.write_table(str(path), "a" * 64, "b" * 64,
                   [(0x1100, "BSTArray<Foo,Bar>::push_back", "body src=0x1000")])
    meta, rows = ant.read_table(str(path))
    assert meta["source"] == "body_port_bbbbbbbbbbbb"
    assert rows == [(0x1100, "BSTArray<Foo,Bar>::push_back", "func", "body src=0x1000")]
