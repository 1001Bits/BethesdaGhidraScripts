"""Tests for the name-table scorer (``score_name_table``): fake tables and references."""
import csv
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_name_table as ant  # noqa: E402
import score_name_table as snt  # noqa: E402

SHA = "b" * 64
PIPE_HEADER = ("# Test 1.0 function names: 0xRVA|qualified_name|origin|confidence|source_file\n"
               "# ADDRESS_COORDINATE=RVA\n")


def _table(tmp_path, name, source, rows, sha=SHA):
    return ant.write_table(tmp_path / name, sha, source, "test", rows)


def _pipe(tmp_path, rows, header=PIPE_HEADER, name="ref.csv"):
    path = tmp_path / name
    path.write_text(header + "".join(
        "0x{:08X}|{}\n".format(rva, "|".join(rest)) for rva, *rest in rows), encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------- compare
@pytest.mark.parametrize("ours,theirs,verdict,rule", [
    ("Actor::Update", "Actor::Update", "exact", "identical"),
    ("BSTArray<unsigned_int>::Push", "BSTArray<unsigned int>::Push", "exact", "identical"),
    ("A__B::Func", "A::B::Func", "exact", "flattened_class"),
    ("BSResource::LooseFileStream::Read", "LooseFileStream::Read", "exact", "ours_extra_scope"),
    ("LooseFileStream::Read", "BSResource::LooseFileStream::Read", "exact", "ref_extra_scope"),
    ("`anonymous_namespace'::Helper::Run", "?A0x1234abcd::Helper::Run", "exact", "normalized"),
    ("NiTMap<char*,uint>::Find", "NiTMap<char const *,unsigned int>::Find", "exact",
     "class_key"),
    ("BSTask<__int64>::GetTaskFinished", "BSTask_int64_GetTaskFinished", "exact",
     "flattened_name"),
    ("TESObjectANIO::Compare", "AnimationObjectComparison::TESObjectANIO_Compare", "exact",
     "ref_holder_scope"),
    ("hkbClipGenerator::activate", "hkbClipGenerator::Activate", "exact", "casefold"),
    ("Actor::dtor", "Actor::~Actor", "exact", "role"),
    ("Actor::dtor", "Actor::scalar_deleting_destructor", "exact", "role"),
    ("Actor::dtor", "Actor::`scalar_deleting_destructor'", "exact", "role"),
    ("Actor::ctor", "Actor::Actor", "exact", "role"),
    ("NiNode::CreateClone", "NiNode::CreateClone", "exact", "identical"),
    ("ExtraDataList::Add", "BaseExtraList::Add", "leaf_only", "other_class"),
    ("Actor::Update", "Update", "leaf_only", "ref_no_class"),
    ("Actor::dtor", "Character::~Character", "leaf_only", "role_other_class"),
    ("A::Update", "B::C_Update", "leaf_only", "leaf_flattened"),
    ("Actor::Update", "Actor::Load", "class_only", "same"),
    ("NiBoxBV::Save", "Ea07Owner::NiBoxBV_LoadBinary", "class_only", "ref_leaf_class_prefix"),
    ("Actor::Update", "Projectile::Launch", "wrong", "differs"),
    ("Actor::ctor", "Actor::Update", "class_only", "same"),
])
def test_compare(ours, theirs, verdict, rule):
    assert snt.compare(ours, theirs) == (verdict, rule)


@pytest.mark.parametrize("theirs,rule", [
    ("FUN_00401000", "ref_placeholder"),
    ("Actor::sub_140001000", "ref_placeholder_same_class"),
    ("Actor::Func12", "ref_slot_placeholder_same_class"),
    ("Projectile::Unk_21", "ref_slot_placeholder_other_class"),
    ("Actor::vf028", "ref_slot_placeholder_same_class"),
    ("TESKey_vf067", "ref_legacy_label"),
    ("ADDR_401000", "ref_legacy_label"),
    ("`scalar_deleting_destructor'", "ref_generic_dtor"),
    ("??_7Actor@@6B@", "ref_data_symbol"),
    ("??_R4Actor@@6B@", "ref_data_symbol"),
    ("", "ref_empty"),
])
def test_a_reference_without_a_name_is_unknown(theirs, rule):
    assert snt.compare("Actor::dtor", theirs) == ("unknown", rule)


def test_a_generic_deleting_destructor_with_a_class_still_judges_the_class():
    assert snt.compare("Actor::dtor", "Actor::`vector_deleting_destructor'") == ("exact", "role")
    assert snt.compare("Actor::Update", "Actor::`scalar_deleting_destructor'") == (
        "class_only", "same")


def test_canonical_naming_conventions_are_a_second_chance_only():
    canon = [(snt.re.compile(r"^Cmd_(\w+?)(?:_Execute)?$"), r"\1"),
             (snt.re.compile(r"^Script::(\w+?)(?:Function)?$"), r"\1")]
    assert snt.compare_canonical("Cmd_GetAV", "Cmd_GetAV_Execute", canon) == (
        "exact", "canon:identical")
    assert snt.compare_canonical("Cmd_ToggleAiSchedules", "Script::ToggleAISchedules",
                                 canon) == ("exact", "canon:casefold")
    assert snt.compare_canonical("Cmd_OnActorEquip", "Script::OnEquipFunction", canon) == (
        "wrong", "differs")
    # An exact or unknown verdict is never revisited; no rewrite, no change.
    assert snt.compare_canonical("Cmd_A", "Cmd_A", canon) == ("exact", "identical")
    assert snt.compare_canonical("Cmd_A", "FUN_00401000", canon)[0] == "unknown"
    assert snt.compare_canonical("Actor::A", "Actor::B", canon) == ("class_only", "same")


# ---------------------------------------------------------------- inputs
def test_pipe_reference_columns_come_from_the_header_comment(tmp_path):
    path = _pipe(tmp_path, [
        (0x1000, "Actor::Update", "XBOX_PDB", "", "actor.cpp"),
        (0x2000, "NiPoint3::operator|", "COMMUNITY", "", ""),
        (0x3000, "Guess::It", "GUESS", "medium", ""),
    ])
    meta, rows = snt.read_reference(path)
    assert meta["ADDRESS_COORDINATE"] == "RVA" and meta["format"] == "pipe"
    assert rows[0x1000] == snt.RefName("Actor::Update", "XBOX_PDB", "")
    assert rows[0x2000].name == "NiPoint3::operator|" and rows[0x2000].origin == "COMMUNITY"
    assert rows[0x3000] == snt.RefName("Guess::It", "GUESS", "medium")


def test_pipe_reference_with_public_name_columns_and_xbox_truth(tmp_path):
    header = ("# names: 0xRVA|qualified_name|origin|confidence|source_file"
              "|public_name|public_origin\n# ADDRESS_COORDINATE=RVA\n")
    path = tmp_path / "ref.csv"
    path.write_text(header
                    + "0x00001000|Actor::Update|XBOX_RETAIL_PDB||actor.cpp|Actor::Tick|COMMUNITY\n"
                    + "0x00002000|Actor::Kill|XBOX_DEBUG_PDB||actor.cpp\n"
                    + "0x00003000|Guess::It|GUESS|low|\n", encoding="utf-8")
    _meta, rows = snt.read_reference(path)
    assert rows[0x1000] == snt.RefName("Actor::Update", "XBOX_RETAIL_PDB", "")
    assert rows[0x2000] == snt.RefName("Actor::Kill", "XBOX_DEBUG_PDB", "")
    assert [snt.tier_of(rows[rva], snt.DEFAULT_TRUTH) for rva in (0x1000, 0x2000, 0x3000)] == [
        "truth", "truth", "GUESS"]


def test_pipe_reference_without_column_names_is_untagged(tmp_path):
    path = _pipe(tmp_path, [(0x1000, "A::B", "A::B() text")],
                 header="# string_anchor: PC RVA | qualified name | source string text\n")
    _meta, rows = snt.read_reference(path)
    assert rows[0x1000] == snt.RefName("A::B", "", "")
    assert snt.tier_of(rows[0x1000], snt.DEFAULT_TRUTH) == "untagged"


def test_pipe_reference_refuses_virtual_addresses_and_repeats(tmp_path):
    va = _pipe(tmp_path, [(0x401000, "A::B", "COMMUNITY", "", "")],
               header=PIPE_HEADER.replace("=RVA", "=VA"), name="va.csv")
    with pytest.raises(ant.NameTableError, match="not RVAs"):
        snt.read_reference(va)
    twice = _pipe(tmp_path, [(0x1000, "A::B", "COMMUNITY", "", ""),
                             (0x1000, "A::C", "COMMUNITY", "", "")], name="twice.csv")
    with pytest.raises(ant.NameTableError, match="twice"):
        snt.read_reference(twice)


def test_program_export_reference(tmp_path):
    path = tmp_path / "export.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        handle.write("# exe_sha256={}\n# program=/Test/game.exe\n".format(SHA))
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["rva", "name", "source", "thunk", "fid"])
        writer.writerow(["0x00001000", "Actor::Update", "USER_DEFINED", "0", "0"])
        writer.writerow(["0x00002000", "memcpy", "ANALYSIS", "0", "1"])
        writer.writerow(["0x00003000", "FUN_140003000", "DEFAULT", "0", "0"])
    meta, rows = snt.read_reference(str(path))
    assert meta["exe_sha256"] == SHA and meta["format"] == "export"
    assert rows[0x1000].origin == "USER_DEFINED" and rows[0x2000].origin == "ANALYSIS_FID"
    scores = snt.score_rows([(0x1000, "Actor::Update", "func", "x"),
                             (0x3000, "Actor::Load", "func", "x")], rows)
    assert [(s.verdict, s.rule, s.tier) for s in scores] == [
        ("exact", "identical", "truth"), ("unknown", "ref_default", "DEFAULT")]


def test_evidence_kind():
    assert snt.evidence_kind("deleting_dtor vtbl=0x10 size=0x20") == "deleting_dtor"
    assert snt.evidence_kind('string 0x10 "A::B"') == "string"
    assert snt.evidence_kind("") == "-"
    pattern = snt.re.compile(r"^registry_(\w+)")
    assert snt.evidence_kind("registry_high callee=0x1", pattern) == "high"
    assert snt.evidence_kind("other", pattern) == "other"


# ---------------------------------------------------------------- scoring
def test_tiers_verdicts_and_precision():
    reference = {
        0x1000: snt.RefName("Actor::Update", "XBOX_PDB", ""),
        0x2000: snt.RefName("Actor::Load", "COMMUNITY", ""),
        0x3000: snt.RefName("Other::Thing", "COMMUNITY", ""),
        0x4000: snt.RefName("Guess::Update", "GUESS", "medium"),
        0x5000: snt.RefName("Actor::Func3", "XBOX_PDB", ""),
    }
    rows = [(0x1000, "Actor::Update", "func", "string a"),
            (0x2000, "Actor::Save", "func", "string b"),
            (0x3000, "Actor::Save", "func", "timer c"),
            (0x4000, "Actor::Update", "func", "timer d"),
            (0x5000, "Actor::Update", "func", "timer e"),
            (0x6000, "Actor::Update", "func", "timer f")]
    scores = snt.score_rows(rows, reference)
    assert [(s.verdict, s.tier) for s in scores] == [
        ("exact", "truth"), ("class_only", "truth"), ("wrong", "truth"),
        ("leaf_only", "GUESS"), ("unknown", "truth"), ("unknown", "absent")]
    summary = snt.summarize(scores)
    assert summary["string"]["truth"] == {"exact": 1, "class_only": 1}
    assert summary["*"]["truth"]["unknown"] == 1
    assert snt.precision(summary["*"]["truth"]) == (pytest.approx(1 / 3), pytest.approx(1 / 3), 3)
    assert snt.precision(summary["*"]["absent"]) == (None, None, 0)
    assert snt.precision(summary["*"]["GUESS"])[1] == 1.0
    grouped = snt.score_rows(rows, reference, kind_of=lambda _ev, name: name.split("::")[0])
    assert {s.kind for s in grouped} == {"Actor"}
    stricter = snt.score_rows(rows, reference, truth=("XBOX_PDB",))
    assert [s.tier for s in stricter][:3] == ["truth", "COMMUNITY", "COMMUNITY"]


def test_rule_counts_and_text_summary():
    reference = {0x1000: snt.RefName("A::f", "XBOX_PDB", ""),
                 0x2000: snt.RefName("A::G", "XBOX_PDB", "")}
    scores = snt.score_rows([(0x1000, "A::f", "func", "k"), (0x2000, "A::g", "func", "k")],
                            reference)
    assert dict(snt.rule_counts(scores)["exact"]) == {"identical": 1, "casefold": 1}
    text = snt.format_summary("label:", snt.summarize(scores))
    assert "label:" in text and "100.0%" in text


# ---------------------------------------------------------------- tables
def test_write_table_round_trips_through_the_applier(tmp_path):
    path = _table(tmp_path, "t.csv", "unit", [
        (0x2000, "B::g", "func", 'string 0x10 "two\nlines"'),
        (0x1000, "A::f", "func", "x,with,commas")])
    meta, rows = ant.read_table(path)
    assert meta == {"exe_sha256": SHA, "source": "unit", "generator": "test"}
    assert rows == [(0x1000, "A::f", "func", "x,with,commas"),
                    (0x2000, "B::g", "func", 'string 0x10 "two\\nlines"')]
    with open(path, encoding="utf-8", newline="") as handle:
        assert "\r" not in handle.read()
    with pytest.raises(ant.NameTableError):
        ant.write_table(tmp_path / "bad.csv", "unverified-1.0", "unit", "test", [])
    assert not (tmp_path / "bad.csv").exists()


# ---------------------------------------------------------------- command line
def test_main_writes_detail_and_summary(tmp_path, capsys):
    reference = _pipe(tmp_path, [
        (0x1000, "Actor::~Actor", "XBOX_PDB", "", ""),
        (0x2000, "Actor::Update", "COMMUNITY", "", ""),
        (0x3000, "Other::Thing", "GUESS", "high", ""),
    ])
    roles = _table(tmp_path, "binary_roles.csv", "binary_roles", [
        (0x1000, "Actor::dtor", "func", "deleting_dtor vtbl=0x9000 size=0x40"),
        (0x5000, "Npc::dtor", "func", "deleting_dtor vtbl=0x9100 size=0x40"),
        (0x7000, "VTABLE_Actor", "label", "")])
    strings = _table(tmp_path, "self_naming.csv", "self_naming", [
        (0x2000, "Actor::Update", "func", 'string 0x10 "TtActor::Update"'),
        (0x3000, "Actor::Thing", "func", 'string 0x20 "Actor::Thing: x"')])
    out = tmp_path / "out"
    assert snt.main(["--reference", reference, "--reference-sha256", SHA, "--table", roles,
                     "--table", strings, "--merged", "--out-dir", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "binary_roles (source binary_roles, 2 of 3 rows scored)" in printed
    report = json.loads((out / "{}.summary.json".format(SHA[:12])).read_text(encoding="utf-8"))
    tables = report["tables"]
    assert set(tables) == {"binary_roles", "self_naming", "merged"}
    assert tables["binary_roles"]["summary"]["deleting_dtor"]["truth"]["exact"] == 1
    assert tables["binary_roles"]["summary"]["deleting_dtor"]["absent"]["unknown"] == 1
    assert tables["self_naming"]["summary"]["string"]["GUESS"]["leaf_only"] == 1
    assert tables["merged"]["summary"]["*"]["truth"]["precision"] == 1.0
    with open(tables["self_naming"]["detail_csv"], encoding="utf-8") as handle:
        detail = list(csv.DictReader(handle))
    assert [(d["rva"], d["verdict"], d["tier"], d["ref_name"]) for d in detail] == [
        ("0x00002000", "exact", "truth", "Actor::Update"),
        ("0x00003000", "leaf_only", "GUESS", "Other::Thing")]


def test_main_refuses_a_table_of_another_executable(tmp_path):
    reference = _pipe(tmp_path, [(0x1000, "A::f", "XBOX_PDB", "", "")])
    table = _table(tmp_path, "t.csv", "unit", [(0x1000, "A::f", "func", "x")], sha="c" * 64)
    with pytest.raises(SystemExit, match="names exe cccccccccccc"):
        snt.main(["--reference", reference, "--reference-sha256", SHA, "--table", table,
                  "--out-dir", str(tmp_path / "out")])
