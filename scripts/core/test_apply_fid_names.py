import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_fid_names as fid  # noqa: E402


class Quad(object):
    """A FID hash quad: code-unit size and specific hash are all scoring reads."""

    def __init__(self, units, specific=0x5):
        self.units, self.specific = units, specific

    def getCodeUnitSize(self):
        return self.units

    def getSpecificHash(self):
        return self.specific


class Record(Quad):
    """A FID ``FunctionRecord`` with its database flags."""

    def __init__(self, units, specific=0x5, extra=0, auto_fail=False, auto_pass=False,
                 force_specific=False, force_relation=False):
        Quad.__init__(self, units, specific)
        self.extra, self.flags = extra, (auto_fail, auto_pass, force_specific, force_relation)

    def getSpecificHashAdditionalSize(self):
        return self.extra

    def autoFail(self):
        return self.flags[0]

    def autoPass(self):
        return self.flags[1]

    def isForceSpecific(self):
        return self.flags[2]

    def isForceRelation(self):
        return self.flags[3]


def never(*_args):
    return False


def always(*_args):
    return True


def score(record, quad, children=(), parents=(), superior=never, inferior=never,
          threshold=fid.SCORE_THRESHOLD):
    return fid.score_record(record, quad, list(children), parents if parents is None
                            else list(parents), superior, inferior, threshold)


def test_score_follows_ghidras_seeker():
    # 20 code units alone pass FidAnalyzer's 14.6; a specific-hash hit adds 2/3 per constant
    overall, body, child, parent, mode = score(Record(20, extra=3), Quad(20))
    assert mode == "SPECIFIC" and body == fid.f32(20 + 0.67 * 3) and overall == body
    assert score(Record(20, extra=3), Quad(20, specific=0x6))[4] == "FULL"
    # 10 code units fail alone, pass once a related callee adds its size
    assert score(Record(10), Quad(10)) is None
    hit = score(Record(10), Quad(10), children=[Quad(8)], superior=always)
    assert hit[:4] == (18.0, 10.0, 8.0, 0.0)
    # callers count only below MAX_PARENTS (None = too many, ignored as in Ghidra)
    assert score(Record(10), Quad(10), parents=[Quad(6)], inferior=always)[3] == 6.0
    assert score(Record(10), Quad(10), parents=None, inferior=always) is None


def test_database_flags_are_honoured():
    assert score(Record(40, auto_fail=True), Quad(40)) is None
    assert score(Record(40, force_specific=True), Quad(40, specific=0x6)) is None
    assert score(Record(40, force_specific=True), Quad(40)) is not None
    assert score(Record(40, force_relation=True), Quad(40)) is None
    assert score(Record(40, force_relation=True), Quad(40), [Quad(5)], superior=always)
    # auto-pass lifts a short record to the medium-hash floor
    assert score(Record(6, auto_pass=True), Quad(6))[1] == fid.MEDIUM_HASH_UNITS


def test_threshold_is_compared_as_a_java_float():
    assert score(Record(14), Quad(14)) is None
    record = Record(14, extra=1)                  # body (float)(14 + 0.67 * 1)
    assert score(record, Quad(14))[0] == fid.f32(14.67)
    # equal as Java floats is a pass (Ghidra rejects only ``score < threshold``)
    assert score(record, Quad(14), threshold=14.67) is not None
    assert score(record, Quad(14), threshold=14.671) is None


def cand(name, overall, raw=None):
    return fid.Candidate(name, raw or name, "Visual Studio 2017 Release", "vs2017_x64.fidb",
                         overall, overall, 0.0, 0.0, "FULL", "/vs2017/libcmt.lib/x.obj")


def test_classify_unique_dominant_ambiguous():
    status, best = fid.classify([cand("memcpy", 30), cand("memcpy", 20)])
    assert status == "unique" and [c.overall for c in best] == [30]
    assert fid.classify([cand("memcpy", 30), cand("memmove", 20)])[0] == "dominant"
    status, best = fid.classify([cand("memcpy", 30), cand("memmove", 30)])
    assert status == "ambiguous" and len(best) == 2
    # overloads with one body share a name: still one library function name
    assert fid.classify([cand("std::max", 25, "??$max@H@std@@YAAEBHAEBH0@Z"),
                         cand("std::max", 25, "??$max@_K@std@@YAAEB_KAEB_K0@Z")])[0] == "unique"


def test_placeholder_kind_never_touches_real_or_user_names():
    kind = fid.placeholder_kind
    assert kind("FUN_140001000", True, "DEFAULT") == "rename"
    assert kind("FUN_140001000", True, "ANALYSIS") == "rename"
    assert kind("sub_140001000", True, "ANALYSIS") == "rename"
    assert kind("FUN_140001000", True, "USER_DEFINED") == "kept"
    assert kind("FUN_140001000", True, "IMPORTED") == "kept"
    assert kind("FUN_140001000", False, "ANALYSIS") == "kept"
    assert kind("FUN_140001000", False, "DEFAULT") == "kept"
    assert kind("memcpy", True, "ANALYSIS") is None
    assert kind("Actor::Update", True, "USER_DEFINED") is None


def test_decide_renames_only_unique_placeholders():
    decide = fid.decide
    assert decide("unique", "rename", "FUN_1", "memcpy", 30, 0) == "rename"
    assert decide("dominant", "rename", "FUN_1", "memcpy", 30, 0) == "dominant"
    assert decide("dominant", "rename", "FUN_1", "memcpy", 30, 0, True) == "rename"
    assert decide("ambiguous", "rename", "FUN_1", "memcpy", 30, 0, True) == "ambiguous"
    assert decide("unique", "rename", "FUN_1", "memcpy", 8, 10) == "small-body"
    assert decide("unique", "kept", "FUN_1", "memcpy", 30, 0) == "placeholder-kept"
    # existing names are judged, never replaced
    assert decide("unique", None, "memcpy", "memcpy", 30, 0) == "named-same"
    assert decide("unique", None, "std::_Xlength_error", "_Xlength_error", 30, 0) == \
        "named-same-leaf"
    assert decide("unique", None, "BSString::Set", "memcpy", 30, 0) == "named-differs"
    assert decide("ambiguous", None, "BSString::Set", "memcpy", 30, 0) == "named-ambiguous"
    assert decide("unique", None, "Actor::Func12", "memcpy", 30, 0) == "named-slot-placeholder"
    # Ghidra's own FidAnalyzer conflict labels are reported, not judged or replaced
    assert decide("unique", None, "FID_conflict:_vsnprintf", "_vsnprintf", 30, 0) ==         "named-fid-conflict"


def test_excluded_libraries_are_refused_after_ambiguity():
    decide = fid.decide
    assert decide("unique", "rename", "FUN_1", "CRect::CenterPoint", 19, 0,
                  excluded=True) == "excluded-library"
    assert decide("ambiguous", "rename", "FUN_1", "x", 19, 0, excluded=True) == "ambiguous"
    # named functions are still judged, so precision stays visible
    assert decide("unique", None, "Rect::Center", "CRect::CenterPoint", 19, 0,
                  excluded=True) == "named-differs"


def test_default_exclusion_is_mfc_and_atl_only():
    import re
    excluded = re.compile(fid.EXCLUDED_LIBRARIES, re.I)
    vc15 = "/VS14-2015/STANDARD/Program Files (x86)/Microsoft Visual Studio 14.0/VC/"
    vc17 = "/VS2017/STANDARD/VS2017/Program Files (x86)/Microsoft Visual Studio/2017/" \
           "Community/VC/Tools/MSVC/14.16.27023/"
    assert excluded.search(vc15 + "atlmfc/lib/amd64/nafxcw.lib/f/o.obj")
    assert excluded.search(vc17 + "atlmfc/lib/x64/atls.lib/o.obj")
    assert not excluded.search(vc17 + "lib/x64/libcmt.lib/gs_report.obj")
    assert not excluded.search("/msvc-empty/mscver1900_vs2015/24210_community/release/x.dll")


def test_library_file_reads_the_lib_from_a_domain_path():
    assert fid.library_file("/vs2017/x64/Release/libcmt.lib/gs_report.obj") == "libcmt.lib"
    assert fid.library_file(r"\vs2017\MFC\UAFXCW.LIB\afxwin1.obj") == "uafxcw.lib"
    assert fid.library_file("/msvc-empty/main.obj") == ""


def test_inline_stdio_wrappers_are_never_named():
    decide = fid.decide
    for name in ("printf", "_vsnwprintf", "vsnprintf", "sscanf_s", "_snwprintf_s"):
        assert decide("unique", "rename", "FUN_1", name, 30, 0) == "inline-stdio", name
    assert decide("unique", "rename", "FUN_1", "__report_gsfailure", 30, 0) == "rename"
    # still judged on named functions
    assert decide("unique", None, "_vsnwprintf", "vsnprintf", 30, 0) == "named-differs"


def test_demangler_and_importer_spellings_are_one_name():
    assert fid.agreement("_eh_vector_constructor_iterator_",
                         "`eh_vector_constructor_iterator'") == "same"
    assert fid.agreement("CDebugSSectionReader::_scalar_deleting_destructor_",
                         "CDebugSSectionReader::`scalar_deleting_destructor'") == "same"
    rows = fid.mark_collisions([row(0x10, "`vector_constructor_iterator'")],
                               {"_vector_constructor_iterator_": {0x99}})
    assert rows[0]["decision"] == "name-exists"


def test_agreement_normalises_spaces_and_underscore_prefixes():
    assert fid.agreement("operator_new", "operator new") == "same"
    assert fid.agreement("_purecall", "purecall") == "same-leaf"
    assert fid.agreement("std::vector<int,std::allocator<int>>::_Tidy", "_Tidy") == "same-leaf"
    assert fid.agreement("memcpy", "memmove") == "differs"


def row(rva, name, raws=None, decision="rename", status="unique"):
    return {"rva": rva, "name": name, "raws": raws or [name], "decision": decision,
            "status": status}


def test_collisions_refuse_taken_and_repeated_names():
    rows = fid.mark_collisions(
        [row(0x10, "memcpy"), row(0x20, "strlen"), row(0x30, "strlen"),
         row(0x40, "std::max", ["??$max@H@std@@YAAEBHAEBH0@Z"]),
         row(0x50, "std::max", ["??$max@_K@std@@YAAEB_KAEB_K0@Z"]),
         row(0x60, "free", decision="ambiguous", status="ambiguous"),
         # a symbol that is also the best match of a NAMED function is generic code
         row(0x70, "?dtor@X@@QEAA@XZ"), row(0x80, "?dtor@X@@QEAA@XZ", decision="named-differs"),
         # ... but an ambiguous match elsewhere does not count against it
         row(0x90, "calloc"), row(0xA0, "calloc", decision="ambiguous", status="ambiguous")],
        {"memcpy": {0x999}, "FUN_10": {0x10}})
    decisions = {r["rva"]: r["decision"] for r in rows}
    assert decisions[0x10] == "name-exists"
    assert decisions[0x20] == decisions[0x30] == "duplicate-in-run"
    # overloads share a demangled name but not a symbol
    assert decisions[0x40] == decisions[0x50] == "rename"
    assert decisions[0x60] == "ambiguous"
    assert decisions[0x70] == "duplicate-in-run" and decisions[0x80] == "named-differs"
    assert decisions[0x90] == "rename"


def test_rule_column_is_refused_like_a_rename():
    # a named function the rule would rename: same collision checks as a placeholder
    rows = [dict(row(0x10, "memcpy", decision="named-same"), rule="rename"),
            dict(row(0x20, "strlen", decision="named-same"), rule="rename"),
            dict(row(0x30, "strlen", decision="named-differs"), rule="rename")]
    fid.mark_collisions(rows, {"memcpy": {0x10}, "strlen": {0x20}})
    assert [r["rule"] for r in rows] == ["rename", "duplicate-in-run", "name-exists"]
    assert [r["decision"] for r in rows] == ["named-same", "named-same", "named-differs"]


def test_database_identity_and_sets(tmp_path):
    packed = tmp_path / "vs2017_x64.fidb"
    packed.write_bytes(b"fid")
    name, sha, raw = fid.database_identity(packed)
    assert name == "vs2017_x64.fidb" and len(sha) == 64 and raw is False
    unpacked = tmp_path / "vs2017_x64.fidbf"
    unpacked.write_bytes(b"fid")
    assert fid.database_identity(unpacked)[2] is True
    other = tmp_path / "vs2017_x64.zip"
    other.write_bytes(b"zip")
    with pytest.raises(SystemExit):
        fid.database_identity(other)
    assert fid.parse_set("vs2019=a.fidb, b.fidbf") == ("vs2019", ["a.fidb", "b.fidbf"])
    with pytest.raises(Exception):
        fid.parse_set("a.fidb")


def test_plate_comment_names_library_and_symbol():
    note = fid.plate_comment({"name": "std::exception::exception",
                              "raws": ["??0exception@std@@QEAA@AEBV01@@Z"],
                              "library": "Visual Studio 2017 Release",
                              "database": "vs2017_x64.fidb", "overall": 31.25})
    assert note.splitlines() == [
        "FID: std::exception::exception (Visual Studio 2017 Release, vs2017_x64.fidb, "
        "score 31.2)", "FID symbol: ??0exception@std@@QEAA@AEBV01@@Z"]
    assert len(fid.plate_comment({"name": "memcpy", "raws": ["memcpy"], "library": "x",
                                  "database": "y", "overall": 20}).splitlines()) == 1


def test_evidence_goes_to_its_own_folder(tmp_path):
    first = fid.evidence_path("/Skyrim/SkyrimAE_1_7_104.exe", tmp_path)
    first.write_text("x", encoding="utf-8")
    assert fid.evidence_path("/Skyrim/SkyrimAE_1_7_104.exe", tmp_path) != first
    assert fid.EVIDENCE_DIR.parts[-3:] == ("build", "evidence", "fid")


# ------------------------------------------------------------ apply on fakes
class Namespace(object):
    def __init__(self, name, parent=None):
        self.name, self.parent = name, parent

    def isGlobal(self):
        return self.parent is None


class Symbol(object):
    def __init__(self, name, source, namespace):
        self.name, self.source, self.namespace = name, source, namespace

    def getName(self):
        return self.name

    def getSource(self):
        return self.source

    def getParentNamespace(self):
        return self.namespace

    def setNameAndNamespace(self, name, namespace, source):
        self.name, self.namespace, self.source = name, namespace, source


class Function(object):
    def __init__(self, symbol, comment=None):
        self.symbol, self.comment = symbol, comment

    def getSymbol(self):
        return self.symbol

    def getComment(self):
        return self.comment

    def setComment(self, comment):
        self.comment = comment


class Program(object):
    """Image base 0: an address is its RVA."""

    def __init__(self, functions):
        self.functions, self.root, self.namespaces = functions, Namespace("Global"), {}

    def getImageBase(self):
        return self

    def add(self, rva):
        return rva

    def getFunctionManager(self):
        return self

    def getFunctionAt(self, rva):
        return self.functions.get(rva)

    def getGlobalNamespace(self):
        return self.root

    def getSymbolTable(self):
        return self

    def getNamespace(self, name, parent):
        return self.namespaces.get((name, id(parent)))

    def createNameSpace(self, parent, name, source):
        self.namespaces[(name, id(parent))] = Namespace(name, parent)
        return self.namespaces[(name, id(parent))]


@pytest.fixture
def fake_symbol_module():
    import fake_ghidra
    previous = fake_ghidra.install()
    yield fake_ghidra.SourceType
    fake_ghidra.uninstall(previous)


def apply_row(rva, parts, raws):
    return {"rva": rva, "decision": "rename", "name": "::".join(parts), "parts": parts,
            "raws": raws, "library": "Visual Studio 2017 Release",
            "database": "vs2017_x64.fidb", "overall": 31.0}


def test_apply_renames_placeholders_only_and_keeps_plate_comments(fake_symbol_module):
    source = fake_symbol_module
    program = Program({})
    root = program.root
    program.functions = {
        0x10: Function(Symbol("FUN_140000010", source.DEFAULT, root)),
        0x20: Function(Symbol("FUN_140000020", source.ANALYSIS, root), comment="owner note"),
        # renamed by someone else since the dry run: never touched
        0x30: Function(Symbol("Actor::Update", source.USER_DEFINED, root)),
        0x40: Function(Symbol("FUN_140000040", source.USER_DEFINED, root))}
    done, errors = fid.apply(program, [
        apply_row(0x10, ("std", "exception", "exception"), ["??0exception@std@@QEAA@XZ"]),
        apply_row(0x20, ("__report_gsfailure",), ["__report_gsfailure"]),
        apply_row(0x30, ("memcpy",), ["memcpy"]),
        apply_row(0x40, ("memset",), ["memset"])], monitor=None)
    assert errors == [] and done == {"rename": 2, "skipped-name-changed": 2}
    ctor = program.functions[0x10]
    assert ctor.symbol.name == "exception" and ctor.symbol.source == source.ANALYSIS
    assert ctor.symbol.namespace.name == "exception"
    assert ctor.symbol.namespace.parent.name == "std"
    assert ctor.comment.startswith("FID: std::exception::exception (Visual Studio 2017")
    assert "FID symbol: ??0exception@std@@QEAA@XZ" in ctor.comment
    gs = program.functions[0x20]
    assert gs.symbol.name == "__report_gsfailure"
    assert gs.comment.splitlines()[0] == "owner note" and "FID: __report_gsfailure" in gs.comment
    assert program.functions[0x30].symbol.name == "Actor::Update"
    assert program.functions[0x40].symbol.name == "FUN_140000040"
