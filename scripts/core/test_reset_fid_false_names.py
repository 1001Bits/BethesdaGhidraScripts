import os
import re
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reset_fid_false_names as rf  # noqa: E402

QUEUE_DTOR = "Concurrency::details::_Concurrent_queue_base_v4::`scalar_deleting_destructor'"
QUEUE_PLATE = ("Library Function - Single Match\n"
               " public: virtual void * __ptr64 __cdecl Concurrency::details::"
               "_Concurrent_queue_base_v4::`scalar deleting destructor'(unsigned int) __ptr64\n"
               "\nLibrary: Visual Studio 2017 Release")


def test_same_name_bridges_demangler_and_importer_spellings():
    assert rf.same_name("_scalar_deleting_destructor_", "`scalar_deleting_destructor'")
    assert rf.same_name("purecall", "_purecall")
    assert rf.same_name("std::_Xlength_error", "_Xlength_error")
    assert not rf.same_name("Foo::dtor", QUEUE_DTOR)
    assert not rf.same_name("CRect::CenterPoint", "Rect<int>::Center")
    assert not rf.same_name("", "x")


def test_fid_origin_needs_analysis_and_the_name_in_the_fid_plate():
    assert rf.fid_origin(QUEUE_DTOR, "ANALYSIS", QUEUE_PLATE) == "plate"
    # a later pass (name tables' upgrade-generic-dtor) renamed it: no longer FID's
    assert rf.fid_origin("BGSAction::dtor", "ANALYSIS", QUEUE_PLATE) is None
    for source in ("USER_DEFINED", "IMPORTED", "DEFAULT"):
        assert rf.fid_origin(QUEUE_DTOR, source, QUEUE_PLATE) is None
    # not FID's plate (apply_fid_names writes "FID: ...")
    assert rf.fid_origin("memcpy", "ANALYSIS", "FID: memcpy (VS 2017, x, score 30.0)") is None
    assert rf.fid_origin("Other::`scalar_deleting_destructor'", "ANALYSIS",
                         QUEUE_PLATE) == "plate-leaf"
    assert rf.fid_origin("MRECmpImpl::`scalar_deleting_destructor'", "ANALYSIS", None,
                         ["MRECmpImpl::`scalar_deleting_destructor'"]) == "bookmark"
    assert rf.fid_origin("FID_conflict:_vsnprintf", "ANALYSIS", None) == "conflict"
    assert rf.fid_origin("FID_conflict:_vsnprintf", "USER_DEFINED", None) is None


def test_strip_fid_plate_keeps_everything_else():
    assert rf.strip_fid_plate(QUEUE_PLATE) is None
    assert rf.strip_fid_plate(QUEUE_PLATE + "\nFID: x (y, z, score 20.0)") == \
        "FID: x (y, z, score 20.0)"
    assert rf.strip_fid_plate("owner note\n\n" + QUEUE_PLATE) == "owner note"
    multi = ("Library Function - Multiple Matches With Different Base Names\n a\n b\n"
             "\nLibraries: Visual Studio 2015 Release, Visual Studio 2017 Release")
    assert rf.strip_fid_plate(multi) is None
    # not the shape FID writes: left alone
    assert rf.strip_fid_plate("Library Function - Single Match\n x") == \
        "Library Function - Single Match\n x"
    assert rf.strip_fid_plate("plain note") == "plain note"


def row(**kw):
    base = {"libs": [], "libs_not_linked": False, "fid_holders": 1, "holders": 1,
            "scored": True, "support": 1, "origin": "plate", "current": "memcpy",
            "vtables": []}
    base.update(kw)
    base["fired"] = rf.criteria_for(base)
    return base


def test_criteria_fire_independently_and_only_enabled_ones_reset():
    assert row()["fired"] == []
    assert row(libs=["nafxcw.lib"], libs_not_linked=True)["fired"] == ["not-linked"]
    assert row(libs=[], libs_not_linked=True)["fired"] == []
    assert row(fid_holders=51, holders=51)["fired"] == ["generic-fid", "generic-any"]
    # two copies can both be real (CRT + a third-party static copy)
    assert row(fid_holders=2, holders=2)["fired"] == []
    assert rf.criteria_for(dict(row(), fid_holders=2), generic_min=2) == ["generic-fid"]
    assert row(holders=3)["fired"] == ["generic-any"]
    # a classless base name FID fell back to describes the body's kind
    same_base = "Library Function - Multiple Matches With Same Base Name\n x\n\nLibrary: y"
    assert row(current="`scalar_deleting_destructor'", plate=same_base,
               fid_holders=250, holders=250)["fired"] == []
    assert row(current="MRECmpImpl::`scalar_deleting_destructor'", plate=same_base,
               fid_holders=20, holders=20)["fired"] == ["generic-fid", "generic-any"]
    assert row(current="printf", plate=QUEUE_PLATE, fid_holders=3)["fired"] == ["generic-fid"]
    # the class has its own RTTI vtable in the exe: linked after all
    assert row(libs=["nafxcw.lib"], libs_not_linked=True, class_has_rtti=True)["fired"] == []
    assert row(support=0)["fired"] == ["refuted"]
    # an unhashable body is never "refuted"
    assert row(support=0, scored=False)["fired"] == []
    enabled = ("not-linked", "generic-fid", "refuted")
    assert rf.decide(row(fid_holders=3, holders=3), enabled) == "reset"
    assert rf.decide(row(holders=3), enabled) == "keep"
    assert rf.decide(row(holders=3), enabled + ("generic-any",)) == "reset"
    assert rf.decide(row(origin="plate-leaf", fid_holders=3), enabled) == "unproven-report"
    assert rf.DEFAULT_CRITERIA == ("not-linked", "generic-fid")
    conflict = row(origin="conflict", support=0)
    assert rf.decide(conflict, enabled) == "conflict-report"
    assert rf.decide(conflict, enabled, include_conflicts=True) == "reset"


def test_vtable_owners_contradict_a_library_class():
    assert rf.vtable_contradicts(QUEUE_DTOR, ["BGSAction", "TESObjectWEAP::InstanceData"])
    assert not rf.vtable_contradicts(QUEUE_DTOR, ["Concurrency::details::"
                                                  "_Concurrent_queue_base_v4"])
    assert not rf.vtable_contradicts(QUEUE_DTOR, [])
    # a classless FID name says nothing about the class
    assert not rf.vtable_contradicts("`scalar_deleting_destructor'", ["BGSAction"])
    # an inherited virtual (MonitorAPO derives from CXAPOBase) is no contradiction
    assert not rf.vtable_contradicts("CXAPOBase::UnlockForProcess", ["_anon_::MonitorAPO"])
    assert rf.vtable_contradicts("Concurrency::details::ExternalContextBase::"
                                 "~ExternalContextBase", ["BGSAction"])
    assert row(current=QUEUE_DTOR, vtables=["BGSAction"])["fired"] == ["vtable-contradicts"]
    assert row(current=QUEUE_DTOR, vtables=["BGSAction"], origin="conflict")["fired"] == []


def test_rtti_type_names_follow_msvc_mangling():
    assert rf.rtti_type_names("CXMLParserRoot") == [".?AVCXMLParserRoot@@", ".?AUCXMLParserRoot@@"]
    assert rf.rtti_type_names("Concurrency::details::ExternalContextBase")[0] == \
        ".?AVExternalContextBase@details@Concurrency@@"
    assert rf.rtti_type_names("std::vector<int,std::allocator<int>>") == []


def test_concrt_is_not_linked_only_without_the_dll_import():
    vc = "/VS2017/STANDARD/VS2017/Program Files (x86)/Microsoft Visual Studio/2017/Community/" \
         "VC/Tools/MSVC/14.16.27023/"
    concrt = vc + "lib/x64/libconcrt.lib/d/x.obj"
    mfc = vc + "atlmfc/lib/x64/nafxcw.lib/d/x.obj"
    crt = vc + "lib/x64/libcmt.lib/d/gs_report.obj"
    without, with_dll = rf.not_linked_pattern(False), rf.not_linked_pattern(True)
    assert without.search(concrt) and without.search(mfc) and not without.search(crt)
    assert not with_dll.search(concrt) and with_dll.search(mfc)


def test_bundled_databases_are_ghidras_x64_files(tmp_path):
    data = tmp_path / rf.FID_DATA_DIR
    data.mkdir(parents=True)
    for name in ("vs2017_x64.fidbf", "vs2017_x86.fidbf", "vsOlder_x64.fidbf", "notes.txt"):
        (data / name).write_bytes(b"")
    assert [os.path.basename(p) for p in rf.bundled_databases(tmp_path)] == [
        "vs2017_x64.fidbf", "vsOlder_x64.fidbf"]


# ------------------------------------------------------------ apply on fakes
class Address(object):
    def __init__(self, offset):
        self.offset = offset

    def getOffset(self):
        return self.offset


class Namespace(object):
    def __init__(self, name, parent=None):
        self.name, self.parent = name, parent

    def path(self):
        return [] if self.parent is None else self.parent.path() + [self.name]


class Symbol(object):
    def __init__(self, name, source, stype, namespace, address):
        self.name, self.source, self.stype = name, source, stype
        self.namespace, self.address, self.deleted = namespace, address, False

    def getName(self):
        return self.name

    def getSource(self):
        return self.source

    def getSymbolType(self):
        return self.stype

    def setNameAndNamespace(self, name, namespace, source):
        if source == "DEFAULT":
            name = "FUN_{:09x}".format(self.address.offset)
        self.name, self.namespace, self.source = name, namespace, source

    def delete(self):
        self.deleted = True


class Function(object):
    def __init__(self, symbol, comment=None, thunk=False):
        self.symbol, self.comment, self.thunk = symbol, comment, thunk

    def getSymbol(self):
        return self.symbol

    def getName(self, qualified=False):
        return "::".join(self.symbol.namespace.path() + [self.symbol.name])

    def getEntryPoint(self):
        return self.symbol.address

    def getComment(self):
        return self.comment

    def setComment(self, comment):
        self.comment = comment

    def isThunk(self):
        return self.thunk


class Program(object):
    def __init__(self):
        self.root = Namespace("Global")
        self.symbols, self.marks = [], {}

    def getGlobalNamespace(self):
        return self.root

    def getSymbolTable(self):
        return self

    def getSymbols(self, address):
        return [s for s in self.symbols if s.address is address and not s.deleted]

    def getBookmarkManager(self):
        return self

    def getBookmark(self, address, btype, category):
        return self.marks.get((address.offset, category))

    def removeBookmark(self, mark):
        self.marks = {k: v for k, v in self.marks.items() if v is not mark}


@pytest.fixture
def fake_modules():
    import fake_ghidra
    previous = fake_ghidra.install()
    listing = sys.modules["ghidra.program.model.listing"]
    listing.BookmarkType = types.SimpleNamespace(ANALYSIS="Analysis")
    yield fake_ghidra
    fake_ghidra.uninstall(previous)


class Names(object):
    def name(self, raw):
        return {"??_G_Concurrent_queue_base_v4@details@Concurrency@@UEAAPEAXI@Z": QUEUE_DTOR}.get(
            raw, raw)


def fid_function(program, offset, current_parts, plate, source="ANALYSIS"):
    fg = sys.modules["ghidra.program.model.symbol"]
    address = Address(offset)
    namespace = program.root
    for part in current_parts[:-1]:
        namespace = Namespace(part, namespace)
    symbol = Symbol(current_parts[-1], getattr(fg.SourceType, source), fg.SymbolType.FUNCTION,
                    namespace, address)
    program.symbols.append(symbol)
    return Function(symbol, plate)


def test_apply_resets_name_plate_bookmark_and_fid_labels(fake_modules):
    fg = sys.modules["ghidra.program.model.symbol"]
    program = Program()
    parts = re.split(r"::(?![^<]*>)", QUEUE_DTOR)
    queue = fid_function(program, 0x1000, parts, QUEUE_PLATE + "\nowner note")
    mangled = Symbol("??_G_Concurrent_queue_base_v4@details@Concurrency@@UEAAPEAXI@Z",
                     fg.SourceType.ANALYSIS, fg.SymbolType.LABEL, program.root, queue.symbol.address)
    keep_label = Symbol("g_userLabel", fg.SourceType.USER_DEFINED, fg.SymbolType.LABEL,
                        program.root, queue.symbol.address)
    program.symbols += [mangled, keep_label]
    program.marks[(0x1000, "Function ID Analyzer")] = object()
    renamed = fid_function(program, 0x2000, ["BGSAction", "dtor"], QUEUE_PLATE)
    rows = [{"decision": "reset", "function": queue, "current": QUEUE_DTOR, "rva": 0x1000,
             "wanted": [QUEUE_DTOR]},
            # renamed by another pass after the dry run: never touched
            {"decision": "reset", "function": renamed, "current": QUEUE_DTOR, "rva": 0x2000,
             "wanted": [QUEUE_DTOR]},
            {"decision": "keep", "function": queue, "current": QUEUE_DTOR, "rva": 0x1000,
             "wanted": [QUEUE_DTOR]}]
    done, errors = rf.apply(program, rows, Names(), monitor=None)
    assert errors == []
    assert done == {"reset": 1, "label-deleted": 1, "plate-stripped": 1, "bookmark-removed": 1,
                    "skipped-name-changed": 1}
    assert queue.symbol.name == "FUN_000001000" and queue.symbol.source == "DEFAULT"
    assert queue.symbol.namespace is program.root
    assert queue.comment == "owner note"
    assert mangled.deleted and not keep_label.deleted
    assert not program.marks
    assert renamed.getName(True) == "BGSAction::dtor"
