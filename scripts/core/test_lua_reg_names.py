# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lua_reg_names as lrn  # noqa: E402

BASE = 0x140000000
TEXT = (".text", 0x1000, 0x1000, 0x400, 0x60000020)
RDATA = (".rdata", 0x2000, 0x1000, 0x1400, 0x40000040)


class Image:
    """A two-section image: code at RVA 0x1000, strings and tables at 0x2000."""

    def __init__(self):
        self.data = bytearray(0x2400)
        self.string_at = 0x2800

    def string(self, text):
        rva = self.string_at
        raw = RDATA[3] + rva - RDATA[1]
        self.data[raw:raw + len(text) + 1] = text.encode() + b"\0"
        self.string_at += len(text) + 1
        return BASE + rva

    def put(self, rva, *quads):
        raw = RDATA[3] + rva - RDATA[1]
        for k, value in enumerate(quads):
            struct.pack_into("<Q", self.data, raw + 8 * k, value)

    def table(self, rva, names, first_function, trailer=None):
        quads = []
        for k, name in enumerate(names):
            quads += [self.string(name), BASE + first_function + 0x10 * k]
        quads += [0, 0, self.string(trailer) if trailer else 0]
        self.put(rva, *quads)

    def tables(self):
        return lrn.find_tables(bytes(self.data), BASE, [TEXT, RDATA])


def test_a_table_is_name_and_code_records_ended_by_a_null_record():
    image = Image()
    image.table(0x2000, ["GetText", "SetText", "Clear"], 0x1100, trailer="LabelControl")
    assert image.tables() == [(0x2000, [("GetText", 0x1100), ("SetText", 0x1110), ("Clear", 0x1120)],
                               "LabelControl")]


def test_short_unterminated_and_non_identifier_runs_are_not_tables():
    image = Image()
    image.table(0x2000, ["Show", "Hide"], 0x1100)                      # too short
    image.put(0x2100, image.string("a"), BASE + 0x1200, image.string("b"), BASE + 0x1210,
              image.string("c"), BASE + 0x1220, image.string("d"), 0x1234)  # no end record
    image.table(0x2200, ["has space", "x", "y"], 0x1300)               # first name not an identifier
    image.put(0x2300, image.string("p"), BASE + 0x2800, image.string("q"), BASE + 0x2800,
              image.string("r"), BASE + 0x2800, 0, 0)                  # pointers into data
    image.table(0x2400, ["GetText", "SetText", "Clear"], 0x1500)
    assert [rva for rva, _e, _t in image.tables()] == [0x2400]


def entries(names, start=0x1000):
    return [(name, start + 0x10 * k) for k, name in enumerate(names)]


def test_standard_libraries_and_the_open_table_are_recognised():
    tables = [(0x2000, entries(["abs", "floor", "sqrt", "sin", "cos", "max"]), None),
              (0x2100, entries(["byte", "char", "format", "gsub", "len", "sub"], 0x1100), None),
              (0x2200, entries(["close", "flush", "seek", "setvbuf", "__gc", "__tostring"], 0x1200), None),
              (0x2300, entries(["base", "string", "math", "io"], 0x1300), None),
              (0x2400, entries(["frobnicate", "twiddle", "zap"], 0x1400), None)]
    owners = lrn.classify(tables, {})
    assert owners == {0: ("library", "math"), 1: ("library", "string"), 2: ("library", "file"),
                      3: ("open", None)}


DOC = {"Control": {"GetWidth", "SetWidth", "Show"},
       "LabelControl": {"SetText", "GetText"},
       "RootWindow": set(),
       "WindowManager": {"CreateControl", "GetControlByName", "CreateTopLevelWindow", "GetMouseOverControl"}}


def test_class_tables_take_the_most_specific_documented_class():
    control = ["GetWidth", "SetWidth", "Show"]
    tables = [(0x2000, entries(control), "Control"),
              (0x2100, entries(control + ["SetText", "GetText"], 0x1100), "LabelControl"),
              (0x2200, entries(control, 0x1200), "RootWindow"),        # plain subclass, no own methods
              (0x2300, entries(["CreateControl", "GetControlByName", "CreateTopLevelWindow"], 0x1300), None)]
    owners = lrn.classify(tables, DOC)
    assert owners == {0: ("class", "Control"), 1: ("class", "LabelControl"),
                      2: ("class", "RootWindow"), 3: ("class", "WindowManager")}


def test_identical_tables_without_a_telling_name_stay_unnamed():
    control = ["GetWidth", "SetWidth", "Show"]
    tables = [(0x2000, entries(control), None), (0x2100, entries(control, 0x1100), None)]
    assert lrn.classify(tables, DOC) == {}


def test_rows_name_methods_and_skip_functions_in_several_tables():
    tables = [(0x2000, [("GetText", 0x1100), ("Shared", 0x1500)], None),
              (0x2100, [("SetText", 0x1200), ("Shared", 0x1500)], None),
              (0x2200, [("io", 0x1300)], None)]
    owners = {0: ("class", "LabelControl"), 1: ("class", "EditControl"), 2: ("open", None)}
    rows, stats = lrn.rows_for(tables, owners)
    assert rows == [(0x1100, "Lua::LabelControl::GetText", "func", "luaL_Reg table @0x2000"),
                    (0x1200, "Lua::EditControl::SetText", "func", "luaL_Reg table @0x2100"),
                    (0x1300, "luaopen_io", "func", "luaL_Reg table @0x2200")]
    assert stats["in-several-tables"] == 1


def test_the_api_document_gives_object_api_classes_only(tmp_path):
    doc = tmp_path / lrn.API_DOC_NAME
    doc.write_text("h1. ESO UI Documentation\nh2. Game API\n* GetUnitName(*string* _unitTag_)\n"
                   "h2. Object API\n\nh3. AddOnManager\n* GetNumAddOns()\n** _Returns:_ *integer*\n\n"
                   "* GetAddOnInfo(*luaindex* _addOnIndex_)\n\nh3. RootWindow\n\nh3. Control\n"
                   "* SetHidden(*bool* _hidden_)\nh2. Events\n* EVENT_X(*integer* _code_)\n",
                   encoding="utf-8")
    assert lrn.read_api_doc(doc) == {"AddOnManager": {"GetNumAddOns", "GetAddOnInfo"},
                                     "RootWindow": set(), "Control": {"SetHidden"}}
