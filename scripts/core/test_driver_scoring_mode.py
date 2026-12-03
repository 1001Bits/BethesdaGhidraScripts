"""Scoring mode of the Ghidra name drivers (``BGS_SCORE_TABLE``), with fakes.

Each driver must write what it WOULD name -- already-named functions
included -- as a name table that ``apply_name_table.read_table`` reads back,
and must change nothing in the program.
"""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_name_table as ant  # noqa: E402
import console_harvest  # noqa: E402
import registration_harvest  # noqa: E402
import string_anchored_rename  # noqa: E402

SHA = "d" * 64


class _Addr:
    def __init__(self, offset):
        self._offset = int(offset)

    def getOffset(self):
        return self._offset

    def add(self, delta):
        return _Addr(self._offset + int(delta))

    def __eq__(self, other):
        return isinstance(other, _Addr) and other._offset == self._offset

    def __hash__(self):
        return hash(self._offset)


class _Space:
    def getAddress(self, offset):
        return _Addr(offset)


class _Iter:
    def __init__(self, items):
        self._items = list(items)

    def hasNext(self):
        return bool(self._items)

    def next(self):
        return self._items.pop(0)


class _String:
    """A defined string at ``offset``."""

    def __init__(self, offset, text):
        self._address, self._text = _Addr(offset), text

    def getDataType(self):
        return types.SimpleNamespace(getName=lambda: "string")

    def getValue(self):
        return self._text

    def getAddress(self):
        return self._address


class _Function:
    def __init__(self, entry, name, size=0x400):
        self.entry, self.name, self.size = entry, name, size
        self.renamed = []

    def getName(self):
        return self.name

    def getEntryPoint(self):
        return _Addr(self.entry)

    def contains(self, offset):
        return self.entry <= offset < self.entry + self.size

    def setName(self, *args):
        self.renamed.append(args)

    def getSymbol(self):
        raise AssertionError("scoring mode must not touch a symbol")


class _Program:
    def __init__(self, functions, strings, refs, image_base=0x140000000, pointer_size=8,
                 name="game.exe"):
        self.functions, self.strings, self.refs = functions, strings, refs
        self.image_base, self.pointer_size, self.name = image_base, pointer_size, name
        self.transactions = []

    def getName(self):
        return self.name

    def getExecutableSHA256(self):
        return SHA

    def getImageBase(self):
        return _Addr(self.image_base)

    def getDefaultPointerSize(self):
        return self.pointer_size

    def getAddressFactory(self):
        return types.SimpleNamespace(getDefaultAddressSpace=lambda: _Space())

    def getListing(self):
        return types.SimpleNamespace(getDefinedData=lambda _forward: _Iter(self.strings))

    def getReferenceManager(self):
        return types.SimpleNamespace(getReferencesTo=lambda address: [
            types.SimpleNamespace(getFromAddress=lambda frm=frm: _Addr(frm))
            for frm in self.refs.get(address.getOffset(), ())])

    def getFunctionManager(self):
        def containing(address):
            return next((f for f in self.functions if f.contains(address.getOffset())), None)

        def at(address):
            return next((f for f in self.functions if f.entry == address.getOffset()), None)
        return types.SimpleNamespace(getFunctionContaining=containing, getFunctionAt=at)

    def getSymbolTable(self):
        return types.SimpleNamespace()      # no methods: any use would raise

    def startTransaction(self, label):
        self.transactions.append(label)
        return len(self.transactions)

    def endTransaction(self, _transaction, _commit):
        return True


def _stub_symbol_module(monkeypatch):
    for dotted in ("ghidra", "ghidra.program", "ghidra.program.model"):
        monkeypatch.setitem(sys.modules, dotted, types.ModuleType(dotted))
    module = types.ModuleType("ghidra.program.model.symbol")
    module.SourceType = types.SimpleNamespace(ANALYSIS="ANALYSIS", DEFAULT="DEFAULT")
    monkeypatch.setitem(sys.modules, "ghidra.program.model.symbol", module)


# ------------------------------------------------------- string_anchored_rename
BASE = 0x140000000


def _anchor_program():
    functions = [
        _Function(BASE + 0x1000, "Foo::update"),     # already named: scored anyway
        _Function(BASE + 0x2000, "FUN_140002000"),
        _Function(BASE + 0x3000, "FUN_140003000"),   # timer far from its entry
        _Function(BASE + 0x4000, "FUN_140004000"),   # shares a message with 0x5000
        _Function(BASE + 0x5000, "FUN_140005000"),
        _Function(BASE + 0x6000, "FUN_140006000"),
    ]
    strings = [
        _String(BASE + 0x9000, "TtFoo::update"),
        _String(BASE + 0x9100, "Bar::Load: failed to open the file %s"),
        _String(BASE + 0x9200, "TtLate::step"),
        _String(BASE + 0x9300, "Baz::Run: could not start the worker thread"),
        _String(BASE + 0x9400, "bnet::Login"),
        _String(BASE + 0x9500, "plain text"),
    ]
    refs = {BASE + 0x9000: [BASE + 0x1010], BASE + 0x9100: [BASE + 0x2100],
            BASE + 0x9200: [BASE + 0x3200], BASE + 0x9300: [BASE + 0x4010, BASE + 0x5010],
            BASE + 0x9400: [BASE + 0x6008], BASE + 0x9500: [BASE + 0x6010]}
    return _Program(functions, strings, refs)


def test_string_anchor_scoring_mode_names_named_functions_too(tmp_path, monkeypatch, capsys):
    program = _anchor_program()
    table = tmp_path / "string_anchor.csv"
    monkeypatch.setattr(string_anchored_rename, "SCORE_TABLE", str(table))
    monkeypatch.setattr(string_anchored_rename, "APPLY", False)
    monkeypatch.setattr(string_anchored_rename, "currentProgram", program, raising=False)
    string_anchored_rename.run()
    meta, rows = ant.read_table(str(table))
    assert meta["exe_sha256"] == SHA and meta["source"] == "string_anchor"
    assert [(rva, name, evidence.split()[1]) for rva, name, _kind, evidence in rows] == [
        (0x1000, "Foo::update", "timer"), (0x2000, "Bar::Load", "message"),
        (0x6000, "bnet::Login", "telemetry")]
    assert rows[1][3].startswith('string_anchor message string 0x9100 "Bar::Load: failed')
    assert program.transactions == []
    assert all(not f.renamed for f in program.functions)
    assert "SCORING  would-name=3  ambiguous-skipped=1" in capsys.readouterr().out


def test_string_anchor_normal_collection_still_skips_named_functions():
    program = _anchor_program()
    by_func, owned = string_anchored_rename._collect(program)
    assert "Foo::update" in owned and BASE + 0x1000 not in by_func
    by_func, owned = string_anchored_rename._collect(program, score=True)
    assert not owned and by_func[BASE + 0x1000][1] == {"Foo::update"}


def test_string_anchor_scoring_mode_refuses_to_apply(monkeypatch):
    monkeypatch.setattr(string_anchored_rename, "SCORE_TABLE", "x.csv")
    monkeypatch.setattr(string_anchored_rename, "APPLY", True)
    monkeypatch.setattr(string_anchored_rename, "currentProgram", _anchor_program(),
                        raising=False)
    with pytest.raises(RuntimeError, match="dry run"):
        string_anchored_rename.run()


# ------------------------------------------------------------- console_harvest
X86_BASE = 0x400000
TEXT, DATA, RDATA = 0x401000, 0x500000, 0x510000
RECORDS = 30


class _Block:
    def __init__(self, start, size, execute):
        self._start, self._size, self._execute = start, size, execute

    def getStart(self):
        return _Addr(self._start)

    def getSize(self):
        return self._size

    def isInitialized(self):
        return True

    def isExecute(self):
        return self._execute

    def contains(self, offset):
        return self._start <= offset < self._start + self._size


class _Memory:
    def __init__(self, ints):
        self.blocks = {".text": _Block(TEXT, 0x10000, True), ".data": _Block(DATA, 0x10000, False),
                       ".rdata": _Block(RDATA, 0x10000, False)}
        self.ints = ints

    def getBlock(self, key):
        if isinstance(key, str):
            return self.blocks.get(key)
        return next((b for b in self.blocks.values() if b.contains(key.getOffset())), None)

    def getInt(self, address):
        return self.ints[address.getOffset()]


def _console_program():
    """An x86 command table of ``RECORDS`` 0x28-byte records: handler 3 is
    shared by records 3 and 4, record 5's handler has no function, record 6's
    handler already has a name."""
    ints, strings, refs, functions = {}, [], {}, []
    for index in range(RECORDS):
        record, string = DATA + index * 0x28, RDATA + index * 0x20
        handler = TEXT + (3 if index == 4 else index) * 0x10
        ints[record + 0x18] = handler
        strings.append(_String(string, "Command%02d" % index))
        refs[string] = [record]
        if index != 5 and index != 4:
            functions.append(_Function(handler, "Existing" if index == 6 else
                                       "FUN_%08x" % handler, size=0x10))
    program = _Program(functions, strings, refs, image_base=X86_BASE, pointer_size=4,
                       name="FalloutNV.exe")
    program.getMemory = lambda: _Memory(ints)
    return program


def test_console_scoring_mode_writes_every_unambiguous_handler(tmp_path, monkeypatch, capsys):
    _stub_symbol_module(monkeypatch)
    program = _console_program()
    table = tmp_path / "console.csv"
    monkeypatch.setattr(console_harvest, "SCORE_TABLE", str(table))
    monkeypatch.setattr(console_harvest, "APPLY", False)
    monkeypatch.setattr(console_harvest, "currentProgram", program, raising=False)
    console_harvest.run()
    meta, rows = ant.read_table(str(table))
    assert meta["source"] == "console_harvest" and meta["exe_sha256"] == SHA
    names = {rva: name for rva, name, _kind, _evidence in rows}
    assert len(rows) == RECORDS - 3               # shared pair and missing function
    assert names[TEXT + 6 * 0x10 - X86_BASE] == "Cmd_Command06"     # already named
    assert TEXT + 3 * 0x10 - X86_BASE not in names and TEXT + 5 * 0x10 - X86_BASE not in names
    assert rows[0][3] == "console_table record 0x100000 stride 0x28"
    assert program.transactions == []
    assert all(not f.renamed for f in program.functions)
    assert "would-name=27  no-func=1  ambiguous=1" in capsys.readouterr().out


def test_console_scoring_mode_refuses_to_apply(monkeypatch):
    monkeypatch.setattr(console_harvest, "SCORE_TABLE", "x.csv")
    monkeypatch.setattr(console_harvest, "APPLY", True)
    with pytest.raises(RuntimeError, match="dry run"):
        console_harvest.run()


# --------------------------------------------------------- registration_harvest
def test_registration_score_rows_carry_every_accepted_row():
    rows = [{"callee": BASE + 0x100, "name": "Game.GetPlayer", "handler": BASE + 0x2000,
             "confidence": "high", "registry_sites": 12},
            {"callee": BASE + 0x100, "name": "Debug<Trace>", "handler": BASE + 0x3000,
             "confidence": "medium", "registry_sites": 5}]
    assert registration_harvest.score_rows(rows, BASE) == [
        (0x2000, "Registered_Game_GetPlayer", "func",
         "registry_high callee=0x100 sites=12 name=Game.GetPlayer"),
        (0x3000, "Registered_Debug_Trace_", "func",
         "registry_medium callee=0x100 sites=5 name=Debug<Trace>")]
    assert registration_harvest.handler_name("a.b") == "Registered_a_b"


def test_registration_scoring_mode_refuses_to_apply(monkeypatch):
    monkeypatch.setattr(registration_harvest, "SCORE_TABLE", "x.csv")
    monkeypatch.setattr(registration_harvest, "APPLY", True)
    with pytest.raises(RuntimeError, match="dry run"):
        registration_harvest.run()
