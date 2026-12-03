"""run_vtable_pipeline on an incrementally linked build (Fallout 76 profile):
slots holding incremental-linking stubs name the function bodies, never the
stubs -- and a build without a stub table is walked exactly as before."""
import struct
import sys
import types

import pytest

import layout_binary_check as L
import run_vtable_pipeline as P

BASE = 0x140000000
TEXT, TEXT_SIZE = 0x1000, 0x3000
RDATA, PDATA = 0x8000, 0x9000
BODY = [0x2000 + 0x40 * k for k in range(4)]     # .pdata functions
LEAF = 0x2800                                     # a body without .pdata
INSIDE = BODY[1] + 8                              # not a function start


def _stub(k):
    return TEXT + 5 * k


def _image(table=True):
    """Stubs 0..4 (packed when ``table``) jumping to BODY[0..3] and LEAF;
    stub 5 jumps INSIDE body 1.  Vtable A: stub0, stub1; vtable B: stub2,
    stub0 (B's slot 1 shares A's slot-0 body); vtable C: stub4, stub5."""
    text = bytearray(bytes([0xCC]) * TEXT_SIZE)
    targets = BODY + [LEAF, INSIDE]
    for k, target in enumerate(targets):
        stub = _stub(k) if table else TEXT + 0x10 * k
        text[stub - TEXT:stub - TEXT + 5] = b"\xE9" + struct.pack("<i", target - (stub + 5))
    for body in BODY:
        text[body - TEXT] = 0xC3
    stub_va = {k: BASE + (_stub(k) if table else TEXT + 0x10 * k) for k in range(6)}
    rdata = struct.pack("<QQQ", stub_va[0], stub_va[1], 0)
    rdata = rdata.ljust(0x100, b"\0") + struct.pack("<QQQ", stub_va[2], stub_va[0], 0)
    rdata = rdata.ljust(0x200, b"\0") + struct.pack("<QQQ", stub_va[4], stub_va[5], 0)
    pdata = b"".join(struct.pack("<III", body, body + 0x10, 0) for body in BODY)
    sections = {TEXT: bytes(text), RDATA: rdata.ljust(0x1000, b"\0"), PDATA: pdata}
    manifest = {
        "image_base": BASE, "image_size": 0x10000,
        "sections": [
            {"name": ".text", "rva": TEXT, "raw_size": TEXT_SIZE, "virtual_size": TEXT_SIZE,
             "readable": True, "writable": False, "executable": True},
            {"name": ".rdata", "rva": RDATA, "raw_size": 0x1000, "virtual_size": 0x1000,
             "readable": True, "writable": False, "executable": False},
            {"name": ".pdata", "rva": PDATA, "raw_size": len(pdata),
             "virtual_size": len(pdata), "readable": True, "writable": False,
             "executable": False}],
        "data_directories": [{"name": "exception", "rva": PDATA, "size": len(pdata)}],
    }

    def read(rva, size):
        for start, data in sections.items():
            if start <= rva < start + len(data):
                return data[rva - start:rva - start + size]
        return b""
    return manifest, read, sections, stub_va


@pytest.fixture
def small_table(monkeypatch):
    monkeypatch.setattr(L, "ILT_MIN_DENSE", 6)


def test_stub_map_comes_from_the_programs_own_bytes(small_table):
    manifest, read, _sections, stub_va = _image()
    stubs = P.incremental_link_stub_map(manifest, read)
    assert stubs == {stub_va[k]: BASE + t for k, t in
                     enumerate(BODY + [LEAF, INSIDE])}
    # Without a data-directory list the PE header is read instead.
    header = bytearray(0x400)
    struct.pack_into("<I", header, 0x3C, 0x80)
    struct.pack_into("<I", header, 0x80 + 24 + 108, 16)
    struct.pack_into("<II", header, 0x80 + 24 + 112 + 24, PDATA, 4 * 12)
    bare = dict(manifest, data_directories=None)
    assert P.incremental_link_stub_map(
        bare, lambda rva, size: bytes(header[:size]) if rva == 0 else read(rva, size)) == stubs


def test_a_retail_image_has_no_stub_map(small_table):
    manifest, read, _sections, _stub_va = _image(table=False)
    assert P.incremental_link_stub_map(manifest, read) == {}


class _Addr:
    def __init__(self, offset):
        self.offset = offset

    def getOffset(self):
        return self.offset

    def add(self, delta):
        return _Addr(self.offset + delta)


class _Block:
    def __init__(self, start, size, execute):
        self.start, self.size, self.execute = start, size, execute

    def contains(self, va):
        return self.start <= va < self.start + self.size

    def getEnd(self):
        return _Addr(self.start + self.size - 1)

    def isInitialized(self):
        return True

    def isExecute(self):
        return self.execute


class _Source:
    DEFAULT, ANALYSIS, USER_DEFINED, IMPORTED = "DEFAULT", "ANALYSIS", "USER", "IMPORTED"


class _Symbol:
    def __init__(self, function):
        self.function = function

    def getSource(self):
        return _Source.DEFAULT if self.function.name.startswith("FUN_") else _Source.ANALYSIS

    def setNameAndNamespace(self, name, namespace, _source):
        self.function.name, self.function.namespace = name, namespace


class _Function:
    def __init__(self, entry, size=0x10):
        self.entry, self.size = entry, size
        self.name, self.namespace = "FUN_%x" % entry, None

    def getName(self):
        return self.name

    def getSymbol(self):
        return _Symbol(self)


class _Program:
    def __init__(self, sections, functions):
        self.sections = sections
        self.functions = {f.entry: f for f in functions}
        self.queried = []
        self.created = []
        self.transactions = []
        space = types.SimpleNamespace(getAddress=_Addr)
        self.blocks = [_Block(BASE + TEXT, TEXT_SIZE, True),
                       _Block(BASE + RDATA, 0x1000, False)]
        memory = types.SimpleNamespace(
            getBlock=lambda a: next((b for b in self.blocks if b.contains(a.getOffset())), None),
            getLong=self._long)
        fm = types.SimpleNamespace(getFunctionAt=self._at, getFunctionContaining=self._containing)
        self.getMemory = lambda: memory
        self.getAddressFactory = lambda: types.SimpleNamespace(
            getDefaultAddressSpace=lambda: space)
        self.getDefaultPointerSize = lambda: 8
        self.getFunctionManager = lambda: fm
        self.getSymbolTable = lambda: types.SimpleNamespace(
            getNamespace=lambda _n, _p: None,
            createNameSpace=lambda parent, name, _s: (parent, name))
        self.getListing = lambda: types.SimpleNamespace(
            getCodeUnitAt=lambda _a: None, getInstructionAt=lambda _a: None)
        self.getGlobalNamespace = lambda: "<global>"
        self.getCurrentTransactionInfo = lambda: None

    def _long(self, address):
        rva = address.getOffset() - BASE
        data = self.sections[RDATA]
        return struct.unpack_from("<Q", data, rva - RDATA)[0]

    def _at(self, address):
        self.queried.append(address.getOffset())
        return self.functions.get(address.getOffset())

    def _containing(self, address):
        self.queried.append(address.getOffset())
        va = address.getOffset()
        return next((f for f in self.functions.values()
                     if f.entry <= va < f.entry + f.size), None)

    def startTransaction(self, label):
        self.transactions.append(label)
        return len(self.transactions)

    def endTransaction(self, _tx, commit):
        return commit


VTABLES = {BASE + RDATA: "A", BASE + RDATA + 0x100: "B", BASE + RDATA + 0x200: "C"}


@pytest.fixture
def ghidra(monkeypatch):
    created = []

    class _Cmd:
        def __init__(self, address, *_args):
            self.address = address

        def applyTo(self, program, _monitor):
            if isinstance(self, Create):
                created.append(self.address.getOffset())
                program.functions[self.address.getOffset()] = _Function(self.address.getOffset())
            return True

    class Create(_Cmd):
        pass

    for dotted, attrs in {
            "ghidra.program.model.symbol": {"SourceType": _Source},
            "ghidra.app.cmd.function": {"CreateFunctionCmd": Create},
            "ghidra.app.cmd.disassemble": {"DisassembleCommand": _Cmd}}.items():
        parts = dotted.split(".")
        for i in range(1, len(parts)):
            parent = ".".join(parts[:i])
            if not isinstance(sys.modules.get(parent), types.ModuleType):
                monkeypatch.setitem(sys.modules, parent, types.ModuleType(parent))
        module = types.ModuleType(dotted)
        for key, value in attrs.items():
            setattr(module, key, value)
        monkeypatch.setitem(sys.modules, dotted, module)
    return created


def _walk(program, manifest, stubs, monkeypatch):
    monkeypatch.setattr(P, "resolve_backing_manifest",
                        lambda _program, backing_manifest=None, **_k: manifest)
    counts = {}
    pairs = list(P.expand_vtables(program, VTABLES, manifest, stubs=stubs, counts=counts))
    return pairs, counts


def test_slots_through_stubs_name_bodies_and_shared_bodies_stay_unnamed(
        small_table, ghidra, monkeypatch):
    manifest, read, sections, stub_va = _image()
    stubs = P.incremental_link_stub_map(manifest, read)
    program = _Program(sections, [_Function(BASE + b) for b in BODY])
    pairs, counts = _walk(program, manifest, stubs, monkeypatch)
    assert counts == {"slots_via_stub": 6}
    assert sorted(pairs) == sorted([
        (BASE + BODY[0], "A::Func0"), (BASE + BODY[1], "A::Func1"),
        (BASE + BODY[2], "B::Func0"), (BASE + BODY[0], "B::Func1"),
        (BASE + LEAF, "C::Func0"), (BASE + INSIDE, "C::Func1")])

    stats = P.apply_naming(program, pairs, None, dry_run=True,
                           backing_manifest=manifest, stubs=stubs)
    # Body 0 is claimed by A and B: the existing folding rule names neither.
    assert stats["shared_conflicts"] == 1
    assert stats["renamed"] == 2                     # bodies 1 and 2
    assert stats["would_create"] == 1                # the leaf body
    assert stats["inside_function"] == 1             # a target that is no entry
    assert not set(stub_va.values()) & set(program.queried)


def test_apply_creates_and_names_the_body_never_the_stub(small_table, ghidra, monkeypatch):
    manifest, read, sections, stub_va = _image()
    stubs = P.incremental_link_stub_map(manifest, read)
    program = _Program(sections, [_Function(BASE + b) for b in BODY])
    pairs, _counts = _walk(program, manifest, stubs, monkeypatch)
    stats = P.apply_naming(program, pairs, None, dry_run=False,
                           backing_manifest=manifest, stubs=stubs)
    assert ghidra == [BASE + LEAF]
    assert stats["created"] == 1 and stats["renamed"] == 3
    names = {f.entry: (f.namespace, f.name) for f in program.functions.values()}
    assert names[BASE + BODY[1]] == (("<global>", "A"), "Func1")
    assert names[BASE + LEAF] == (("<global>", "C"), "Func0")
    assert names[BASE + BODY[0]][1] == "FUN_%x" % (BASE + BODY[0])
    assert not set(stub_va.values()) & set(program.functions)
    # A stub handed over directly is refused, never created or named.
    stats = P.apply_naming(program, [(stub_va[3], "D::Func0")], None, dry_run=True,
                           backing_manifest=manifest, stubs=stubs)
    assert stats["stub_targets_skipped"] == 1 and stats["renamed"] == 0


def test_without_a_stub_table_slots_are_walked_exactly_as_before(
        small_table, ghidra, monkeypatch):
    manifest, read, sections, stub_va = _image(table=False)
    stubs = P.incremental_link_stub_map(manifest, read)
    program = _Program(sections, [])
    pairs, counts = _walk(program, manifest, stubs, monkeypatch)
    assert stubs == {} and counts == {}
    assert sorted(pairs) == sorted([
        (stub_va[0], "A::Func0"), (stub_va[1], "A::Func1"),
        (stub_va[2], "B::Func0"), (stub_va[0], "B::Func1"),
        (stub_va[4], "C::Func0"), (stub_va[5], "C::Func1")])
    legacy, _counts = _walk(program, manifest, None, monkeypatch)
    assert legacy == pairs
