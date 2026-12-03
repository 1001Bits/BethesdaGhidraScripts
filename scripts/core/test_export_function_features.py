import gzip
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import export_function_features as eff  # noqa: E402
from vtable_label_check import SectionImage  # noqa: E402

BASE = 0x140000000
SHA = "c" * 64


class Address:
    def __init__(self, offset, space="ram"):
        self.offset, self.space = offset, space

    def getOffset(self):
        return self.offset

    def isMemoryAddress(self):
        return self.space == "ram"

    def __eq__(self, other):
        return isinstance(other, Address) and (other.offset, other.space) == (
            self.offset, self.space)

    def __hash__(self):
        return hash((self.offset, self.space))


class Body:
    def __init__(self, start, end):
        self.start, self.end = BASE + start, BASE + end

    def contains(self, address):
        return address.space == "ram" and self.start <= address.offset < self.end

    def getNumAddresses(self):
        return self.end - self.start


class RefType:
    def __init__(self, kind):
        self.kind = kind

    def isCall(self):
        return self.kind == "call"

    def isJump(self):
        return self.kind == "jump"

    def isFlow(self):
        return self.kind in ("call", "jump", "fall")


class Label:
    def __init__(self, label):
        self.label = label

    def getLabel(self):
        return self.label


class Ref:
    def __init__(self, to, kind="data", external=None):
        self.to, self.kind, self.external = to, kind, external

    def getToAddress(self):
        return self.to

    def getReferenceType(self):
        return RefType(self.kind)

    def isExternalReference(self):
        return self.external is not None

    def getExternalLocation(self):
        return Label(self.external)


def ram(rva):
    return Address(BASE + rva)


def call(rva):
    return Ref(ram(rva), "call")


def data(rva):
    return Ref(ram(rva), "data")


class Function:
    def __init__(self, rva, end, name, source="USER_DEFINED", thunked=None, external=False):
        self.entry = Address(rva) if external else ram(rva)
        self.body = Body(rva, end)
        self.name, self.source = name, source
        self.thunked, self.external = thunked, external

    def getEntryPoint(self):
        return self.entry

    def getBody(self):
        return self.body

    def getName(self, _qualified=False):
        return self.name

    def getSymbol(self):
        return self.source

    def isThunk(self):
        return self.thunked is not None

    def getThunkedFunction(self, _recursive):
        return self.thunked

    def isExternal(self):
        return self.external


class Scalar:
    def __init__(self, value):
        self.value = value

    def getSignedValue(self):
        return self.value


class Instruction:
    def __init__(self, *operands):
        self.operands = operands

    def getNumOperands(self):
        return len(self.operands)

    def getScalar(self, index):
        value = self.operands[index]
        return None if value is None else Scalar(value)


class Data:
    def __init__(self, text=None):
        self.text = text

    def hasStringValue(self):
        return self.text is not None

    def getValue(self):
        return self.text

    def isDefined(self):
        return True


class Block:
    def __init__(self, execute=False, write=False):
        self.execute, self.write = execute, write

    def isInitialized(self):
        return True

    def isExecute(self):
        return self.execute

    def isWrite(self):
        return self.write


class Program:
    """Function, reference, listing and memory managers in one fake."""

    def __init__(self, functions, refs, instructions, data):
        self.functions = {f.entry.offset: f for f in functions if not f.external}
        self.all_functions = functions
        self.refs = refs                  # VA -> [Ref]
        self.instructions = instructions  # entry rva -> [Instruction]
        self.data = data                  # rva -> Data

    def getImageBase(self):
        return Address(BASE)

    def getFunctionManager(self):
        return self

    def getReferenceManager(self):
        return self

    def getListing(self):
        return self

    def getMemory(self):
        return self

    def getFunctionAt(self, address):
        return self.functions.get(address.offset) if address.space == "ram" else None

    def getFunctions(self, _forward):
        return iter(self.all_functions)

    def getReferenceSourceIterator(self, body, _forward):
        return iter(sorted(va for va in self.refs if body.start <= va < body.end))

    def getReferencesFrom(self, address):
        offset = address.offset if isinstance(address, Address) else address
        return list(self.refs.get(offset, ()))

    def getDataAt(self, address):
        return self.data.get(address.offset - BASE)

    def getInstructions(self, body, _forward):
        return iter(self.instructions.get(body.start - BASE, ()))

    def getBlock(self, address):
        rva = address.offset - BASE
        if 0x1000 <= rva < 0x2000:
            return Block(execute=True)
        if 0x2000 <= rva < 0x3000:
            return Block()
        if 0x3000 <= rva < 0x4000:
            return Block(write=True)
        return None


def _rdata():
    """.rdata at 0x2000: TypeDescriptor, COL, vtable, raw strings."""
    blob = bytearray(0x1000)

    def put(rva, raw):
        blob[rva - 0x2000:rva - 0x2000 + len(raw)] = raw
    put(0x2100, struct.pack("<QQ", BASE + 0x2F00, 0) + b".?AVActor@@\0")
    put(0x2200, struct.pack("<6I", 1, 0, 0, 0x2100, 0x2300, 0x2200))
    put(0x2400, struct.pack("<Q", BASE + 0x2200))          # vtable[-1] -> COL
    put(0x2500, b"Hello raw string\0")
    put(0x2600, "Wide text".encode("utf-16-le") + b"\0\0")
    put(0x2900, b"ab\0")                                     # too short to be a string
    return SectionImage(BASE, 0x10000, [(0x2000, bytes(blob))])


def _program():
    callee = Function(0x1200, 0x1240, "Actor::Helper")
    target = Function(0x1400, 0x1480, "Actor::Real")
    tail = Function(0x1600, 0x1640, "FUN_140001600", "DEFAULT")
    create_file = Function(0x10, 0x10, "CreateFileW", "IMPORTED", external=True)
    thunk = Function(0x1300, 0x1306, "thunk_Real", "ANALYSIS", thunked=target)
    import_thunk = Function(0x1500, 0x1506, "CreateFileW", "ANALYSIS", thunked=create_file)
    main = Function(0x1000, 0x1100, "FID_guess", "ANALYSIS")
    refs = {
        BASE + 0x1004: [call(0x1200)],
        BASE + 0x1008: [call(0x1300)],                      # thunk -> Actor::Real
        BASE + 0x100C: [call(0x1500)],                      # thunk -> import
        BASE + 0x1010: [call(0x1200)],                      # repeated callee
        BASE + 0x1014: [data(0x2500)],
        BASE + 0x1018: [data(0x2600)],
        BASE + 0x101C: [data(0x2700)],
        BASE + 0x1020: [data(0x2408)],                      # vtable
        BASE + 0x1024: [data(0x2100)],                      # TypeDescriptor
        BASE + 0x1028: [call(0x2800)],                      # call [import slot]
        BASE + 0x102C: [Ref(Address(0x20, "ext"), "data", external="__imp_GetTickCount")],
        BASE + 0x1030: [data(0x1400)],                      # address taken
        BASE + 0x1034: [Ref(ram(0x1080), "jump")],          # inside the body
        BASE + 0x1038: [Ref(ram(0x1600), "jump")],          # tail call
        BASE + 0x103C: [Ref(Address(0x10, "stack"), "data")],
        BASE + 0x1040: [data(0x3000)],                      # writable: no raw string
        BASE + 0x1044: [Ref(ram(0x1048), "fall")],
        BASE + 0x1048: [data(0x2900)],
        BASE + 0x1302: [Ref(ram(0x1400), "jump")],          # the thunk's jump
        BASE + 0x2800: [Ref(Address(0x30, "ext"), "data", external="Sleep")],
    }
    instructions = {0x1000: [Instruction(None, 0x44494445), Instruction(None, -1),
                             Instruction(None, -0x1000), Instruction(None, BASE + 0x1000),
                             Instruction(None, 0x10), Instruction(None, None),
                             Instruction(0x44494445)]}
    data_at = {0x2700: Data("Defined text")}
    functions = [main, callee, thunk, target, import_thunk, tail, create_file]
    return Program(functions, refs, instructions, data_at)


def _extractor(program):
    return eff.FeatureExtractor(program, _rdata(), source_of=lambda symbol: symbol,
                                fid_of=lambda _f, name, _s: name == "FID_guess")


def test_record_collects_calls_literals_rtti_imports_and_constants():
    program = _program()
    record = _extractor(program).record(program.functions[BASE + 0x1000])
    assert record["rva"] == 0x1000 and record["name"] == "FID_guess"
    assert record["source"] == "ANALYSIS" and record["fid"] == 1 and record["thunk"] == 0
    assert record["size"] == 0x100 and record["insns"] == 7
    # thunks resolved, repeats dropped, tail jump kept, jumps inside the body ignored
    assert record["calls"] == [0x1200, 0x1400, 0x1600]
    assert record["fnrefs"] == [0x1400]
    assert record["strings"] == ["Hello raw string", "Wide text", "Defined text"]
    assert record["vtables"] == [".?AVActor@@"] and record["types"] == [".?AVActor@@"]
    assert record["imports"] == ["CreateFileW", "GetTickCount", "Sleep"]
    # 32-bit spelling, image VAs and small values dropped
    assert record["consts"] == [0x44494445, 0xFFFFF000, 0xFFFFFFFF]


def test_thunk_records_point_at_their_target_and_externals_are_skipped():
    program = _program()
    records = eff.export_records(program.all_functions, _extractor(program))
    by_rva = {r["rva"]: r for r in records}
    assert sorted(by_rva) == [0x1000, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600]
    assert by_rva[0x1300]["thunk"] == 1 and by_rva[0x1300]["calls"] == [0x1400]
    assert by_rva[0x1200]["fid"] == 0 and by_rva[0x1600]["source"] == "DEFAULT"
    assert len(eff.export_records(program.all_functions, _extractor(program), limit=2)) == 2


def test_rtti_and_raw_string_readers_refuse_lookalikes():
    image = _rdata()
    assert eff.type_descriptor_name(image, 0x2100) == ".?AVActor@@"
    assert eff.type_descriptor_name(image, 0x2500) is None      # text, not a pointer
    assert eff.raw_string(image, 0x2500) == "Hello raw string"
    assert eff.raw_string(image, 0x2600) == "Wide text"
    assert eff.raw_string(image, 0x2900) is None                 # shorter than 4
    assert eff.raw_string(image, 0x2200) is None                 # COL bytes
    assert eff.canonical_constant(-1) == 0xFFFFFFFF
    assert eff.canonical_constant(0xC3500000) == 0xC3500000
    assert eff.canonical_constant(-(1 << 40)) == (1 << 64) - (1 << 40)


def test_feature_files_round_trip_and_refuse_damage(tmp_path):
    program = _program()
    records = eff.export_records(program.all_functions, _extractor(program))
    path = eff.write_features(tmp_path / "f.jsonl.gz", {"exe_sha256": SHA, "program": "/X/x.exe",
                                                        "partial": False}, records)
    header, by_rva = eff.read_features(path)
    assert header["exe_sha256"] == SHA and header["functions"] == len(records)
    assert header["format"] == eff.FORMAT and by_rva[0x1000]["calls"] == [0x1200, 0x1400, 0x1600]
    assert not (tmp_path / "f.jsonl.gz.tmp").exists()
    with gzip.open(path, "rb") as handle:
        lines = handle.read().split(b"\n")
    truncated = tmp_path / "t.jsonl.gz"
    with gzip.open(truncated, "wb") as handle:
        handle.write(b"\n".join(lines[:3]) + b"\n")
    with pytest.raises(eff.FeatureFileError):
        eff.read_features(truncated)
    unbound = eff.write_features(tmp_path / "u.jsonl.gz", {"exe_sha256": "unknown"}, records)
    with pytest.raises(eff.FeatureFileError):
        eff.read_features(unbound)
    plain = tmp_path / "p.csv"
    plain.write_text("rva,name\n", encoding="utf-8")
    with pytest.raises(eff.FeatureFileError):
        eff.read_features(plain)
