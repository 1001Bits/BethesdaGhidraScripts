import collections
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clear_data_over_code as cdc  # noqa: E402
from apply_name_table import NameTableError  # noqa: E402
from type_member_this import Deadline, StopRun  # noqa: E402

BASE = 0x400000
SHA = "b" * 64


class Address:
    def __init__(self, offset):
        self.offset = offset

    def add(self, delta):
        return Address(self.offset + delta)

    def getOffset(self):
        return self.offset

    def __eq__(self, other):
        return isinstance(other, Address) and other.offset == self.offset

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.offset)


class Iter:
    def __init__(self, items):
        self.items = list(items)

    def hasNext(self):
        return bool(self.items)

    def next(self):
        return self.items.pop(0)


class Instruction:
    def __init__(self, offset, size=2):
        self.offset, self.size = offset, size

    def getMinAddress(self):
        return Address(self.offset)

    def getLength(self):
        return self.size


class Data:
    def __init__(self, lo, hi, kind="undefined", type_name="/undefined4", source="BuiltInTypes"):
        self.lo, self.hi, self.kind = lo, hi, kind
        self.type_name, self.source = type_name, source

    def getMinAddress(self):
        return Address(self.lo)

    def getMaxAddress(self):
        return Address(self.hi)

    def getLength(self):
        return self.hi - self.lo + 1


class Function:
    def __init__(self, entry, end, name=None):
        self.entry, self.end = entry, end
        self.name = name or "FUN_{:08x}".format(entry)

    def getName(self, _qualified=False):
        return self.name


class Symbol:
    def __init__(self, name, source, kind="Label"):
        self.name, self.source, self.kind = name, source, kind

    def getName(self, _qualified=False):
        return self.name

    def getSource(self):
        return self.source

    def getSymbolType(self):
        return self.kind


class Reference:
    def __init__(self, origin, kind):
        self.origin, self.kind = origin, kind

    def getFromAddress(self):
        return Address(self.origin)

    def getReferenceType(self):
        return types.SimpleNamespace(isRead=lambda: self.kind == "read",
                                     isWrite=lambda: self.kind == "write",
                                     isFlow=lambda: self.kind in ("call", "jump"))


class Program:
    """``decodes``: offset -> (length, falls through); anything else decodes as a
    2-byte instruction that falls through, except offsets in ``undecodable``."""

    def __init__(self):
        self.functions, self.instructions, self.data = {}, {}, []
        self.symbols = collections.defaultdict(list)
        self.refs = collections.defaultdict(list)
        self.raw, self.decodes, self.undecodable = {}, {}, set()
        self.execute = (BASE + 0x1000, BASE + 0x8FFF)
        self.disassembled, self.created, self.cleared = [], [], []
        self.fail_create = set()

    def getImageBase(self):
        return Address(BASE)

    def getListing(self):
        return self

    getFunctionManager = getReferenceManager = getSymbolTable = getMemory = getListing

    def getBlock(self, address):
        lo, hi = self.execute
        if not lo <= address.offset <= hi:
            return None
        return types.SimpleNamespace(isExecute=lambda: True, isInitialized=lambda: True)

    def getFunctionAt(self, address):
        return self.functions.get(address.offset)

    def getFunctionContaining(self, address):
        return next((f for f in self.functions.values() if f.entry <= address.offset <= f.end), None)

    def getInstructionAt(self, address):
        return self.instructions.get(address.offset)

    def getInstructionContaining(self, address):
        return next((i for i in self.instructions.values()
                     if i.offset <= address.offset < i.offset + i.size), None)

    def getDefinedDataContaining(self, address):
        return next((d for d in self.data if d.lo <= address.offset <= d.hi), None)

    def getDefinedDataAt(self, address):
        return next((d for d in self.data if d.lo == address.offset), None)

    def getSymbols(self, address):
        return list(self.symbols.get(address.offset, ()))

    def getReferencesTo(self, address):
        return list(self.refs.get(address.offset, ()))


def make_api():
    def decoder(program):
        def decode(address):
            if address.offset in program.undecodable:
                return None
            return program.decodes.get(address.offset, (2, True))
        return decode

    def clear(program, lo, hi):
        program.cleared.append((lo.offset, hi.offset))
        program.data = [d for d in program.data if not (lo.offset <= d.lo and d.hi <= hi.offset)]

    def disassemble(program, address, restricted, _monitor):
        program.disassembled.append((address.offset, [(lo.offset, hi.offset) for lo, hi in restricted]))
        program.instructions[address.offset] = Instruction(address.offset)

    def create_function(program, address, _monitor):
        if address.offset in program.fail_create:
            return False
        program.created.append(address.offset)
        program.functions[address.offset] = Function(address.offset, address.offset + 1)
        return True

    return cdc.GhidraApi(
        function_type="Function",
        span_set=lambda pairs: list(pairs),
        decoder=decoder,
        data_kind=lambda data: data.kind,
        type_info=lambda data: (data.type_name, data.source),
        ref_destinations=lambda program, lo, hi: Iter(
            Address(o) for o in sorted(program.refs) if lo.offset <= o <= hi.offset),
        clear=clear,
        disassemble=disassemble,
        create_function=create_function)


def read(program, address, count):
    return bytes(program.raw.get(o, 0x55) for o in range(address.offset, address.offset + count))


LISTED = cdc.ListedStarts([(0x1000, 0x20), (0x1020, 0x10), (0x2000, 0x40)])


def classify(program, rva=0x1000, name="Actor::Update", listed=LISTED):
    api = make_api()
    return cdc.classify(program, rva, name, listed, api, api.decoder(program), read)


def data_program(**data):
    """``undefined4`` (or ``data``) typed over the listed start 0x1000."""
    program = Program()
    program.data.append(Data(BASE + data.pop("lo", 0x1000), BASE + data.pop("hi", 0x1003), **data))
    return program


def test_listed_starts_know_sizes_holders_and_spans():
    assert LISTED.size(0x1020) == 0x10 and LISTED.size(0x1004) is None
    assert LISTED.holding(0x101F) == 0x1000 and LISTED.holding(0x1030) is None
    assert LISTED.within(0x1000, 0x1020) == [0x1000, 0x1020] and LISTED.within(0x1001, 0x101F) == []


def test_name_tables_give_the_func_rows_of_the_bound_exe(tmp_path):
    path = tmp_path / "t.csv"
    path.write_text("# bgs-name-table v1\n# exe_sha256={}\n# source=t\nrva,name,kind,evidence\n"
                    "0x1000,Actor::Update,func,\n0x2000,g_table,label,\n".format(SHA),
                    encoding="utf-8")
    assert cdc.read_names([path], SHA) == {0x1000: "Actor::Update"}
    with pytest.raises(NameTableError):
        cdc.read_names([path], "c" * 64)


def test_candidates_are_listed_starts_without_a_function():
    program = Program()
    program.functions[BASE + 0x1020] = Function(BASE + 0x1020, BASE + 0x102F)
    assert cdc.candidates(program, None, LISTED) == [(0x1000, ""), (0x2000, "")]
    assert cdc.candidates(program, {0x1020: "A", 0x2000: "B"}, LISTED) == [(0x2000, "B")]


def test_undefined_data_on_a_listed_start_is_cleared_and_the_function_created():
    program = data_program()
    program.refs[BASE + 0x1000].append(Reference(BASE + 0x5000, "call"))
    row = classify(program)
    assert (row.situation, row.kind, row.offset, row.data_size) == ("data", "undefined", 0, 4)
    assert (row.refs, row.decode, row.decision) == ("flow=1", "ok:16", "clear")
    api = make_api()
    rows = cdc.apply(program, [row], LISTED, None, api, api.decoder(program), read)
    assert program.cleared == [(BASE + 0x1000, BASE + 0x1003)] and not program.data
    # disassembly stays inside the listed range
    assert program.disassembled == [(BASE + 0x1000, [(BASE + 0x1000, BASE + 0x101F)])]
    assert program.created == [BASE + 0x1000] and rows[0].outcome == "created"


@pytest.mark.parametrize("kind,labels,decision", [
    ("string", [], "kept:string"),
    ("pointer", [], "kept:pointer"),
    ("pointer-array", [("g_vtbl", "IMPORTED")], "kept:pointer"),
    ("undefined", [("Actor::Update", "USER_DEFINED")], "kept:user-defined-label"),
    ("scalar", [], "kept:scalar-unlabelled"),
    ("scalar", [("switchdataD_00401000", "ANALYSIS")], "kept:scalar-unlabelled"),
    ("scalar", [("g_fnvDateFunction", "IMPORTED")], "clear"),
    ("scalar-array", [("ns::g_table", "ANALYSIS")], "clear"),
    ("structure", [("g_settings", "IMPORTED")], "clear"),
    ("structure-with-pointers", [("g_settings", "IMPORTED")], "kept:structure-with-pointers"),
    ("byte-array", [], "clear"),
    ("other", [], "kept:other"),
])
def test_only_undefined_byte_arrays_and_importer_typed_data_are_cleared(kind, labels, decision):
    program = data_program(kind=kind)
    program.symbols[BASE + 0x1000] = [Symbol(n, s) for n, s in labels]
    row = classify(program)
    assert row.decision == decision
    assert row.labels == ";".join("{}@{}".format(n, s) for n, s in labels)


def test_importer_typed_data_must_end_inside_the_listed_range():
    program = data_program(hi=0x1021, kind="scalar-array")
    program.symbols[BASE + 0x1000] = [Symbol("g_table", "IMPORTED")]
    assert classify(program).decision == "kept:beyond-range"
    program = data_program(hi=0x1021)                            # undefined may run on
    assert classify(program).decision == "clear"


def test_offcut_data_is_cleared_only_when_undefined_and_starting_in_filler():
    program = data_program(lo=0x0FFC, hi=0x1007)
    program.execute = (BASE + 0x0F00, BASE + 0x8FFF)
    program.raw.update({BASE + 0x0FFC + i: 0xCC for i in range(4)})
    row = classify(program)
    assert (row.offset, row.decision) == (4, "clear")
    program.raw.clear()                                          # code in front: not filler
    assert classify(program).decision == "kept:offcut"
    program = data_program(lo=0x0FFC, hi=0x1007, kind="scalar")
    program.execute = (BASE + 0x0F00, BASE + 0x8FFF)
    program.raw.update({BASE + 0x0FFC + i: 0xCC for i in range(4)})
    program.symbols[BASE + 0x0FFC] = [Symbol("g_x", "IMPORTED")]
    assert classify(program).decision == "kept:offcut"


def test_data_read_or_referenced_inside_is_never_cleared():
    program = data_program()
    program.refs[BASE + 0x1000].append(Reference(BASE + 0x5000, "read"))
    assert classify(program).decision == "kept:read-as-data"
    program = data_program()
    program.refs[BASE + 0x1002].append(Reference(BASE + 0x5000, "data"))
    assert classify(program).decision == "kept:interior-reference"
    program = data_program()
    program.refs[BASE + 0x1000].append(Reference(BASE + 0x6000, "data"))   # a vtable slot
    program.refs[BASE + 0x1001].append(Reference(BASE + 0x1002, "jump"))   # from inside
    row = classify(program)
    assert (row.refs, row.decision) == ("pointer=1", "clear")


def test_a_reference_to_another_listed_start_inside_the_item_is_code_evidence():
    program = data_program(hi=0x1027)
    program.refs[BASE + 0x1020].append(Reference(BASE + 0x5000, "call"))
    row = classify(program)
    assert (row.refs, row.decision) == ("flow=1", "clear")


@pytest.mark.parametrize("setup,decode", [
    (lambda p: p.raw.update({BASE + 0x1000: 0, BASE + 0x1001: 0}), "bad:zero-bytes"),
    (lambda p: p.raw.update({BASE + 0x1000: 0xCC}), "bad:int3"),
    (lambda p: p.undecodable.add(BASE + 0x1004), "bad:undecodable@+4"),
    (lambda p: p.data.append(Data(BASE + 0x1006, BASE + 0x1009)), "bad:runs-into-data@+6"),
    (lambda p: p.instructions.__setitem__(BASE + 0x1005, Instruction(BASE + 0x1005, 3)),
     "bad:overlaps-code@+5"),
])
def test_bytes_that_do_not_decode_cleanly_are_not_code(setup, decode):
    program = data_program()
    setup(program)
    row = classify(program)
    assert (row.decode, row.decision) == (decode, "kept:not-code")


def test_decoding_ends_at_a_return_or_joins_existing_code():
    program = data_program()
    program.decodes[BASE + 0x1004] = (1, False)                 # ret
    assert classify(program).decode == "ends:3"
    program = data_program()
    program.instructions[BASE + 0x1006] = Instruction(BASE + 0x1006)
    assert classify(program).decode == "joins-code:3"


def test_other_situations_are_reported_and_left_alone():
    program = Program()
    program.instructions[BASE + 0x0FFE] = Instruction(BASE + 0x0FFE, 4)
    row = classify(program)
    assert row.situation == "mid-instruction" and row.decision == "kept:mid-instruction"
    assert row.detail == "instruction 0xFFE (4 bytes), outside listed ranges"
    program = Program()
    program.instructions[BASE + 0x101E] = Instruction(BASE + 0x101E, 4)
    row = classify(program, 0x1020)
    assert row.detail == "instruction 0x101E (4 bytes), in listed range 0x1000"
    program = Program()
    program.instructions[BASE + 0x1000] = Instruction(BASE + 0x1000)
    assert classify(program).decision == "kept:code-without-function"
    program = Program()
    row = classify(program)
    assert (row.situation, row.decision, row.decode) == ("no-data", "kept:no-data", "ok:16")
    program.functions[BASE + 0x0F00] = Function(BASE + 0x0F00, BASE + 0x1010, name="A::Big")
    row = classify(program)
    assert (row.decision, row.detail) == ("kept:inside-function", "A::Big")
    program = data_program()
    assert classify(program, 0x1000, listed=cdc.ListedStarts([(0x2000, 4)])).decision == \
        "kept:not-listed"
    program.execute = (BASE + 0x5000, BASE + 0x6000)
    assert classify(program).decision == "kept:not-executable"


def test_a_cleared_item_gets_every_listed_start_inside_it_created_top_down():
    program = data_program(hi=0x1027)
    api = make_api()
    rows = [classify(program)]
    done = cdc.apply(program, rows, LISTED, None, api, api.decoder(program), read)
    assert program.created == [BASE + 0x1020, BASE + 0x1000]
    assert [(r.rva, r.situation, r.decision, r.outcome) for r in done] == [
        (0x1000, "data", "clear", "created"), (0x1020, "in-cleared-item", "-", "created")]


def test_cleared_bytes_that_no_longer_decode_get_no_function():
    program = data_program(hi=0x1027)
    program.undecodable.add(BASE + 0x1020)
    api = make_api()
    done = cdc.apply(program, [classify(program)], LISTED, None, api, api.decoder(program), read)
    assert [r.outcome for r in done] == ["created", "not-code:undecodable@+0"]


def test_too_many_starts_without_a_function_after_clearing_fail_the_run():
    program = Program()
    rows = []
    starts = [(0x1000 + 0x10 * i, 0x10) for i in range(12)]
    listed = cdc.ListedStarts(starts)
    for start, _size in starts:
        program.data.append(Data(BASE + start, BASE + start + 3))
        program.fail_create.add(BASE + start)
    api = make_api()
    rows = cdc.plan(program, [(s, "") for s, _ in starts], listed, api, api.decoder(program), read)
    # decoding stops at the listed range's end, before the next start's data
    assert {(r.decode, r.decision) for r in rows} == {("ok:8", "clear")}
    with pytest.raises(RuntimeError, match="12 cleared starts got no function"):
        cdc.apply(program, rows, listed, None, api, api.decoder(program), read)


def test_time_limit_stops_the_classification():
    program = Program()
    api = make_api()
    ticks = iter([0, 120])
    with pytest.raises(StopRun):
        cdc.plan(program, [(0x1000, "")], LISTED, api, api.decoder(program), read,
                 Deadline(1, clock=lambda: next(ticks)))


def test_evidence_logs_each_start(tmp_path):
    rows = [cdc.Row(0x2000, "B", "yes", 0x40, "mid-instruction", decision="kept:mid-instruction",
                    detail="instruction 0x1FFE (4 bytes), outside listed ranges"),
            cdc.Row(0x1000, "A::B", "yes", 0x20, "data", 0x1000, 4, 0, "/undefined4",
                    "BuiltInTypes", "undefined", "", "flow=1", "ok:16", "clear", "created", "")]
    path = tmp_path / "sub" / "e.csv"
    cdc.write_evidence(path, "dry-run", rows)
    lines = path.read_bytes().splitlines()
    assert lines[0] == (b"mode,rva,name,listed,range_size,situation,data_start,data_size,offset,"
                        b"data_type,type_source,kind,labels,refs,decode,decision,outcome,detail")
    assert lines[1] == (b"dry-run,0x00001000,A::B,yes,32,data,0x00001000,4,0,/undefined4,"
                        b"BuiltInTypes,undefined,,flow=1,ok:16,clear,created,")
    assert lines[2] == (b"dry-run,0x00002000,B,yes,64,mid-instruction,,,,,,,,,,"
                        b"kept:mid-instruction,,\"instruction 0x1FFE (4 bytes), outside listed "
                        b"ranges\"")
    assert b"\r" not in path.read_bytes()


def test_interior_user_defined_label_protects_spanning_data_item():
    program = data_program(lo=0x1000, hi=0x1027)
    program.symbols[BASE + 0x1020].append(Symbol("analyst_label", "USER_DEFINED"))
    row = classify(program, rva=0x1000)
    assert row.decision == "kept:user-defined-label"
