import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import merge_split_functions as msf  # noqa: E402
from type_member_this import Deadline, StopRun  # noqa: E402

BASE = 0x400000
SHA = "a" * 64
DEFAULT, USER = "DEFAULT", "USER_DEFINED"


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


class Body:
    """Inclusive (lo, hi) spans over absolute offsets."""

    def __init__(self, *spans):
        self.spans = sorted(spans)

    def getAddressRanges(self):
        return [types.SimpleNamespace(getMinAddress=lambda s=s: Address(s[0]),
                                      getMaxAddress=lambda s=s: Address(s[1])) for s in self.spans]

    def getMinAddress(self):
        return Address(self.spans[0][0])

    def getMaxAddress(self):
        return Address(self.spans[-1][1])

    def overlaps(self, other):
        return any(a <= d and c <= b for a, b in self.spans for c, d in other.spans)


class Iter:
    def __init__(self, items):
        self.items = list(items)

    def hasNext(self):
        return bool(self.items)

    def next(self):
        return self.items.pop(0)


class Function:
    def __init__(self, entry, body, name=None, source=DEFAULT, thunk=False, signature=DEFAULT,
                 thunks=None, namespace="global"):
        self.entry, self.body = Address(entry), body
        self.name = name or "FUN_{:08x}".format(entry)
        self.source, self.thunk, self.signature = source, thunk, signature
        self.thunks, self.namespace = thunks, namespace

    def getEntryPoint(self):
        return self.entry

    def getName(self, _qualified):
        return self.name

    def getSymbol(self):
        return types.SimpleNamespace(getSource=lambda: self.source)

    def isThunk(self):
        return self.thunk

    def isExternal(self):
        return False

    def getSignatureSource(self):
        return self.signature

    def getFunctionThunkAddresses(self, _recursive=False):
        return self.thunks

    def getBody(self):
        return self.body

    def setBody(self, body):
        self.body = body

    def getParentNamespace(self):
        return self.namespace


class Reference:
    def __init__(self, origin, kind):
        self.origin, self.kind = origin, kind

    def getFromAddress(self):
        return Address(self.origin)

    def getReferenceType(self):
        return types.SimpleNamespace(isCall=lambda: self.kind == "call",
                                     isJump=lambda: self.kind == "jump")


class Program:
    def __init__(self, functions):
        self.functions = {f.entry.offset: f for f in functions}
        self.references = {}
        self.data, self.instructions = {}, {}
        self.created, self.removed = [], []
        self.fail_remove = set()

    def getImageBase(self):
        return Address(BASE)

    def getFunctionManager(self):
        return self

    def getReferenceManager(self):
        return self

    def getListing(self):
        return self

    def getFunctions(self, _forward):
        return list(self.functions.values())

    def getReferencesTo(self, address):
        return self.references.get(address.offset, [])

    def removeFunction(self, address):
        if address.offset in self.fail_remove:
            return False
        self.removed.append(address.offset)
        del self.functions[address.offset]
        return True

    def createFunction(self, name, namespace, entry, body, source):
        assert name is None and source == DEFAULT
        self.created.append((entry.offset, namespace))
        self.functions[entry.offset] = Function(entry.offset, body, namespace=namespace)

    def getFunctionsOverlapping(self, view):
        return Iter(f for _o, f in sorted(self.functions.items()) if f.body.overlaps(view))

    def getDefinedDataContaining(self, address):
        for (lo, hi) in self.data:
            if lo <= address.offset <= hi:
                return types.SimpleNamespace(getMaxAddress=lambda hi=hi: Address(hi))
        return None

    def getInstructionContaining(self, address):
        return self.instructions.get(address.offset)


def make_api(flow=None, thunk_target=None, fixup=None):
    """``flow``: the body each parent's flow reaches once its fragments are gone."""
    flow = flow or {}

    def apply_fixup(program, function, _monitor):
        if fixup is not None:
            return fixup(program, function)
        function.body = flow[function.entry.offset]
        return True

    return msf.GhidraApi(
        default_source=DEFAULT,
        copy_set=lambda body: Body(*body.spans),
        address_set=lambda lo, hi: Body((lo.offset, hi.offset)),
        flow_body=lambda _p, entry, _m: flow.get(entry.offset, Body((entry.offset, entry.offset))),
        thunk_target=lambda _p, _e: thunk_target,
        fixup=apply_fixup)


NOP_BYTES = lambda _p, _a, n: b"\xcc" * n  # noqa: E731
CODE_BYTES = lambda _p, _a, n: b"\x55" * n  # noqa: E731


def test_read_ranges_requires_identity_and_rejects_overlap(tmp_path):
    path = tmp_path / "r.csv"
    path.write_text("# exe_sha256={}\n# ADDRESS_COORDINATE=RVA\n0x2000|16\n0x1000|32\n".format(SHA),
                    encoding="utf-8")
    assert msf.read_ranges(str(path)) == (SHA, [(0x1000, 32), (0x2000, 16)])
    path.write_text("# ADDRESS_COORDINATE=RVA\n0x1000|32\n", encoding="utf-8")
    with pytest.raises(msf.RangeTableError):
        msf.read_ranges(str(path))
    path.write_text("# exe_sha256={}\n0x1000|32\n".format(SHA), encoding="utf-8")
    with pytest.raises(msf.RangeTableError):
        msf.read_ranges(str(path))
    path.write_text("# exe_sha256={}\n# ADDRESS_COORDINATE=RVA\n0x1000|32\n0x1010|4\n".format(SHA),
                    encoding="utf-8")
    with pytest.raises(msf.RangeTableError):
        msf.read_ranges(str(path))
    path.write_text("# exe_sha256={}\n# ADDRESS_COORDINATE=RVA\n0x1000|0\n".format(SHA), encoding="utf-8")
    with pytest.raises(msf.RangeTableError):
        msf.read_ranges(str(path))


def test_padding_and_uncovered_runs():
    assert msf.is_padding(b"\xcc\xcc\x90\x8b\xff\x8d\xa4\x24\x00\x00\x00\x00")
    assert not msf.is_padding(b"\xcc\x55")
    assert not msf.is_padding(b"") and not msf.is_padding(None)
    assert msf.uncovered_runs(0, 10, [(0, 2), (5, 6)]) == [(3, 4), (7, 9)]
    assert msf.uncovered_runs(0, 10, [(0, 20)]) == []
    assert msf.uncovered_runs(4, 10, [(0, 5), (12, 13)]) == [(6, 9)]


def parent_and_fragment(**fragment):
    parent = Function(BASE + 0x1000, Body((BASE + 0x1000, BASE + 0x1007)), name="Actor::Update",
                      source=USER)
    piece = Function(BASE + 0x1008, Body((BASE + 0x1008, BASE + 0x100F)), **fragment)
    return parent, piece


def planned(program, api=None):
    return msf.plan(program, [(0x1000, 0x10)], api or make_api())


@pytest.mark.parametrize("fragment,action,reason", [
    (dict(name="Unwind@00401008", source="ANALYSIS"), "kept", "funclet"),
    (dict(name="Catch_All@00401008", source="ANALYSIS"), "kept", "funclet"),
    (dict(thunk=True), "kept", "thunk"),
    (dict(name="Actor::Helper", source=USER), "kept", "named:USER_DEFINED"),
    (dict(name="Actor::Label"), "kept", "not-fun"),
    (dict(signature=USER), "refused", "user-signature"),
    (dict(thunks=[Address(0x500000)]), "refused", "thunks-target-it"),
])
def test_only_default_fun_fragments_are_mergeable(fragment, action, reason):
    parent, piece = parent_and_fragment(**fragment)
    groups, rows = planned(Program([parent, piece]))
    assert not groups and [(r.action, r.reason) for r in rows] == [(action, reason)]


def test_namespaced_default_name_is_mergeable():
    parent, piece = parent_and_fragment(name="GarbageCollector::FUN_00401008")
    groups, rows = planned(Program([parent, piece]))
    assert not rows and groups[0].fragments[0].rva == 0x1008


@pytest.mark.parametrize("origin,kind,reason", [
    (0x500000, "call", "called-from-outside"),
    (0x500000, "jump", "jumped-from-outside"),
    (0x500000, "data", "data-ref-from-outside"),
])
def test_references_from_outside_the_range_refuse(origin, kind, reason):
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])
    program.references[piece.entry.offset] = [Reference(BASE + 0x1002, "jump"),
                                              Reference(origin, kind)]
    groups, rows = planned(program)
    assert not groups and [r.reason for r in rows] == [reason]


def test_references_from_inside_the_range_are_fine():
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])
    program.references[piece.entry.offset] = [Reference(BASE + 0x1002, "call")]
    groups, rows = planned(program)
    assert len(groups) == 1 and not rows


def test_missing_or_thunk_parent_and_escaping_body_refuse():
    _parent, piece = parent_and_fragment()
    groups, rows = planned(Program([piece]))
    assert not groups and [r.reason for r in rows] == ["parent-missing"]
    parent, piece = parent_and_fragment()
    parent.thunk = True
    assert [r.reason for r in planned(Program([parent, piece]))[1]] == ["parent-thunk"]
    parent, piece = parent_and_fragment()
    piece.body = Body((BASE + 0x1008, BASE + 0x1020))
    assert [r.reason for r in planned(Program([parent, piece]))[1]] == ["body-outside-range"]


def test_entry_at_the_range_start_or_end_is_not_a_fragment():
    parent, _piece = parent_and_fragment()
    after = Function(BASE + 0x1010, Body((BASE + 0x1010, BASE + 0x1012)))
    groups, rows = planned(Program([parent, after]))
    assert not groups and not rows


def run_merge(program, group_api, read=NOP_BYTES):
    groups, rows = planned(program, group_api)
    msf.merge(program, groups, None, group_api, read, rows)
    return rows


def test_merge_removes_fragments_and_verifies_the_listed_range():
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])
    rows = run_merge(program, make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x100C))}))
    assert program.removed == [BASE + 0x1008] and not program.created
    assert parent.body.spans == [(BASE + 0x1000, BASE + 0x100C)]    # the rest is padding
    assert [(r.action, r.reason) for r in rows] == [("merged", "verified")]


def test_uncovered_code_rolls_back_only_that_parent():
    parent, piece = parent_and_fragment()
    other = Function(BASE + 0x2000, Body((BASE + 0x2000, BASE + 0x2003)), name="B::Run", source=USER)
    second = Function(BASE + 0x2004, Body((BASE + 0x2004, BASE + 0x2007)), namespace="B")
    program = Program([parent, piece, other, second])
    api = make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x100F)),
                    BASE + 0x2000: Body((BASE + 0x2000, BASE + 0x2005))})
    groups, rows = msf.plan(program, [(0x1000, 0x10), (0x2000, 8)], api)
    msf.merge(program, groups, None, api, CODE_BYTES, rows)
    by_parent = {r.parent: r for r in rows}
    assert by_parent[0x1000].action == "merged"
    assert by_parent[0x2000].action == "rolled-back"
    assert by_parent[0x2000].reason == "uncovered@0x2006"
    # undone: body restored, fragment back as a default function in its namespace
    assert other.body.spans == [(BASE + 0x2000, BASE + 0x2003)]
    assert program.created == [(BASE + 0x2004, "B")]
    assert program.functions[BASE + 0x2004].body.spans == [(BASE + 0x2004, BASE + 0x2007)]


def test_call_without_fallthrough_is_named_in_the_reason():
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])
    program.instructions[BASE + 0x1007] = types.SimpleNamespace(
        getFlowType=lambda: types.SimpleNamespace(isCall=lambda: True), getFallThrough=lambda: None,
        getFlows=lambda: [Address(BASE + 0x5000)])
    rows = run_merge(program, make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x1007))}), CODE_BYTES)
    assert rows[0].action == "rolled-back"
    assert rows[0].reason == "call-without-fallthrough@0x1008:0x5000"
    assert msf.summary(rows) == {("rolled-back", "call-without-fallthrough"): 1}
    assert program.created == [(BASE + 0x1008, "global")]
    # an indirect call names no callee
    program = Program(list(parent_and_fragment()))
    program.instructions[BASE + 0x1007] = types.SimpleNamespace(
        getFlowType=lambda: types.SimpleNamespace(isCall=lambda: True), getFallThrough=lambda: None,
        getFlows=lambda: None)
    rows = run_merge(program, make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x1007))}), CODE_BYTES)
    assert rows[0].reason == "call-without-fallthrough@0x1008:indirect"


def test_a_fragment_whose_entry_is_now_defined_data_is_refused():
    # Ghidra cannot re-create a function on defined data, so its merge could
    # not be undone: refuse it up front instead of failing the whole run.
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])
    program.data[(BASE + 0x1008, BASE + 0x100B)] = True
    groups, rows = planned(program)
    assert not groups and [(r.action, r.reason) for r in rows] == [("refused", "entry-on-data")]


def test_defined_data_in_the_range_counts_as_covered():
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])
    program.data[(BASE + 0x100D, BASE + 0x100F)] = True
    rows = run_merge(program, make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x100C))}), CODE_BYTES)
    assert rows[0].action == "merged"


def test_filler_before_a_jump_table_counts_as_covered():
    # MSVC aligns an inline jump table with filler after the last instruction:
    # the uncovered run is neither all padding nor all data.
    table = (BASE + 0x100C, BASE + 0x100F)

    def bytes_with(first):
        return lambda _p, a, n: bytes(first if a.offset + i < table[0] else 0x55 for i in range(n))

    for first, action in ((0xCC, "merged"), (0x55, "rolled-back")):
        parent, piece = parent_and_fragment()
        program = Program([parent, piece])
        program.data[table] = True
        rows = run_merge(program, make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x1009))}),
                         bytes_with(first))
        assert rows[0].action == action
    assert rows[0].reason == "uncovered@0x100A"


def test_kept_functions_inside_the_range_do_not_fail_verification():
    parent = Function(BASE + 0x1000, Body((BASE + 0x1000, BASE + 0x1003)), name="A::B", source=USER)
    false_split = Function(BASE + 0x1004, Body((BASE + 0x1004, BASE + 0x1007)))
    named = Function(BASE + 0x1008, Body((BASE + 0x1008, BASE + 0x100F)), name="A::C", source=USER)
    program = Program([parent, false_split, named])
    rows = run_merge(program, make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x1007))}), CODE_BYTES)
    assert {(r.fragment, r.action) for r in rows} == {(0x1004, "merged"), (0x1008, "kept")}
    assert BASE + 0x1008 in program.functions


def test_flow_into_another_function_undoes_without_a_rebuild():
    parent, piece = parent_and_fragment()
    outside = Function(BASE + 0x3000, Body((BASE + 0x3000, BASE + 0x300F)), name="X::Y", source=USER)
    program = Program([parent, piece, outside])
    calls = []
    api = make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x100F), (BASE + 0x3004, BASE + 0x3005))},
                   fixup=lambda _p, f: calls.append(f))
    rows = run_merge(program, api)
    assert rows[0].action == "rolled-back" and rows[0].reason == "flow-overlaps-function@0x3000"
    assert not calls and outside.body.spans == [(BASE + 0x3000, BASE + 0x300F)]
    assert BASE + 0x1008 in program.functions


def test_parent_that_would_become_a_thunk_is_undone_before_the_rebuild():
    parent, piece = parent_and_fragment()
    parent.source, parent.signature = DEFAULT, DEFAULT
    program = Program([parent, piece])
    calls = []
    api = make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x100F))},
                   thunk_target=Address(0x500000), fixup=lambda _p, f: calls.append(f))
    rows = run_merge(program, api)
    assert rows[0].reason == "parent-would-become-thunk" and not calls
    assert BASE + 0x1008 in program.functions


def test_a_failed_removal_restores_only_what_was_removed():
    parent = Function(BASE + 0x1000, Body((BASE + 0x1000, BASE + 0x1003)), name="A::B", source=USER)
    one = Function(BASE + 0x1004, Body((BASE + 0x1004, BASE + 0x1007)))
    two = Function(BASE + 0x1008, Body((BASE + 0x1008, BASE + 0x100F)))
    program = Program([parent, one, two])
    program.fail_remove = {BASE + 0x1008}
    rows = run_merge(program, make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x100F))}))
    assert all(r.action == "rolled-back" and r.reason.startswith("error:") for r in rows)
    assert [c[0] for c in program.created] == [BASE + 0x1004]


def test_becoming_a_thunk_anyway_aborts_the_whole_run():
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])

    def turn_into_thunk(_program, function):
        function.thunk = True

    with pytest.raises(msf.MergeAbort):
        run_merge(program, make_api(fixup=turn_into_thunk))


def test_time_limit_stops_between_parents_keeping_the_rows_so_far():
    parent, piece = parent_and_fragment()
    program = Program([parent, piece])
    api = make_api({BASE + 0x1000: Body((BASE + 0x1000, BASE + 0x100F))})
    groups, rows = planned(program, api)
    ticks = iter([0, 120])
    expired = Deadline(1, clock=lambda: next(ticks))
    with pytest.raises(StopRun):
        msf.merge(program, groups, None, api, NOP_BYTES, rows, expired)
    assert not program.removed


def test_evidence_logs_each_fragment(tmp_path):
    path = tmp_path / "sub" / "e.csv"
    msf.write_evidence(path, "dry-run", [msf.Row(0x2000, 0x2008, "merged", "verified", "A::B", "FUN_x"),
                                         msf.Row(0x1000, 0x1008, "kept", "thunk", "C::D", "thunk_y")])
    assert path.read_bytes().splitlines() == [
        b"mode,parent,fragment,action,reason,parent_name,fragment_name",
        b"dry-run,0x00001000,0x00001008,kept,thunk,C::D,thunk_y",
        b"dry-run,0x00002000,0x00002008,merged,verified,A::B,FUN_x"]
    assert b"\r" not in path.read_bytes()


def test_summary_strips_addresses():
    rows = [msf.Row(1, 2, "rolled-back", "uncovered@0x10", "", ""),
            msf.Row(3, 4, "rolled-back", "uncovered@0x20", "", "")]
    assert msf.summary(rows) == {("rolled-back", "uncovered"): 2}
