import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import merge_split_functions as msf  # noqa: E402
import recover_switch_tables as rst  # noqa: E402
from type_member_this import Deadline, StopRun  # noqa: E402

BASE = 0x400000
DEFAULT, USER = "DEFAULT", "USER_DEFINED"
PROGRAM_PATH = "/FalloutNV/FalloutNV_1_4_0_525.exe"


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

    def contains(self, offset):
        return any(lo <= offset <= hi for lo, hi in self.spans)


class Iter:
    def __init__(self, items):
        self.items = list(items)

    def hasNext(self):
        return bool(self.items)

    def next(self):
        return self.items.pop(0)


class Flow:
    def __init__(self, kind):
        self.kind = kind

    def isJump(self):
        return self.kind in ("jump", "cond", "computed")

    def isComputed(self):
        return self.kind == "computed"

    def isConditional(self):
        return self.kind == "cond"

    def isCall(self):
        return self.kind == "call"

    def isTerminal(self):
        return self.kind == "ret"


class Reference:
    def __init__(self, to, kind):
        self.to, self.kind = to, kind

    def getToAddress(self):
        return Address(self.to)

    def getReferenceType(self):
        return types.SimpleNamespace(isComputed=lambda: self.kind == "computed")


class Instruction:
    def __init__(self, offset, size=4, kind="fall", refs=()):
        self.offset, self.size, self.kind, self.refs = offset, size, kind, list(refs)

    def getMinAddress(self):
        return Address(self.offset)

    def getFlowType(self):
        return Flow(self.kind)

    def getReferencesFrom(self):
        return list(self.refs)

    def falls(self):
        return self.kind in ("fall", "cond", "call")

    def getFallThrough(self):
        return Address(self.offset + self.size) if self.falls() else None

    def getFlows(self):
        return [Address(r.to) for r in self.refs]


class Function:
    def __init__(self, entry, body, name=None, source=DEFAULT, thunk=False):
        self.entry, self.body = Address(entry), body
        self.name = name or "FUN_{:08x}".format(entry)
        self.source, self.thunk = source, thunk

    def getEntryPoint(self):
        return self.entry

    def getBody(self):
        return self.body

    def getName(self, _qualified=False):
        return self.name

    def getSymbol(self):
        return types.SimpleNamespace(getSource=lambda: self.source)

    def isThunk(self):
        return self.thunk


class Data:
    def __init__(self, lo, hi, undefined=False):
        self.lo, self.hi, self.undefined = lo, hi, undefined

    def getMinAddress(self):
        return Address(self.lo)

    def getMaxAddress(self):
        return Address(self.hi)


class Program:
    def __init__(self, functions, instructions, padding=()):
        self.functions = {f.entry.offset: f for f in functions}
        self.instructions = {i.offset: i for i in instructions}
        self.padding = set(padding)
        self.data = []
        self.decompiled = []

    def getImageBase(self):
        return Address(BASE)

    def getListing(self):
        return self

    def getFunctionManager(self):
        return self

    def getInstructions(self, view, _forward):
        return Iter(i for o, i in sorted(self.instructions.items())
                    if any(lo.offset <= o <= hi.offset for lo, hi in view))

    def getInstructionAt(self, address):
        return self.instructions.get(address.offset)

    def getInstructionContaining(self, address):
        return next((i for i in self.instructions.values()
                     if i.offset <= address.offset < i.offset + i.size), None)

    def getDefinedDataContaining(self, address):
        return next((d for d in self.data if d.lo <= address.offset <= d.hi), None)

    def getFunctionAt(self, address):
        return self.functions.get(address.offset)

    def getFunctionContaining(self, address):
        return next((f for f in self.functions.values() if f.body.contains(address.offset)), None)

    def getFunctionsOverlapping(self, view):
        return Iter(f for _o, f in sorted(self.functions.items())
                    if any(lo.offset <= hi_b and lo_b <= hi.offset
                           for lo, hi in view for lo_b, hi_b in f.body.spans))


def follow(program, entry, through_functions=True):
    """FollowFlow: fall-throughs plus jump and computed-jump references."""
    seen, stack = set(), [entry]
    while stack:
        at = stack.pop()
        if at in seen or at not in program.instructions:
            continue
        if not through_functions and at != entry and at in program.functions:
            continue
        seen.add(at)
        instruction = program.instructions[at]
        if instruction.falls():
            stack.append(at + instruction.size)
        stack.extend(r.to for r in instruction.refs if r.kind in ("jump", "computed"))
    return Body(*[(a, a + program.instructions[a].size - 1) for a in seen])


class Table:
    def __init__(self, switch, cases, loads=()):
        self.switch, self.cases, self.loads = switch, cases, loads

    def getSwitchAddress(self):
        return Address(self.switch)

    def getCases(self):
        return [Address(c) for c in self.cases]

    def getLoadTables(self):
        return [types.SimpleNamespace(getAddress=lambda a=a: Address(a), getSize=lambda s=s: s,
                                      getNum=lambda n=n: n) for a, s, n in self.loads]


class Results:
    def __init__(self, function, tables):
        self.function, self.tables = function, tables

    def decompileCompleted(self):
        return self.tables is not None

    def getErrorMessage(self):
        return "Decompiler process died"

    def getHighFunction(self):
        return types.SimpleNamespace(getJumpTables=lambda: list(self.tables))


class SwitchCmd:
    """DecompilerSwitchAnalysisCmd: case references, table data, owner re-flow."""

    def __init__(self, results):
        self.results = results

    def hasAllReferences(self, _monitor, table, instruction, _holder):
        have = {r.to for r in instruction.refs if r.kind == "computed"}
        return set(table.cases) <= have

    def applyTo(self, program, _monitor):
        owner = self.results.function
        for table in self.results.tables:
            instruction = program.instructions.get(table.switch)
            holder = program.getFunctionContaining(Address(table.switch))
            if instruction is None or (holder is not None and holder is not owner):
                continue
            instruction.refs = [Reference(c, "computed") for c in table.cases]
            program.data.extend(Data(a, a + s * n - 1) for a, s, n in table.loads)
        if owner.entry.offset in program.functions:
            owner.body = follow(program, owner.entry.offset, through_functions=False)

    def getStatusMsg(self):
        return None


def make_api(program, tables):
    """``tables``: owner entry -> jump tables its decompilation reports (None: it fails)."""

    def decompile(_decompiler, function, _monitor):
        program.decompiled.append(function.entry.offset)
        return Results(function, tables.get(function.entry.offset, []))

    def undefined_function(prog, address, _monitor):
        if prog.getInstructionContaining(address) is None:
            return None
        return Function(address.offset, Body((address.offset, address.offset)), name="undefined")

    return rst.GhidraApi(
        default_source=DEFAULT,
        span_set=lambda pairs: list(pairs),
        reach=lambda prog, entry, _m: follow(prog, entry.offset),
        open_decompiler=lambda _p: object(),
        decompile=decompile,
        switch_cmd=SwitchCmd,
        undefined_function=undefined_function,
        is_undefined=lambda data: data.undefined)


def read(program, address, count):
    return bytes(0xCC if o in program.padding else 0x55
                 for o in range(address.offset, address.offset + count))


# A listed function 0x1000..0x103F: a computed jump at 0x1005 whose table at
# 0x1030 sends cases 0 and 1 to 0x100C and 0x1014; Ghidra never resolved it, so
# flow ends at the jump.  Function start search split both cases off as FUN_.
def switch_program():
    parent = Function(BASE + 0x1000, Body((BASE + 0x1000, BASE + 0x100B)), name="Actor::Update",
                      source=USER)
    cases = [Function(BASE + 0x100C, Body((BASE + 0x100C, BASE + 0x1010))),
             Function(BASE + 0x1014, Body((BASE + 0x1014, BASE + 0x1018)))]
    instructions = [Instruction(BASE + 0x1000, 5),
                    Instruction(BASE + 0x1005, 7, "computed", [Reference(BASE + 0x1030, "read")]),
                    Instruction(BASE + 0x100C, 4), Instruction(BASE + 0x1010, 1, "ret"),
                    Instruction(BASE + 0x1014, 4), Instruction(BASE + 0x1018, 1, "ret")]
    padding = list(range(BASE + 0x1011, BASE + 0x1014)) + list(range(BASE + 0x1019, BASE + 0x1030)) \
        + list(range(BASE + 0x1038, BASE + 0x1040))
    return Program([parent] + cases, instructions, padding)


SWITCH = Table(BASE + 0x1005, [BASE + 0x100C, BASE + 0x1014], [(BASE + 0x1030, 4, 2)])
RANGES = [(0x1000, 0x40)]


def recover(program, tables, ranges=RANGES, done=None):
    api = make_api(program, tables)
    jumps = rst.computed_jumps(program, ranges, api)
    targets = [rst.Target(start, size, "uncovered") for start, size in ranges]
    rows = []
    rst.run(program, targets, jumps, None, api, object(), read, rows)
    return rows


def test_merge_evidence_names_the_rolled_back_parents(tmp_path):
    path = tmp_path / "FalloutNV_FalloutNV_1_4_0_525.exe.20261109T090047Z.csv"
    path.write_text(
        "mode,parent,fragment,action,reason,parent_name,fragment_name\n"
        "apply,0x00001000,0x00001008,rolled-back,uncovered@0x1004,A::B,FUN_1\n"
        "apply,0x00001000,0x00001010,rolled-back,uncovered@0x1004,A::B,FUN_2\n"
        "apply,0x00002000,0x00002008,rolled-back,call-without-fallthrough@0x2004:0x5000,C,FUN_3\n"
        "apply,0x00003000,0x00003008,merged,verified,D,FUN_4\n", encoding="utf-8")
    assert rst.read_merge_evidence(path, PROGRAM_PATH) == {0x1000: "uncovered@0x1004"}
    assert set(rst.read_merge_evidence(path, PROGRAM_PATH, None)) == {0x1000, 0x2000}
    with pytest.raises(rst.EvidenceError):
        rst.read_merge_evidence(path, "/Fallout4/Fallout4_1_11_240.exe")
    bad = tmp_path / "FalloutNV_FalloutNV_1_4_0_525.exe.x.csv"
    bad.write_text("mode,parent\napply,0x1\n", encoding="utf-8")
    with pytest.raises(rst.EvidenceError):
        rst.read_merge_evidence(bad, PROGRAM_PATH)


def test_evidence_targets_need_a_listed_range():
    targets, unlisted = rst.evidence_targets({0x1000: "uncovered@0x1004", 0x5000: "uncovered@1"},
                                             RANGES)
    assert targets == [rst.Target(0x1000, 0x40, "uncovered@0x1004")] and unlisted == [0x5000]


def test_computed_jumps_are_found_per_listed_range_and_resolved_by_references():
    program = switch_program()
    jumps = rst.computed_jumps(program, RANGES, make_api(program, {}))
    assert [j.offset for j in jumps[0x1000]] == [BASE + 0x1005]
    assert not rst.resolved(jumps[0x1000][0])          # a READ of the table is not a flow
    jumps[0x1000][0].refs.append(Reference(BASE + 0x100C, "computed"))
    assert rst.resolved(jumps[0x1000][0])


def test_a_gap_after_a_computed_jump_names_the_jump():
    program = switch_program()
    reached, gap, kind = rst.measure(program, 0x1000, 0x40, make_api(program, {}), read, None)
    assert (reached, gap, kind) == (12, "uncovered@0x100C", "computed-jump")


def test_switch_recovery_reaches_the_cases_and_covers_the_range():
    program = switch_program()
    row, = recover(program, {BASE + 0x1000: [SWITCH]})
    assert row.decision == "covered" and row.owners == "parent"
    assert (row.jumps, row.unresolved, row.resolved, row.cases) == (1, 1, 1, 2)
    assert (row.reach_before, row.reach_after) == (12, 12 + 5 + 5)
    assert (row.gap_before, row.before_gap, row.gap_after) == ("uncovered@0x100C", "computed-jump", "")
    assert program.decompiled == [BASE + 0x1000] and row.outside == 0
    # the table became data: the merge counts it as covered
    assert program.getDefinedDataContaining(Address(BASE + 0x1034)) is not None


def test_a_case_left_unreached_is_partial():
    program = switch_program()
    program.instructions[BASE + 0x1020] = Instruction(BASE + 0x1020, 4)    # code no table reaches
    program.padding -= set(range(BASE + 0x1020, BASE + 0x1024))
    row, = recover(program, {BASE + 0x1000: [SWITCH]})
    assert row.decision == "partial" and row.resolved == 1
    # the run's start: dead filler after the case's return
    assert (row.gap_after, row.after_gap) == ("uncovered@0x1019", "return/no-code")


@pytest.mark.parametrize("change,reason", [
    (lambda p, t: setattr(t, "cases", [BASE + 0x100C, BASE + 0x2000]), "case-outside-range"),
    (lambda p, t: setattr(t, "cases", [BASE + 0x100C, BASE + 0x100E]), "case-offcut"),
    (lambda p, t: p.data.append(Data(BASE + 0x1014, BASE + 0x1017)), "case-on-data"),
    (lambda p, t: p.instructions.__setitem__(BASE + 0x1034, Instruction(BASE + 0x1034, 2)),
     "table-over-code"),
    (lambda p, t: p.data.append(Data(BASE + 0x102C, BASE + 0x1033)), "table-over-data"),
])
def test_an_unsafe_table_refuses_the_whole_function(change, reason):
    program = switch_program()
    table = Table(SWITCH.switch, list(SWITCH.cases), SWITCH.loads)
    change(program, table)
    row, = recover(program, {BASE + 0x1000: [table, SWITCH]})
    assert row.decision == reason and row.resolved == 0 and row.detail.startswith(reason)
    assert [r.kind for r in program.instructions[BASE + 0x1005].refs] == ["read"]


def test_undefined_data_on_a_case_or_at_a_table_entry_is_fine():
    program = switch_program()
    program.data.append(Data(BASE + 0x1014, BASE + 0x1017, undefined=True))
    program.data.append(Data(BASE + 0x1030, BASE + 0x1033, undefined=True))
    row, = recover(program, {BASE + 0x1000: [SWITCH]})
    assert row.resolved == 1


def test_a_jump_inside_a_fragment_is_recovered_through_that_fragment():
    program = switch_program()
    # the dispatcher sits in a FUN_ fragment that starts inside the listed range
    program.functions[BASE + 0x1000].body = Body((BASE + 0x1000, BASE + 0x1004))
    program.functions[BASE + 0x1005] = Function(BASE + 0x1005, Body((BASE + 0x1005, BASE + 0x100B)))
    table = Table(SWITCH.switch, SWITCH.cases, SWITCH.loads)
    row, = recover(program, {BASE + 0x1005: [table]})
    assert row.owners == "inside" and row.resolved == 1 and program.decompiled == [BASE + 0x1005]


def test_owners_outside_the_range_thunks_and_missing_owners_are_refused():
    program = switch_program()
    program.functions[BASE + 0x0F00] = Function(BASE + 0x0F00, Body((BASE + 0x0F00, BASE + 0x100B)))
    del program.functions[BASE + 0x1000]
    program.functions[BASE + 0x1000] = Function(BASE + 0x1000, Body((BASE + 0x1000, BASE + 0x1000)),
                                                source=USER)
    row, = recover(program, {})
    assert row.decision == "owner-outside-range" and not program.decompiled
    program = switch_program()
    program.functions[BASE + 0x1000].thunk = True
    assert recover(program, {})[0].decision == "parent-thunk"


def test_a_jump_no_function_holds_is_decompiled_as_an_undefined_function():
    program = switch_program()
    program.functions[BASE + 0x1000].body = Body((BASE + 0x1000, BASE + 0x1004))
    row, = recover(program, {BASE + 0x1005: [Table(SWITCH.switch, SWITCH.cases, SWITCH.loads)]})
    assert row.owners == "undefined" and row.resolved == 1 and row.outside == 0


def test_no_computed_jump_or_one_already_resolved_is_reported_with_its_gap():
    program = switch_program()
    program.instructions[BASE + 0x1005].kind = "ret"
    row, = recover(program, {})
    assert (row.decision, row.before_gap, row.jumps) == ("no-computed-jump", "return", 0)
    program = switch_program()
    program.instructions[BASE + 0x1005].refs = [Reference(BASE + 0x100C, "computed")]
    row, = recover(program, {})
    assert row.decision == "resolved-already" and not program.decompiled


def test_decompile_failure_and_no_table_are_reported():
    program = switch_program()
    row, = recover(program, {BASE + 0x1000: None})
    assert row.decision == "decompile-failed" and "process died" in row.detail
    program = switch_program()
    assert recover(program, {BASE + 0x1000: []})[0].decision == "no-table"


def test_a_function_is_decompiled_once_across_parents():
    program = switch_program()
    api = make_api(program, {BASE + 0x1000: [SWITCH]})
    jumps = rst.computed_jumps(program, RANGES, api)
    rows, done = [], set()
    target = rst.Target(0x1000, 0x40, "uncovered")
    for _ in range(2):
        rows.append(rst.recover_parent(program, target, jumps[0x1000], None, api, object(), read,
                                       done))
    assert program.decompiled == [BASE + 0x1000]
    assert rows[1].decision == "resolved-already"


def test_a_call_whose_fallthrough_was_never_disassembled_is_told_apart():
    program = switch_program()
    program.instructions[BASE + 0x1005] = Instruction(BASE + 0x1005, 5, "call")
    _reached, gap, kind = rst.measure(program, 0x1000, 0x40, make_api(program, {}), read, None)
    assert (gap, kind) == ("uncovered@0x100A", "call/no-code")


def test_the_parents_own_body_is_not_coverage_but_a_kept_function_is():
    program = switch_program()
    program.functions[BASE + 0x1000].body = Body((BASE + 0x1000, BASE + 0x103F))   # stale
    api = make_api(program, {})
    assert rst.measure(program, 0x1000, 0x40, api, read, None)[1] == "uncovered@0x100C"
    program.functions[BASE + 0x100C].source = USER                      # a named fragment
    program.functions[BASE + 0x1014].thunk = True
    assert rst.measure(program, 0x1000, 0x40, api, read, None)[1] == "uncovered@0x1019"
    program.data.append(Data(BASE + 0x1030, BASE + 0x1037))             # the table, typed
    assert rst.measure(program, 0x1000, 0x40, api, read, None)[1] is None


def test_growth_outside_the_listed_range_is_counted():
    program = switch_program()
    del program.functions[BASE + 0x1014]          # re-flow stops at fragments, so no fragment here
    program.instructions[BASE + 0x1018].kind = "jump"
    program.instructions[BASE + 0x1018].size = 2
    program.instructions[BASE + 0x1018].refs = [Reference(BASE + 0x2000, "jump")]
    program.instructions[BASE + 0x2000] = Instruction(BASE + 0x2000, 3, "ret")
    program.padding -= {BASE + 0x1019}
    row, = recover(program, {BASE + 0x1000: [SWITCH]})
    assert row.outside == 3 and row.decision == "covered"


def test_ranges_mode_targets_ranges_with_an_unresolved_jump_and_a_gap():
    program = switch_program()
    other = Function(BASE + 0x2000, Body((BASE + 0x2000, BASE + 0x2004)), name="B::C", source=USER)
    program.functions[other.entry.offset] = other
    program.instructions[BASE + 0x2000] = Instruction(BASE + 0x2000, 5, "ret")
    ranges = RANGES + [(0x2000, 5)]
    api = make_api(program, {})
    jumps = rst.computed_jumps(program, ranges, api)
    targets = rst.gap_targets(program, ranges, jumps, ("uncovered",), None, api, read)
    assert targets == [rst.Target(0x1000, 0x40, "uncovered@0x100C")]
    assert rst.gap_targets(program, ranges, jumps, ("call-without-fallthrough",), None, api,
                           read) == []
    assert len(rst.gap_targets(program, ranges, jumps, None, None, api, read)) == 1


def test_a_sample_spreads_over_the_targets():
    assert rst.sample(list(range(10)), 3) == [0, 3, 6]
    assert rst.sample(list(range(3)), 5) == [0, 1, 2] and rst.sample([1, 2], 0) == [1, 2]


def test_time_limit_stops_between_parents_keeping_the_rows_so_far():
    program = switch_program()
    api = make_api(program, {BASE + 0x1000: [SWITCH]})
    jumps = rst.computed_jumps(program, RANGES, api)
    targets = [rst.Target(0x1000, 0x40, "uncovered")] * 2
    ticks = iter([0, 0, 120])
    rows = []
    with pytest.raises(StopRun):
        rst.run(program, targets, jumps, None, api, object(), read, rows,
                Deadline(1, clock=lambda: next(ticks)))
    assert len(rows) == 1


def test_gap_problem_takes_spans_directly():
    program = switch_program()
    assert msf.gap_problem(program, 0x1000, 0x40, [(0x1000, 0x100B)], read) == "uncovered@0x100C"
    program.data.append(Data(BASE + 0x1030, BASE + 0x1037))
    assert msf.gap_problem(program, 0x1000, 0x40, [(0x1000, 0x1018)], read) is None


def test_evidence_and_summary(tmp_path):
    rows = [rst.Row(0x2000, "B::C", "no-table", 1, 1, gap_before="uncovered@0x2004",
                    before_gap="computed-jump"),
            rst.Row(0x1000, "A::B", "covered", 1, 1, 1, 2, "parent", 12, 22, "uncovered@0x100C",
                    "computed-jump", "", "", 0, "")]
    path = tmp_path / "sub" / "e.csv"
    rst.write_evidence(path, "dry-run", rows)
    lines = path.read_bytes().splitlines()
    assert lines[0] == (b"mode,parent,parent_name,decision,computed_jumps,unresolved,resolved,"
                        b"cases_added,owners,reach_before,reach_after,gap_before,before_gap,"
                        b"gap_after,after_gap,outside_growth,detail")
    assert lines[1] == (b"dry-run,0x00001000,A::B,covered,1,1,1,2,parent,12,22,uncovered@0x100C,"
                        b"computed-jump,,,0,")
    assert b"\r" not in path.read_bytes()
    decisions, before, totals = rst.summary(rows)
    assert decisions == {"covered": 1, "no-table": 1} and before == {"computed-jump": 2}
    assert totals["parents with new jump-table references"] == 1
    assert totals["newly reachable bytes"] == 10 and totals["parents now covered"] == 1
