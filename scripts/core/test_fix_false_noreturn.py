import collections
import os
import sys
import types

sys.path.insert(0, os.path.dirname(__file__))

import fix_false_noreturn as fnr  # noqa: E402

BASE = 0x400000
CALL_RETURN, NO_OVERRIDE = "CALL_RETURN", "NONE"
USER, DEFAULT = "USER_DEFINED", "DEFAULT"


class Address:
    def __init__(self, offset):
        self.offset = offset

    def getOffset(self):
        return self.offset

    def __eq__(self, other):
        return isinstance(other, Address) and other.offset == self.offset

    def __hash__(self):
        return hash(self.offset)


class Iter:
    def __init__(self, items):
        self.items = list(items)

    def hasNext(self):
        return bool(self.items)

    def next(self):
        return self.items.pop(0)


def flow(kind):
    return types.SimpleNamespace(isTerminal=lambda: kind in ("ret", "call-terminator", "jump-terminator"),
                                 isCall=lambda: kind.startswith("call"),
                                 isJump=lambda: kind.startswith("jump"))


class Instruction:
    def __init__(self, offset, kind="fall", size=5, override=None, fallthrough_override=False,
                 targets=()):
        self.offset, self.kind, self.size = offset, kind, size
        self.override, self.fallthrough_override = override, fallthrough_override
        self.targets = list(targets)

    def getReferencesFrom(self):
        return [types.SimpleNamespace(getToAddress=lambda t=t: Address(t),
                                      getReferenceType=lambda: types.SimpleNamespace(
                                          isCall=lambda: True)) for t in self.targets]

    def getMinAddress(self):
        return Address(self.offset)

    def getMaxAddress(self):
        return Address(self.offset + self.size - 1)

    def getFlowType(self):
        return flow(self.kind)

    def getFlowOverride(self):
        return self.override

    def setFlowOverride(self, value):
        self.override = value

    def isFallThroughOverridden(self):
        return self.fallthrough_override

    def getFallThrough(self):
        terminal = self.kind == "ret" or self.kind.endswith("terminator")
        return None if terminal or self.fallthrough_override or self.override == CALL_RETURN else \
            Address(self.offset + self.size)

    def clearFallThroughOverride(self):
        self.fallthrough_override = False


class Function:
    def __init__(self, entry, end, no_return=False, signature=DEFAULT, thunk=False,
                 external=False, thunks=None, name=None, thunked=None, chained_thunks=None):
        self.entry, self.end = Address(entry), end
        self.no_return, self.signature = no_return, signature
        self.thunk, self.external, self.thunks = thunk, external, thunks
        self.chained_thunks = chained_thunks or []     # thunks of the thunks
        self.name = name or "FUN_{:08x}".format(entry)
        self.thunked = thunked
        self.reflowed = 0

    def getThunkedFunction(self, _recursive):
        return self.thunked

    def getEntryPoint(self):
        return self.entry

    def getBody(self):
        return (self.entry.offset, self.end)

    def hasNoReturn(self):
        return self.no_return

    def setNoReturn(self, value):
        self.no_return = value

    def isExternal(self):
        return self.external

    def isThunk(self):
        return self.thunk

    def getSignatureSource(self):
        return self.signature

    def getFunctionThunkAddresses(self, recursive=False):
        # Like Ghidra: without recursive=True only the direct thunks.
        if not recursive or self.thunks is None:
            return self.thunks
        return list(self.thunks) + list(self.chained_thunks)

    def getName(self, _qualified=False):
        return self.name


class Reference:
    def __init__(self, origin, kind="call"):
        self.origin, self.kind = origin, kind

    def getFromAddress(self):
        return Address(self.origin)

    def getReferenceType(self):
        return types.SimpleNamespace(isCall=lambda: self.kind == "call")


class Program:
    def __init__(self, functions, instructions):
        self.functions = {f.entry.offset: f for f in functions}
        self.instructions = {i.offset: i for i in instructions}
        self.references = collections.defaultdict(list)
        self.data, self.disassembled = [], []

    def getImageBase(self):
        return Address(BASE)

    def getListing(self):
        return self

    def getFunctionManager(self):
        return self

    def getReferenceManager(self):
        return self

    def getFunctions(self, _forward):
        return list(self.functions.values())

    def getInstructions(self, body, _forward=None):
        if isinstance(body, bool):                         # the whole program
            return Iter(i for _o, i in sorted(self.instructions.items()))
        lo, hi = body
        return Iter(i for o, i in sorted(self.instructions.items()) if lo <= o <= hi)

    def getDefinedDataContaining(self, address):
        return next((True for lo, hi in self.data if lo <= address.offset <= hi), None)

    def getInstructionContaining(self, address):
        return next((i for i in self.instructions.values()
                     if i.offset <= address.offset < i.offset + i.size), None)

    def getInstructionAt(self, address):
        return self.instructions.get(address.offset)

    def getFunctionAt(self, address):
        return self.functions.get(address.offset)

    def getReferencesTo(self, address):
        return self.references.get(address.offset, [])

    def getFunctionContaining(self, address):
        for function in self.functions.values():
            if function.entry.offset <= address.offset <= function.end:
                return function
        return None

    def getFunctionsOverlapping(self, view):
        lo, hi = view
        return Iter(f for f in self.functions.values() if f.entry.offset <= hi and lo <= f.end)

    def call(self, origin, target, **instruction):
        self.instructions[origin] = Instruction(origin, "call", **instruction)
        self.references[target].append(Reference(origin))


def make_api(flows=None):
    """``flows``: the body each caller's flow reaches once its calls fall through."""
    flows = flows or {}

    def fixup(_program, function, _monitor):
        function.end = flows[function.entry.offset][1]
        function.reflowed += 1

    def disassemble(program, address, _monitor):
        program.instructions[address.offset] = Instruction(address.offset)
        program.disassembled.append(address.offset)

    return fnr.GhidraApi(call_return=CALL_RETURN, no_override=NO_OVERRIDE, user_defined=USER,
                         flow_body=lambda _p, entry, _m: flows.get(entry.offset,
                                                                    (entry.offset, entry.offset)),
                         fixup=fixup, disassemble=disassemble)


# A listed caller 0x1000..0x1040 that calls the allocator at 0x1010; Ghidra cut
# the caller at the call (its body ends at 0x1014) because it took the
# allocator for non-returning, though the allocator's body ends in RET.
def allocator_program(**allocator):
    caller = Function(BASE + 0x1000, BASE + 0x1014, name="Actor::Update")
    allocator = Function(BASE + 0x5000, BASE + 0x5010, no_return=True, **allocator)
    program = Program([caller, allocator], [Instruction(BASE + 0x5000),
                                            Instruction(BASE + 0x500F, "ret", size=1)])
    program.call(BASE + 0x1010, BASE + 0x5000, override=CALL_RETURN)
    return program, caller, allocator


INDEX = fnr.RangeIndex([(0x1000, 0x40)])


KNOWN = frozenset({"exit", "ExitProcess", "CxxThrowException", "CxxThrowException@8"})


def run(program, api=None):
    rows, counts = [], collections.Counter()
    fixed = fnr.run(program, INDEX, None, api or make_api(), rows, counts, known=KNOWN)
    return fixed, rows, counts


def test_range_index_knows_where_a_listed_function_continues():
    index = fnr.RangeIndex([(0x2000, 0x10), (0x1000, 0x40)])
    assert index.holding(0x1000) == (0x1000, 0x40) and index.holding(0x103F) == (0x1000, 0x40)
    assert index.holding(0x1040) is None and index.holding(0xFFF) is None
    assert index.continues(0x1010, 0x1015)
    assert not index.continues(0x1038, 0x1040)        # the call is the listed function's last
    assert not index.continues(0x3000, 0x3005)


def test_plain_return_is_terminal_flow_without_call_or_jump():
    assert fnr.is_plain_return(flow("ret"))
    assert not fnr.is_plain_return(flow("call-terminator"))
    assert not fnr.is_plain_return(flow("jump-terminator"))
    assert not fnr.is_plain_return(flow("fall"))


def test_a_returning_function_with_a_listed_continuation_is_fixed():
    program, caller, allocator = allocator_program()
    fixed, rows, counts = run(program, make_api({BASE + 0x1000: (BASE + 0x1000, BASE + 0x103F)}))
    assert fixed == {allocator.entry} and not allocator.no_return
    assert program.instructions[BASE + 0x1010].override == NO_OVERRIDE
    assert caller.end == BASE + 0x103F and counts["caller-reflowed"] == 1
    assert [(r.decision, r.sites, r.continuing, r.cleared) for r in rows] == [("fix", 1, 1, 1)]


def test_a_function_without_a_return_instruction_stays_non_returning():
    program, _caller, allocator = allocator_program()
    program.instructions[BASE + 0x500F].kind = "call-terminator"     # it ends in a throw
    fixed, rows, _counts = run(program)
    assert not fixed and allocator.no_return
    assert program.instructions[BASE + 0x1010].override == CALL_RETURN
    assert [r.decision for r in rows] == ["kept:no-return-instruction"]


def test_no_listed_continuation_means_no_evidence():
    program, _caller, allocator = allocator_program()
    rows, counts = [], collections.Counter()
    fnr.run(program, fnr.RangeIndex([(0x8000, 0x10)]), None, make_api(), rows, counts)
    assert allocator.no_return and [r.decision for r in rows] == ["kept:no-listed-continuation"]


def test_externals_thunks_and_user_signatures_are_left_alone():
    for kwargs, decision in ((dict(external=True), "kept:external"),
                             (dict(thunk=True), "kept:thunk"),
                             (dict(signature=USER), "kept:user-signature")):
        program, _caller, allocator = allocator_program(**kwargs)
        fixed, rows, _counts = run(program)
        assert not fixed and allocator.no_return and [r.decision for r in rows] == [decision]


def test_calls_through_a_thunk_and_fallthrough_overrides_are_cleared_too():
    program, _caller, allocator = allocator_program(thunks=[Address(BASE + 0x6000)])
    program.call(BASE + 0x1020, BASE + 0x6000, fallthrough_override=True)
    fixed, rows, _counts = run(program, make_api({BASE + 0x1000: (BASE + 0x1000, BASE + 0x103F)}))
    assert fixed == {allocator.entry}
    assert not program.instructions[BASE + 0x1020].fallthrough_override
    assert rows[0].sites == 2 and rows[0].cleared == 2


def test_calls_through_a_thunk_of_a_thunk_are_cleared_too():
    program, _caller, allocator = allocator_program(thunks=[Address(BASE + 0x6000)])
    allocator.chained_thunks = [Address(BASE + 0x6100)]
    program.call(BASE + 0x1020, BASE + 0x6100, override=CALL_RETURN)
    fixed, rows, _counts = run(program, make_api({BASE + 0x1000: (BASE + 0x1000, BASE + 0x103F)}))
    assert fixed == {allocator.entry}
    assert program.instructions[BASE + 0x1020].override == NO_OVERRIDE
    assert rows[0].sites == 2 and rows[0].cleared == 2


def test_a_caller_whose_flow_enters_another_function_is_left_to_the_merge():
    program, caller, _allocator = allocator_program()
    program.functions[BASE + 0x1015] = Function(BASE + 0x1015, BASE + 0x103F)   # the false split
    _fixed, _rows, counts = run(program, make_api({BASE + 0x1000: (BASE + 0x1000, BASE + 0x103F)}))
    assert caller.reflowed == 0 and caller.end == BASE + 0x1014
    assert counts["caller-left-to-merge"] == 1 and counts["caller-reflowed"] == 0
    # the mark and the override are cleared all the same: the merge re-flows it
    assert program.instructions[BASE + 0x1010].override == NO_OVERRIDE


def test_a_reflowed_body_can_reveal_a_return_in_the_next_round():
    # outer's only RET sits after its call to inner, so outer looks
    # non-returning until inner is fixed and outer's body is re-flowed.
    program, _caller, inner = allocator_program()
    outer = Function(BASE + 0x1000, BASE + 0x1014, no_return=True, name="Outer")
    program.functions[BASE + 0x1000] = outer
    program.instructions[BASE + 0x103F] = Instruction(BASE + 0x103F, "ret", size=1)
    program.call(BASE + 0x2000, BASE + 0x1000, override=CALL_RETURN)
    index = fnr.RangeIndex([(0x1000, 0x40), (0x2000, 0x20)])
    rows, counts = [], collections.Counter()
    fixed = fnr.run(program, index, None, make_api({BASE + 0x1000: (BASE + 0x1000, BASE + 0x103F)}),
                    rows, counts)
    assert fixed == {inner.entry, outer.entry}
    assert [(r.round, r.decision) for r in rows if r.decision == "fix"] == [(1, "fix"), (2, "fix")]
    assert program.instructions[BASE + 0x2000].override == NO_OVERRIDE


def test_ghidra_list_of_functions_that_never_return_is_read(tmp_path):
    path = tmp_path / "PEFunctionsThatDoNotReturn"
    path.write_text("# Functions that never return\nabort\n\n  ExitProcess \nCxxThrowException@8\n",
                    encoding="utf-8")
    assert fnr.read_known_noreturn(path) == {"abort", "ExitProcess", "CxxThrowException@8"}
    assert fnr.is_known_noreturn("_exit", KNOWN) and fnr.is_known_noreturn("__CxxThrowException@8", KNOWN)
    assert fnr.is_known_noreturn("_CxxThrowException@12", KNOWN)
    assert not fnr.is_known_noreturn("exit_menu", KNOWN) and not fnr.is_known_noreturn("Exit", KNOWN)
    # the real list ships with the bundled Ghidra
    if fnr.KNOWN_NORETURN_LIST.exists():
        assert {"exit", "ExitProcess", "CxxThrowException@8"} <= fnr.read_known_noreturn()


def test_a_listed_never_returning_function_keeps_its_mark_despite_a_ret():
    for name in ("_exit", "__CxxThrowException@8"):
        program, _caller, allocator = allocator_program(name=name)
        fixed, rows, _counts = run(program)
        assert not fixed and allocator.no_return
        assert [r.decision for r in rows] == ["kept:known-noreturn"]


def test_a_wrapper_that_calls_a_never_returning_function_keeps_its_mark():
    # _exit-style wrapper: calls ExitProcess (Ghidra flows past it), then RET
    for through_thunk in (False, True):
        program, _caller, allocator = allocator_program(name="FUN_00405000")
        external = Function(0x90000000, 0x90000000, name="ExitProcess", external=True)
        program.functions[external.entry.offset] = external
        target = external.entry.offset
        if through_thunk:
            thunk = Function(BASE + 0x7000, BASE + 0x7005, name="thunk_FUN_00407000", thunk=True,
                             thunked=external)
            program.functions[thunk.entry.offset] = thunk
            target = thunk.entry.offset
        program.instructions[BASE + 0x5005] = Instruction(BASE + 0x5005, "call", targets=[target])
        fixed, rows, _counts = run(program)
        assert not fixed and allocator.no_return
        assert "kept:calls-known-noreturn" in [r.decision for r in rows]


def test_undisassembled_code_after_a_returning_call_is_filled_and_reflowed():
    program, caller, allocator = allocator_program()
    program.instructions[BASE + 0x500F].kind = "call-terminator"     # nothing to fix this time
    program.instructions[BASE + 0x1010].override = None              # but this call returns
    program.call(BASE + 0x1020, BASE + 0x5000)                       # code follows it
    program.instructions[BASE + 0x1025] = Instruction(BASE + 0x1025)
    program.call(BASE + 0x1030, BASE + 0x5000)                       # data follows it
    program.data.append((BASE + 0x1035, BASE + 0x1037))
    program.call(BASE + 0x103B, BASE + 0x5000)                       # the listed function ends
    _fixed, _rows, counts = run(program, make_api({BASE + 0x1000: (BASE + 0x1000, BASE + 0x103F)}))
    assert program.disassembled == [BASE + 0x1015]
    assert counts["gap-disassembled"] == 1 and counts["gap-data"] == 1
    assert counts["gap-unlisted"] == 1 and counts["gap-caller-reflowed"] == 1
    assert caller.end == BASE + 0x103F and allocator.no_return


def test_a_gap_inside_another_instruction_is_left_alone():
    program, _caller, _allocator = allocator_program()
    program.instructions[BASE + 0x500F].kind = "call-terminator"
    program.instructions[BASE + 0x1010].override = None
    program.instructions[BASE + 0x1013] = Instruction(BASE + 0x1013, size=4)   # overlaps 0x1015
    _fixed, _rows, counts = run(program)
    assert not program.disassembled and counts["gap-mid-instruction"] == 1


def test_a_keep_name_pattern_keeps_the_mark():
    import re
    program, _caller, allocator = allocator_program(name="ReportAssertionViolation")
    rows, counts = [], collections.Counter()
    fixed = fnr.run(program, INDEX, None, make_api(), rows, counts, known=KNOWN,
                    keep_name=re.compile("(?i)assert"))
    assert not fixed and allocator.no_return and [r.decision for r in rows] == ["kept:by-name"]


def test_evidence_is_written_one_row_per_judgement(tmp_path):
    rows = [fnr.Row(1, 0x5000, "Alloc", "fix", 3, 2, 3), fnr.Row(1, 0x6000, "Throw",
                                                                 "kept:no-return-instruction", 0, 0, 0)]
    path = tmp_path / "e.csv"
    fnr.write_evidence(path, "dry-run", rows)
    text = path.read_text(encoding="utf-8").splitlines()
    assert text[0].startswith("mode,round,rva,name,decision")
    assert text[1] == "dry-run,1,0x00005000,Alloc,fix,3,2,3"
