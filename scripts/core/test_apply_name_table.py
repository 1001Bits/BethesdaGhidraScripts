import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_name_table as ant  # noqa: E402

SHA = "a" * 64


def _table(tmp_path, name, source, rows, sha=SHA):
    path = tmp_path / name
    lines = [ant.MAGIC, "# exe_sha256=" + sha, "# source=" + source,
             "# generator=test", "rva,name,kind,evidence"]
    lines += ["0x{:X},{},{},{}".format(*row) for row in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def test_read_table_requires_the_header_and_a_real_sha(tmp_path):
    good = _table(tmp_path, "good.csv", "roles", [(0x1000, "Actor::~Actor", "func", "dtor")])
    meta, rows = ant.read_table(good)
    assert meta["source"] == "roles" and rows == [(0x1000, "Actor::~Actor", "func", "dtor")]
    spaced = _table(tmp_path, "s.csv", "port", [(0x2000, "BSTArray<unsigned int>::push", "func", "x")])
    assert ant.read_table(spaced)[1][0][1] == "BSTArray<unsigned_int>::push"
    plain = tmp_path / "plain.csv"
    plain.write_text("rva,name,kind,evidence\n0x1,A,func,x\n", encoding="utf-8")
    with pytest.raises(ant.NameTableError):
        ant.read_table(str(plain))
    unverified = _table(tmp_path, "u.csv", "xse", [], sha="unverified-1.16.244")
    with pytest.raises(ant.NameTableError):
        ant.read_table(unverified)


def test_merge_combines_agreement_and_refuses_disagreement(tmp_path):
    roles = ant.read_table(_table(tmp_path, "r.csv", "roles", [
        (0x1000, "Actor::~Actor", "func", "dtor"),
        (0x2000, "Actor::Actor", "func", "ctor"),
        (0x3000, "g_player", "label", "data")]))
    xse = ant.read_table(_table(tmp_path, "x.csv", "xse", [
        (0x1000, "Actor::~Actor", "func", "skse"),
        (0x2000, "Character::Character", "func", "skse"),
        (0x3000, "g_thePlayer", "label", "skse")]))
    shas, entries, refused = ant.merge_tables([roles, xse])
    assert shas == {SHA}
    by_rva = {(rva, kind): (name, sources) for rva, name, kind, sources, _e in entries}
    assert by_rva[(0x1000, "func")] == ("Actor::~Actor", "roles+xse")
    assert (0x2000, "func") not in by_rva
    assert refused["func-sources-disagree"] == 1
    assert sorted(name for rva, name, kind, _s, _e in entries if rva == 0x3000) == [
        "g_player", "g_thePlayer"]


def test_a_preferred_source_wins_a_disagreement(tmp_path):
    err = ant.read_table(_table(tmp_path, "e.csv", "err_func", [
        (0x1000, "ec_gen_set_group", "func", "file=ec_kmgmt.c"),
        (0x2000, "only_inferred", "func", "file=a.c")]))
    lib = ant.read_table(_table(tmp_path, "l.csv", "lib_openssl400", [
        (0x1000, "ec_gen_set_template", "func", "lib=libcrypto_static.lib")]))
    other = ant.read_table(_table(tmp_path, "o.csv", "lib_other", [
        (0x1000, "something_else", "func", "lib=x.lib")]))
    _shas, entries, refused = ant.merge_tables([err, lib], prefer=("lib_openssl400",))
    by_rva = {rva: (name, sources) for rva, name, _k, sources, _e in entries}
    assert by_rva[0x1000] == ("ec_gen_set_template", "lib_openssl400")
    assert by_rva[0x2000] == ("only_inferred", "err_func")
    assert refused["func-overruled-by-preferred"] == 1
    # Two preferred sources that disagree are refused as before.
    _shas, entries, refused = ant.merge_tables([err, lib, other],
                                              prefer=("lib_openssl400", "lib_other"))
    assert 0x1000 not in {rva for rva, *_rest in entries}
    assert refused["func-sources-disagree"] == 1


def test_tables_for_different_executables_are_refused(tmp_path):
    a = ant.read_table(_table(tmp_path, "a.csv", "roles", []))
    b = ant.read_table(_table(tmp_path, "b.csv", "xse", [], sha="b" * 64))
    with pytest.raises(ant.NameTableError):
        ant.merge_tables([a, b])
    # a packed original and its proven Steamless artifact share every RVA
    shas, _entries, _refused = ant.merge_tables([a, b], ("a" * 64, "b" * 64))
    assert shas == {"a" * 64, "b" * 64}


def test_name_action_replaces_only_placeholders():
    act = ant.name_action
    assert act("FUN_140001000", "Actor::Update", True, False) == "rename"
    assert act("Actor::sub_140001000", "Actor::Update", False, False) == "rename"
    assert act("Actor::Func12", "Actor::Update", False, False) == "upgrade-placeholder"
    assert act("Actor::Func12", "Actor::Update", False, True) == "placeholder-user-defined"
    assert act("Actor::Func12", "Actor::Update", False, True, True) == "upgrade-placeholder"
    assert act("Actor::Func12", "Character::Update", False, False) == "differs-kept"
    assert act("Character::Update", "Actor::Update", False, False) == "agrees-other-namespace"
    assert act("Actor::Kill", "Actor::KillImpl", False, False) == "differs-kept"
    assert act("Actor::Unk_VR_0D1", "Actor::UpdateMovement", False, False) == "upgrade-placeholder"
    # template arguments never split the class from the method
    assert act("BSTArray<Foo::Bar>::Func3", "BSTArray<Foo::Bar>::push_back",
               False, False) == "upgrade-placeholder"
    # the older F4VR slot spellings are slot numbers too
    assert act("TESModel::vf000", "TESModel::dtor", False, False) == "upgrade-placeholder"
    assert act("BGSDamageType::vFunc_0", "BGSDamageType::dtor", False, False) == "upgrade-placeholder"
    assert act("BSCubeMapCamera::vf028", "NiCamera::CreateClone", False, False) == "differs-kept"
    # legacy vtable-walk and address labels are not names, whatever the class
    assert act("TESKey_vf067", "TESObjectMISC::Compare", False, False) == "rename"
    assert act("ADDR_ApplyPerkModifiers", "ApplyPerkModifiers", False, False) == "rename"
    assert act("TESKey_vf067", "TESObjectMISC::Compare", False, True) == "placeholder-user-defined"
    # address-stripped placeholders know the class only
    assert act("TES::sub", "TES::AddInteriorCellToBuffer", False, False) == "upgrade-placeholder"
    assert act("Character::sub", "Actor::SetWantDualCasting", False, False) == "differs-kept"


def test_a_flattened_class_spelling_is_the_same_class():
    act = ant.name_action
    assert act("CreationRendererPrivate__RenderSceneSubGraph::Func0",
               "CreationRendererPrivate::RenderSceneSubGraph::dtor",
               False, False) == "upgrade-placeholder"
    assert act("BSService__Detail__TCmd__lambda_f5bd__void_::Func0",
               "BSService::Detail::TCmd<_lambda_f5bd_,void>::dtor",
               False, False) == "upgrade-placeholder"
    assert act("CombatPathT_CombatCoveredPath_CombatPathRequestFlight_::Func0",
               "CombatPathT<CombatCoveredPath,CombatPathRequestFlight>::dtor",
               False, False) == "upgrade-placeholder"
    assert act("A__B::Func0", "A::B::dtor", False, True) == "placeholder-user-defined"
    # another class, however close, and a real name are kept
    assert act("NestedUIValue_DataMenuInventoryItem_::Func1",
               "NestedUIValue<InventoryDataModelNS::InventoryItem>::dtor",
               False, False) == "differs-kept"
    assert act("A__B::Update", "A::B::dtor", False, False) == "differs-kept"
    assert act("A__BC::Func0", "A::B::dtor", False, False) == "differs-kept"
    assert act("__::Func0", "dtor", False, False) == "differs-kept"
    assert not ant.same_class(("_",), ())
    assert ant.same_class((), ())


def test_revert_only_undoes_an_identical_analysis_name():
    assert ant.revert_action("CBrowserControlSite::CBrowserControlSite",
                             "CBrowserControlSite::CBrowserControlSite", True) == "revert"
    assert ant.revert_action("Actor::Update", "CBrowserControlSite::CBrowserControlSite",
                             True) == "revert-name-differs"
    assert ant.revert_action("X::Y", "X::Y", False) == "revert-not-analysis"


def test_generic_deleting_destructor_names_yield_to_a_proven_dtor():
    act = ant.name_action
    bare = "`scalar_deleting_destructor'"
    fid = "Concurrency::details::_Concurrent_queue_base_v4::`scalar_deleting_destructor'"
    assert act(bare, "BGSPreloadable::dtor", False, False, is_analysis=True) == "upgrade-generic-dtor"
    assert act(fid, "NiTArray<int>::dtor", False, False, is_analysis=True) == "upgrade-generic-dtor"
    assert act("X::`vector_deleting_destructor'", "Y::dtor", False, False,
               is_analysis=True) == "upgrade-generic-dtor"
    # only ANALYSIS names, only for a dtor row, never a USER_DEFINED name
    assert act(fid, "NiTArray<int>::dtor", False, False) == "differs-kept"
    assert act(bare, "BGSPreloadable::CreateClone", False, False, is_analysis=True) == "differs-kept"
    assert act(bare, "BGSPreloadable::dtor", False, True, is_analysis=False) == "differs-kept"


class _Address:
    def __init__(self, offset):
        self.offset = offset

    def add(self, delta):
        return _Address(self.offset + delta)


class _Block:
    def __init__(self, execute=True, initialized=True):
        self.execute, self.initialized = execute, initialized

    def isExecute(self):
        return self.execute

    def isInitialized(self):
        return self.initialized


class _Listing:
    def __init__(self):
        self.instructions, self.offcuts, self.data = set(), set(), set()

    def getInstructionAt(self, address):
        return object() if address.offset in self.instructions else None

    def getInstructionContaining(self, address):
        return object() if address.offset in self.offcuts else None

    def getDefinedDataContaining(self, address):
        return object() if address.offset in self.data else None


class _Functions:
    def __init__(self):
        self.at, self.containing = {}, {}

    def getFunctionAt(self, address):
        return self.at.get(address.offset)

    def getFunctionContaining(self, address):
        return self.containing.get(address.offset)


class _Program:
    """Minimum of Program the function-start decisions touch."""

    def __init__(self):
        self.base = _Address(0x400000)
        self.listing = _Listing()
        self.functions = _Functions()
        self.block = _Block()

    def getImageBase(self):
        return self.base

    def getListing(self):
        return self.listing

    def getFunctionManager(self):
        return self.functions

    def getSymbolTable(self):
        return types.SimpleNamespace(getSymbols=lambda _address: [])

    def getMemory(self):
        return self

    def getBlock(self, _address):
        return self.block


class _FakeDisassembler:
    decodable = set()

    def __init__(self, _program):
        pass

    def disassemble(self, address):
        if address.offset not in self.decodable:
            raise ValueError("unknown instruction")
        return object()


@pytest.fixture
def fake_disassembly(monkeypatch):
    import fake_ghidra
    previous = fake_ghidra.install()
    _FakeDisassembler.decodable = set()
    monkeypatch.setattr(sys.modules["ghidra.app.util"], "PseudoDisassembler",
                        _FakeDisassembler, raising=False)
    yield
    fake_ghidra.uninstall(previous)


def _entries(*rvas):
    return [(rva, "Actor::Update", "func", "function_table", "origin=EXE") for rva in rvas]


def test_create_listed_is_opt_in_and_requires_decodable_bytes(fake_disassembly):
    program = _Program()
    _FakeDisassembler.decodable = {0x401000}
    entries = _entries(0x1000)
    # default behaviour without the flag or a .pdata row: never created
    assert ant.plan(program, entries, set())[0][5] == "no-function"
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "create-listed"
    # undecodable bytes refuse, no matter the flag
    _FakeDisassembler.decodable = set()
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "no-function"
    # an existing instruction at the address is already proof of code
    program.listing.instructions = {0x401000}
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "create-listed"


def test_create_listed_keeps_pdata_and_containing_function_rules(fake_disassembly):
    program = _Program()
    _FakeDisassembler.decodable = {0x401000, 0x402000}
    entries = _entries(0x1000, 0x2000)
    # .pdata still wins and is recorded as a plain create
    assert ant.plan(program, entries[:1], {0x1000}, create_listed=True)[0][5] == "create"

    class Container:
        def getName(self, _qualified):
            return "Character::Update"

    program.functions.containing = {0x402000: Container()}
    decisions = ant.plan(program, entries, set(), create_listed=True)
    assert [d[5] for d in decisions] == ["create-listed", "inside-function"]


def test_create_listed_refuses_data_offcuts_and_non_code(fake_disassembly):
    program = _Program()
    _FakeDisassembler.decodable = {0x401000}
    entries = _entries(0x1000)
    program.listing.offcuts = {0x401000}
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "no-function"
    program.listing.offcuts = set()
    program.listing.data = {0x401000}
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "no-function"
    program.listing.data = set()
    program.block = _Block(execute=False)
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "no-function"
    program.block = _Block(initialized=False)
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "no-function"
    program.block = None
    assert ant.plan(program, entries, set(), create_listed=True)[0][5] == "no-function"


def test_apply_creates_listed_entries_top_down(fake_disassembly, monkeypatch):
    program = _Program()
    log = []

    class Disassemble:
        def __init__(self, address, _set, _flow):
            self.address = address

        def applyTo(self, _program, _monitor):
            log.append(("disassemble", self.address.offset))
            program.listing.instructions.add(self.address.offset)
            return True

    class Create:
        def __init__(self, address):
            self.address = address

        def applyTo(self, _program, _monitor):
            log.append(("create", self.address.offset))
            symbol = types.SimpleNamespace(setNameAndNamespace=lambda *_a: None)
            program.functions.at[self.address.offset] = types.SimpleNamespace(
                getSymbol=lambda: symbol)
            return True

    monkeypatch.setattr(sys.modules["ghidra.app.cmd.disassemble"], "DisassembleCommand",
                        Disassemble, raising=False)
    monkeypatch.setattr(sys.modules["ghidra.app.cmd.function"], "CreateFunctionCmd",
                        Create, raising=False)
    monkeypatch.setattr(ant, "_namespace", lambda *_a: None)
    decisions = [(rva, "X" + str(rva), "func", "s", "e", action, "", "", None)
                 for rva, action in ((0x1000, "create-listed"), (0x2000, "create-listed"),
                                     (0x3000, "no-function"))]
    done, errors = ant.apply(program, decisions, None)
    assert not errors and done["create-listed"] == 2
    assert [o for what, o in log if what == "create"] == [0x402000, 0x401000]


def test_apply_create_listed_counts_bytes_that_produced_no_code(fake_disassembly, monkeypatch):
    program = _Program()

    class Disassemble:
        def __init__(self, *_a):
            pass

        def applyTo(self, _program, _monitor):
            return False

    class Create:
        def __init__(self, _address):
            raise AssertionError("must not create without code")

    monkeypatch.setattr(sys.modules["ghidra.app.cmd.disassemble"], "DisassembleCommand",
                        Disassemble, raising=False)
    monkeypatch.setattr(sys.modules["ghidra.app.cmd.function"], "CreateFunctionCmd",
                        Create, raising=False)
    monkeypatch.setattr(ant, "_namespace", lambda *_a: None)
    decisions = [(0x1000, "X", "func", "s", "e", "create-listed", "", "", None)]
    done, errors = ant.apply(program, decisions, None)
    assert not errors and done["create-listed-no-code"] == 1 and "create-listed" not in done


def test_replace_action_requires_the_exact_expected_name():
    act = ant.replace_action
    new, old = "Cmd_Abs_Execute", "Script::SetFoo"
    assert act(old, new, "origin=EXE;verdict=strong-command;expect=Script::SetFoo") == "replace-expected"
    assert act(old, new, "expect=Script::SetFoo") == "replace-expected"
    assert act("Script::SetBar", new, "verdict=strong-command;expect=Script::SetFoo") == "expect-mismatch"
    assert act(old, new, "origin=EXE;verdict=strong-command") == "expect-missing"
    assert act(new, new, "expect=Script::SetFoo") == "already-same"
    # the expected name is everything after the key, commas and semicolons included
    odd = "A<B,C>::D;E"
    assert act(odd, new, "verdict=strong-ctor;expect=" + odd) == "replace-expected"


class _Symbol:
    def __init__(self, source):
        self.source = source

    def getSource(self):
        return self.source


class _Named:
    def __init__(self, name, source):
        self.name, self.symbol = name, _Symbol(source)

    def getName(self, _qualified):
        return self.name

    def getSymbol(self):
        return self.symbol


def _named_program(name, source):
    program = _Program()
    program.functions.at[0x401000] = _Named(name, source)
    return program


def test_replace_expected_overwrites_user_defined_and_logs_both_names(fake_disassembly):
    import fake_ghidra
    source = fake_ghidra.SourceType.USER_DEFINED
    program = _named_program("Script::SetFoo", source)
    entries = [(0x1000, "Cmd_Abs_Execute", "func", "strong",
                "origin=EXE;verdict=strong-command;expect=Script::SetFoo")]
    decision = ant.plan(program, entries, set(), replace_expected=True)[0]
    assert decision[5] == "replace-expected"
    assert decision[1] == "Cmd_Abs_Execute" and decision[6] == "Script::SetFoo"
    assert decision[7] == str(source) and decision[8] is program.functions.at[0x401000]


def test_replace_expected_leaves_anything_else_alone(fake_disassembly):
    import fake_ghidra
    program = _named_program("Script::SetFoo", fake_ghidra.SourceType.USER_DEFINED)
    stale = [(0x1000, "New", "func", "s", "expect=Script::Other")]
    plain = [(0x1000, "New", "func", "s", "origin=EXE")]
    for entries, action in ((stale, "expect-mismatch"), (plain, "expect-missing")):
        decision = ant.plan(program, entries, set(), replace_expected=True)[0]
        assert decision[5] == action and decision[8] is None
    # never a create, whatever the flag or a .pdata row would allow
    empty = _Program()
    _FakeDisassembler.decodable = {0x401000}
    entries = [(0x1000, "New", "func", "s", "expect=Old")]
    assert ant.plan(empty, entries, {0x1000}, replace_expected=True)[0][5] == "no-function"


def test_default_mode_never_replaces_on_expect(fake_disassembly):
    import fake_ghidra
    program = _named_program("Script::SetFoo", fake_ghidra.SourceType.USER_DEFINED)
    entries = [(0x1000, "New", "func", "s", "expect=Script::SetFoo")]
    assert ant.plan(program, entries, set())[0][5] == "differs-kept"


def test_replace_expected_decision_renames_through_apply(fake_disassembly, monkeypatch):
    program = _Program()
    renamed = []
    symbol = types.SimpleNamespace(setNameAndNamespace=lambda leaf, ns, src: renamed.append(leaf))
    target = types.SimpleNamespace(getSymbol=lambda: symbol)
    monkeypatch.setattr(sys.modules["ghidra.app.cmd.function"], "CreateFunctionCmd",
                        object, raising=False)
    monkeypatch.setattr(ant, "_namespace", lambda *_a: None)
    decisions = [(0x1000, "Actor::Kill", "func", "s", "expect=Old", "replace-expected",
                  "Old", "USER_DEFINED", target)]
    done, errors = ant.apply(program, decisions, None)
    assert not errors and done["replace-expected"] == 1 and renamed == ["Kill"]


def test_a_label_already_spelled_like_the_new_name_gives_way(fake_disassembly):
    import fake_ghidra
    label = fake_ghidra.SymbolType.LABEL

    class Space:
        def __init__(self, ident):
            self.ident = ident

        def getID(self):
            return self.ident

    class Label:
        def __init__(self, name, space, kind=label):
            self.name, self.space, self.kind, self.deleted = name, space, kind, False

        def getSymbolType(self):
            return self.kind

        def getName(self):
            return self.name

        def getParentNamespace(self):
            return self.space

        def delete(self):
            self.deleted = True
            return True

    twin, other_ns, other_name = (Label("Cmd_EquipItem_Execute", Space(1)),
                                  Label("Cmd_EquipItem_Execute", Space(2)),
                                  Label("Cmd_Other", Space(1)))
    function_symbol = Label("Cmd_EquipItem_Execute", Space(1), kind="FUNCTION")
    table = types.SimpleNamespace(
        getSymbols=lambda _a: [twin, other_ns, other_name, function_symbol])
    assert ant._drop_twin_label(table, None, "Cmd_EquipItem_Execute", Space(1)) == 1
    assert twin.deleted and not other_ns.deleted and not other_name.deleted
    assert not function_symbol.deleted


def test_evidence_files_are_never_overwritten(tmp_path):
    first = ant.evidence_path("/Skyrim/SkyrimSE_1_5_97.exe", tmp_path)
    first.write_text("x", encoding="utf-8")
    second = ant.evidence_path("/Skyrim/SkyrimSE_1_5_97.exe", tmp_path)
    assert second != first and not second.exists()
    assert first.name.startswith("Skyrim_SkyrimSE_1_5_97.exe.")
