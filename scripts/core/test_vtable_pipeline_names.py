"""run_vtable_pipeline class names: templates render as binary_roles spells
them, non-template names exactly as before, and a re-run repairs the slot
names and namespaces earlier runs made from garbled template names."""
import struct
import sys
import types

import pytest

import binary_roles as B
import run_vtable_pipeline as P
import test_vtable_pipeline_ilt as ILT

SINK = '.?AV?$BSTEventSink@VPlayerEnableLayerDestroyedEvent@@@@'
OTHER = '.?AV?$BSTEventSink@VOtherEvent@@@@'
MENU = '.?AV?$BSTEventSink@VMenuOpenCloseEvent@@@@'
NATIVE = '.?AV?$NativeFunction1@VTESObjectCELL@@_NPEAV1@@BSScript@@'
PROC = '.?AVProcessor@?$BSTEventSource@VExperienceMeterDisplayEvent@@@@'
SOURCE = '.?AV?$BSTEventSource@VExperienceMeterDisplayEvent@@@@'
CREATOR = ('.?AU?$AutoRegisterCreator@V?$CombatPathT@V?$CombatSharedPathT@'
           'VCombatCoveredPath@@@@V?$CombatPathRequestGeneric@'
           'VCombatPathingGoalPolicyAvoidThreat@@VCombatPathingSearchPolicyStandard'
           '@@@@VCombatPathDestinationNone@@@@V?$BSTCreateFactoryManager@'
           'IVCombatObjectBase@@$0CAA@@@@@')
OVERLAY = ('.?AU?$AutoRegisterCreator@VConsoleOverlay@?A0x91f4cda1@@'
           'V?$BSTCreateFactoryManager@VBSFixedString@@VBSGUIOverlay@@$0EA@@@@@')
# Function-pointer argument: binary_roles does not render it.
SLOT = ('.?AU?$GlobalSlot@P6AXAEBUhknpEventHandlerInput@@AEBUhknpEvent@@@Z@'
        '?$hkSignal2@AEBUhknpEventHandlerInput@@AEBUhknpEvent@@@@')
# ``char*`` and ``char const*``: binary_roles prints both ``...<char*>``.
CACHED = '.?AV?$CachedErrorMessageImpl@PEAD@Internal@BSScript@@'
CACHED_CONST = '.?AV?$CachedErrorMessageImpl@PEBD@Internal@BSScript@@'

PLAIN = (
    '.?AVActor@@', '.?AUBSTEventSinkBase@@', '.?AVPlayerCharacter@@',
    '.?AVEvent@Activation@@', '.?AVObject@BSScript@@',
    '.?AVIVirtualMachine@BSScript@@', '.?AVGFxValue@GFx@Scaleform@@',
    '.?AVFoo@?A0x1234abcd@@', '.?AV<lambda_1>@?1??Run@Task@@QEAAXXZ@',
    '.?AW4Kind@Foo@@', '.?AV@@', '.?AV1Foo@@', '.?AT_Union@@', 'NotDecorated',
    '.?AVTESObjectREFR_CS_SPLIT@@', '.?AVProcessor@@',
)


def _old_demangle_class(mangled):
    """The pipeline's demangler before templates were rendered, verbatim."""
    if mangled.startswith((".?AV", ".?AU", ".?AW")):
        rest = mangled[4:]
    else:
        return mangled
    if rest.endswith("@@"):
        rest = rest[:-2]
    parts = [p for p in rest.split("@") if p]
    if not parts:
        return "UnknownClass"
    if any("?$" in p for p in parts):
        return rest.replace("@", "::").replace("?$", "T_").replace("?", "_")
    return "::".join(reversed(parts))


def _legacy(*decorated):
    """``legacy_class_names`` as scan_msvc_rtti reports it."""
    names = P.class_names_for(decorated)
    return {names[td]: P.legacy_class_name(td) for td in decorated
            if P.is_template_descriptor(td) and names[td] != td}


# ---------------------------------------------------------------- rendering
def test_non_template_names_render_and_split_exactly_as_before():
    names = P.class_names_for(PLAIN)
    for td in PLAIN:
        assert not P.is_template_descriptor(td)
        assert P.demangle_class(td) == _old_demangle_class(td)
        assert names[td] == _old_demangle_class(td)
        assert P.legacy_class_name(td) == _old_demangle_class(td)
    # Two plain TypeDescriptors that print alike keep printing alike.
    assert P.class_names_for(['.?AVFoo@@', '.?AUFoo@@']) == {
        '.?AVFoo@@': 'Foo', '.?AUFoo@@': 'Foo'}
    assert P.split_namespaced('Actor::Func3') == ['Actor', 'Func3']
    assert P.split_namespaced('Foo::?A0x1234abcd::Func0') == \
        ['Foo', '?A0x1234abcd', 'Func0']


@pytest.mark.parametrize('decorated, rendered, garbled', [
    (SINK, 'BSTEventSink<PlayerEnableLayerDestroyedEvent>',
     'T_BSTEventSink::VPlayerEnableLayerDestroyedEvent::_::_::Func0'),
    (NATIVE, 'BSScript::NativeFunction1<TESObjectCELL,bool,TESObjectCELL*>',
     'T_NativeFunction1::VTESObjectCELL::_::_NPEAV1::_::BSScript::Func0'),
    (PROC, 'BSTEventSource<ExperienceMeterDisplayEvent>::Processor',
     'Processor::T_BSTEventSource::VExperienceMeterDisplayEvent::_::_::Func0'),
    (CREATOR, 'AutoRegisterCreator<CombatPathT<CombatSharedPathT<CombatCoveredPath>,'
     'CombatPathRequestGeneric<CombatPathingGoalPolicyAvoidThreat,'
     'CombatPathingSearchPolicyStandard>,CombatPathDestinationNone>,'
     'BSTCreateFactoryManager<uint,CombatObjectBase,512>>',
     'T_AutoRegisterCreator::VT_CombatPathT::VT_CombatSharedPathT::VCombatCoveredPath'
     '::_::_::_::VT_CombatPathRequestGeneric::VCombatPathingGoalPolicyAvoidThreat::_'
     '::VCombatPathingSearchPolicyStandard::_::_::_::VCombatPathDestinationNone::_::_'
     '::_::VT_BSTCreateFactoryManager::IVCombatObjectBase::_::$0CAA::_::_::_::Func0'),
])
def test_templates_render_as_binary_roles_and_the_old_spelling_is_known(
        decorated, rendered, garbled):
    assert P.demangle_class(decorated) == rendered == B.render_class_name(decorated)
    assert P.class_names_for([decorated]) == {decorated: rendered}
    # The garbled names Fallout 76 carries are exactly the old spelling.
    assert P.legacy_class_name(decorated) == _old_demangle_class(decorated)
    assert '::'.join(P.split_namespaced(
        P.legacy_class_name(decorated) + '::Func0')) == garbled


def test_template_namespaces_split_only_at_top_level_scopes():
    assert P.split_rendered(P.demangle_class(PROC) + '::Func0') == [
        'BSTEventSource<ExperienceMeterDisplayEvent>', 'Processor', 'Func0']
    assert P.split_rendered(P.demangle_class(NATIVE) + '::Func2') == [
        'BSScript', 'NativeFunction1<TESObjectCELL,bool,TESObjectCELL*>', 'Func2']
    assert P.split_rendered(
        'BSScript::NativeFunction1<BSScript::Object,BSFixedString&>::Func0') == [
        'BSScript', 'NativeFunction1<BSScript::Object,BSFixedString&>', 'Func0']
    assert P.split_rendered(P.demangle_class(OVERLAY) + '::Func1') == [
        "AutoRegisterCreator<`anonymous_namespace'::ConsoleOverlay,"
        "BSTCreateFactoryManager<BSFixedString,BSGUIOverlay,64>>", 'Func1']


def test_unrenderable_or_alike_templates_keep_their_decorated_name():
    assert P.demangle_class(SLOT) is None
    names = P.class_names_for([SLOT, CACHED, CACHED_CONST, SINK, '.?AVActor@@'])
    assert names == {SLOT: SLOT, CACHED: CACHED, CACHED_CONST: CACHED_CONST,
                     SINK: 'BSTEventSink<PlayerEnableLayerDestroyedEvent>',
                     '.?AVActor@@': 'Actor'}
    # Alone, the char* one is an ordinary rendered template.
    assert P.class_names_for([CACHED]) == {
        CACHED: 'BSScript::Internal::CachedErrorMessageImpl<char*>'}


# ------------------------------------------------------- scan_msvc_rtti
_IMAGE = 0x140000000
_TEXT, _RDATA, _RDATA_SIZE = 0x1000, 0x2000, 0x3000


class _Space:
    def getAddress(self, va):
        return _Address(self, va)

    def equals(self, other):
        return other is self


class _Address:
    def __init__(self, space, offset):
        self.space, self.offset = space, offset

    def getOffset(self):
        return self.offset

    def getAddressSpace(self):
        return self.space

    def add(self, delta):
        return _Address(self.space, self.offset + delta)


class _ScanBlock:
    def __init__(self, space, rva, data, execute):
        self.space, self.rva, self.data, self.execute = space, rva, data, execute

    def getStart(self):
        return _Address(self.space, _IMAGE + self.rva)

    def getEnd(self):
        return _Address(self.space, _IMAGE + self.rva + len(self.data) - 1)

    def getName(self):
        return '.text' if self.execute else '.rdata'

    def isInitialized(self):
        return True

    def isRead(self):
        return True

    def isWrite(self):
        return False

    def isExecute(self):
        return self.execute


def _rtti_program(classes):
    """``classes``: ``(decorated, [base decorated, ...])``; each gets a COL,
    a hierarchy whose first base is itself, and a one-slot vtable."""
    rdata = bytearray(_RDATA_SIZE)
    td_rva = {}
    cursor = 0x2000

    def type_descriptor(name):
        nonlocal cursor
        if name not in td_rva:
            td_rva[name] = _RDATA + cursor
            raw = name.encode('latin-1') + b'\0'
            rdata[cursor + 0x10:cursor + 0x10 + len(raw)] = raw
            cursor += (0x10 + len(raw) + 7) // 8 * 8
        return td_rva[name]

    for index, (name, bases) in enumerate(classes):
        col = 0x40 * index
        chd = 0x400 + 0x100 * index
        vtable = 0xC00 + 0x20 * index
        hierarchy = [name] + list(bases)
        struct.pack_into('<IIII', rdata, chd, 0, 0, len(hierarchy), _RDATA + chd + 0x10)
        for slot, base in enumerate(hierarchy):
            bcd = chd + 0x30 + 0x1C * slot
            struct.pack_into('<I', rdata, chd + 0x10 + 4 * slot, _RDATA + bcd)
            struct.pack_into('<IIiiiII', rdata, bcd, type_descriptor(base),
                             0, 0, -1, 0, 0, _RDATA + chd)
        struct.pack_into('<IIIIII', rdata, col, 1, 0, 0, type_descriptor(name),
                         _RDATA + chd, _RDATA + col)
        struct.pack_into('<QQ', rdata, vtable, _IMAGE + _RDATA + col,
                         _IMAGE + _TEXT + 0x10 * index)
    space = _Space()
    blocks = [_ScanBlock(space, _TEXT, b'\xCC' * 0x1000, True),
              _ScanBlock(space, _RDATA, bytes(rdata), False)]

    def get_bytes(address, buffer, offset, count):
        for block in blocks:
            start = _IMAGE + block.rva
            if start <= address.getOffset() < start + len(block.data):
                local = address.getOffset() - start
                for i in range(count):
                    buffer[offset + i] = block.data[local + i]
                return
        raise IndexError(address.getOffset())

    memory = types.SimpleNamespace(getBlocks=lambda: blocks, getBytes=get_bytes)
    program = types.SimpleNamespace(
        getMemory=lambda: memory,
        getAddressFactory=lambda: types.SimpleNamespace(
            getDefaultAddressSpace=lambda: space),
        getImageBase=lambda: _Address(space, _IMAGE),
        getDefaultPointerSize=lambda: 8)
    manifest = {
        'image_base': _IMAGE, 'image_size': 0x10000, 'machine': 0x8664,
        'sections': [
            {'name': '.text', 'rva': _TEXT, 'raw_size': 0x1000,
             'virtual_size': 0x1000, 'readable': True, 'writable': False,
             'executable': True},
            {'name': '.rdata', 'rva': _RDATA, 'raw_size': _RDATA_SIZE,
             'virtual_size': _RDATA_SIZE, 'readable': True, 'writable': False,
             'executable': False}]}
    return program, manifest


def test_scan_names_classes_and_reports_old_and_unrendered_spellings(monkeypatch):
    jpype = types.ModuleType('jpype')
    jpype.JByte = object()
    jpype.JArray = lambda _type: (lambda n: [0] * n)
    monkeypatch.setitem(sys.modules, 'jpype', jpype)
    program, manifest = _rtti_program([
        ('.?AVActor@@', [SINK, SOURCE]), (SINK, []), (SLOT, []),
        (CACHED, []), (CACHED_CONST, [])])
    monkeypatch.setattr(P, 'resolve_backing_manifest',
                        lambda _program, backing_manifest=None, **_k: manifest)

    rtti = P.scan_msvc_rtti(program, manifest)

    vtable = {index: _IMAGE + _RDATA + 0xC00 + 0x20 * index + 8 for index in range(5)}
    assert rtti['vtables'] == {
        vtable[0]: 'Actor',
        vtable[1]: 'BSTEventSink<PlayerEnableLayerDestroyedEvent>',
        vtable[2]: SLOT, vtable[3]: CACHED, vtable[4]: CACHED_CONST}
    assert rtti['legacy_class_names'] == {
        'BSTEventSink<PlayerEnableLayerDestroyedEvent>':
            'T_BSTEventSink::VPlayerEnableLayerDestroyedEvent::::'}
    assert rtti['unrendered_classes'] == sorted([SLOT, CACHED, CACHED_CONST])
    # Bases are rendered too, one without a COL of its own included.
    assert [base['class_name'] for base in rtti['classes']['Actor']['bases']] == [
        'Actor', 'BSTEventSink<PlayerEnableLayerDestroyedEvent>',
        'BSTEventSource<ExperienceMeterDisplayEvent>']
    assert set(rtti['classes']) == {
        'Actor', 'BSTEventSink<PlayerEnableLayerDestroyedEvent>',
        SLOT, CACHED, CACHED_CONST}


def test_unrendered_vtables_name_no_slot(monkeypatch):
    manifest, _read, sections, stub_va = ILT._image(table=False)
    program = ILT._Program(sections, [])
    monkeypatch.setattr(P, 'resolve_backing_manifest',
                        lambda _program, backing_manifest=None, **_k: manifest)
    counts = {}
    pairs = list(P.expand_vtables(program, ILT.VTABLES, manifest, counts=counts,
                                  skip_classes={'B'}))
    assert counts == {'unrendered_vtables': 1}
    assert sorted(pairs) == sorted([
        (stub_va[0], 'A::Func0'), (stub_va[1], 'A::Func1'),
        (stub_va[4], 'C::Func0'), (stub_va[5], 'C::Func1')])


# ------------------------------------------------------------ apply_naming
class _Source:
    DEFAULT, ANALYSIS = 'DEFAULT', 'ANALYSIS'
    USER_DEFINED, IMPORTED = 'USER_DEFINED', 'IMPORTED'


class _SymbolType:
    NAMESPACE, CLASS, FUNCTION = 'Namespace', 'Class', 'Function'


class _Namespace:
    """A namespace and its symbol; deleting it deletes what it holds, as
    Ghidra does."""

    def __init__(self, db, name, parent, kind=_SymbolType.NAMESPACE,
                 source=_Source.ANALYSIS):
        self.db, self.name, self.parent = db, name, parent
        self.kind, self.source = kind, source
        self.id = db.new_id()
        self.deleted = False
        if parent is not None:
            db.nodes.append(self)

    def getName(self):
        return self.name

    def getID(self):
        return self.id

    def getParentNamespace(self):
        return self.parent

    def isGlobal(self):
        return self.parent is None

    def getSymbol(self):
        return self

    def getSymbolType(self):
        return self.kind

    def getSource(self):
        return self.source

    def delete(self):
        for child in self.db.children(self):
            child.delete()
        self.deleted = True
        self.db.nodes.remove(self)
        return True


class _FunctionSymbol:
    def __init__(self, function):
        self.function = function

    def getSource(self):
        return self.function.source

    def setNameAndNamespace(self, name, namespace, source):
        assert not getattr(namespace, 'deleted', False)
        assert ' ' not in name and name
        self.function.name, self.function.parent = name, namespace
        self.function.source = source


class _Fn:
    def __init__(self, db, entry, name=None, parent=None, source=None):
        self.db, self.entry = db, entry
        self.name = name or 'FUN_%x' % entry
        self.parent = parent or db.global_ns
        self.source = source or (_Source.DEFAULT if name is None else _Source.ANALYSIS)
        self.deleted = False
        db.nodes.append(self)

    def getName(self):
        return self.name

    def getParentNamespace(self):
        return self.parent

    def getSymbol(self):
        return _FunctionSymbol(self)

    def delete(self):
        self.deleted = True
        self.db.nodes.remove(self)
        return True


class _Db:
    def __init__(self):
        self.ids = 0
        self.nodes = []
        self.global_ns = _Namespace(self, '<global>', None, source=_Source.DEFAULT)

    def new_id(self):
        self.ids += 1
        return self.ids

    def children(self, namespace):
        return [node for node in self.nodes if node.parent is namespace]

    def namespace(self, *path, source=_Source.ANALYSIS):
        """Get or create a namespace path (the earlier run's leftovers)."""
        node = self.global_ns
        for part in path:
            found = self.getNamespace(part, node)
            node = found or _Namespace(self, part, node, source=source)
        return node

    def path(self, node):
        parts = []
        while node is not None and not node.isGlobal():
            parts.append(node.name)
            node = node.parent
        return tuple(reversed(parts))

    # SymbolTable
    def getNamespace(self, name, parent):
        return next((node for node in self.children(parent)
                     if isinstance(node, _Namespace) and node.name == name), None)

    def createNameSpace(self, parent, name, source):
        assert self.getNamespace(name, parent) is None and ' ' not in name
        return _Namespace(self, name, parent, source=source)

    def getChildren(self, symbol):
        return iter(self.children(symbol))


class _CodeUnit:
    def __init__(self, comment=None):
        self.comment = comment

    def getComment(self, _kind):
        return self.comment

    def setComment(self, _kind, text):
        self.comment = text


class _NamingProgram:
    def __init__(self, db, functions, comments=None):
        self.db = db
        self.functions = {f.entry: f for f in functions}
        self.units = {va: _CodeUnit(text) for va, text in (comments or {}).items()}
        self.transactions = []
        space = types.SimpleNamespace(getAddress=ILT._Addr)
        block = ILT._Block(0x140000000, 0x100000, True)
        memory = types.SimpleNamespace(
            getBlock=lambda a: block if block.contains(a.getOffset()) else None)
        fm = types.SimpleNamespace(
            getFunctionAt=lambda a: self.functions.get(a.getOffset()),
            getFunctionContaining=lambda _a: None)
        self.getMemory = lambda: memory
        self.getAddressFactory = lambda: types.SimpleNamespace(
            getDefaultAddressSpace=lambda: space)
        self.getFunctionManager = lambda: fm
        self.getSymbolTable = lambda: db
        self.getListing = lambda: types.SimpleNamespace(
            getCodeUnitAt=lambda a: self.units.get(a.getOffset()),
            getInstructionAt=lambda _a: None)
        self.getGlobalNamespace = lambda: db.global_ns
        self.getCurrentTransactionInfo = lambda: None

    def startTransaction(self, label):
        self.transactions.append(label)
        return len(self.transactions)

    def endTransaction(self, _tx, commit):
        return commit

    def snapshot(self):
        return (sorted((f.entry, self.db.path(f.parent), f.name, f.source)
                       for f in self.functions.values()),
                sorted(self.db.path(n) for n in self.db.nodes
                       if isinstance(n, _Namespace)),
                {va: unit.comment for va, unit in self.units.items()})


@pytest.fixture
def naming(monkeypatch):
    for dotted, attrs in {
            'ghidra.program.model.symbol': {'SourceType': _Source,
                                            'SymbolType': _SymbolType},
            'ghidra.app.cmd.function': {'CreateFunctionCmd': object},
            'ghidra.app.cmd.disassemble': {'DisassembleCommand': object}}.items():
        parts = dotted.split('.')
        for i in range(1, len(parts)):
            parent = '.'.join(parts[:i])
            if not isinstance(sys.modules.get(parent), types.ModuleType):
                monkeypatch.setitem(sys.modules, parent, types.ModuleType(parent))
        module = types.ModuleType(dotted)
        for key, value in attrs.items():
            setattr(module, key, value)
        monkeypatch.setitem(sys.modules, dotted, module)
    monkeypatch.setattr(P, 'resolve_backing_manifest',
                        lambda _program, backing_manifest=None, **_k: {})
    monkeypatch.setattr(P, '_manifest_section_for_va',
                        lambda *_a, **_k: {'executable': True})


def _garbled_path(decorated):
    return tuple(P.split_namespaced(P.legacy_class_name(decorated) + '::Func0')[:-1])


def _earlier_run():
    """A program as the garbled runs left it, and the walk of this run."""
    db = _Db()
    sink_ns = db.namespace(*_garbled_path(SINK))
    other_ns = db.namespace(*_garbled_path(OTHER))
    native_ns = db.namespace(*_garbled_path(NATIVE))
    proc_ns = db.namespace(*_garbled_path(PROC))
    # The first pipeline version created namespaces USER_DEFINED.
    db.namespace(*_garbled_path(MENU)[:2], source=_Source.USER_DEFINED)
    F = 0x140001000
    functions = [
        _Fn(db, F + 0x00, 'Func0', sink_ns),                       # repaired
        _Fn(db, F + 0x10, 'Func1_v2', sink_ns),                    # repaired
        _Fn(db, F + 0x20, 'Func0', native_ns),                     # other slot
        _Fn(db, F + 0x30, None, proc_ns),                          # FUN_ in garbled ns
        _Fn(db, F + 0x40),                                         # plain class
        _Fn(db, F + 0x50, 'Func0', other_ns, _Source.USER_DEFINED),
        _Fn(db, F + 0x60, 'Func1', other_ns, _Source.IMPORTED),
        _Fn(db, F + 0x70, 'Call', native_ns),                      # not a placeholder
        _Fn(db, F + 0x80, '::'.join(_garbled_path(SINK)) + '::Func2'),  # literal
        _Fn(db, F + 0x90, 'FUN_140001090', source=_Source.ANALYSIS),     # shared
        _Fn(db, F + 0xA0),                                         # new template
    ]
    names = P.class_names_for([SINK, OTHER, MENU, NATIVE, PROC, '.?AVProcessor@@'])
    sink, other, native, proc = (names[SINK], names[OTHER], names[NATIVE], names[PROC])
    walk = [
        (F + 0x00, sink + '::Func0'), (F + 0x10, sink + '::Func1'),
        (F + 0x20, native + '::Func3'), (F + 0x30, proc + '::Func0'),
        (F + 0x40, 'Processor::Func0'),
        (F + 0x50, other + '::Func0'), (F + 0x60, other + '::Func1'),
        (F + 0x70, native + '::Func2'), (F + 0x80, sink + '::Func2'),
        (F + 0x90, sink + '::Func3'), (F + 0x90, proc + '::Func1'),
        (F + 0xA0, native + '::Func0'),
    ]
    stale_note = P._SHARED_NOTE + ' | '.join(sorted([
        P.legacy_class_name(SINK) + '::Func3', P.legacy_class_name(PROC) + '::Func1']))
    comments = {F + 0x90: 'keep me\n' + stale_note}
    program = _NamingProgram(db, functions, comments)
    return program, walk, _legacy(SINK, OTHER, MENU, NATIVE, PROC)


def test_rerun_repairs_garbled_slot_names_and_removes_their_empty_namespaces(naming):
    program, walk, legacy = _earlier_run()
    db = program.db
    stats = P.apply_naming(program, walk, None, legacy_names=legacy)

    F = 0x140001000
    named = {f.entry: (db.path(f.parent), f.name, f.source)
             for f in program.functions.values()}
    sink = ('BSTEventSink<PlayerEnableLayerDestroyedEvent>',)
    native = ('BSScript', 'NativeFunction1<TESObjectCELL,bool,TESObjectCELL*>')
    assert named[F + 0x00] == (sink, 'Func0', _Source.ANALYSIS)
    assert named[F + 0x10] == (sink, 'Func1', _Source.ANALYSIS)
    assert named[F + 0x80] == (sink, 'Func2', _Source.ANALYSIS)
    assert named[F + 0x30] == (('BSTEventSource<ExperienceMeterDisplayEvent>',
                                'Processor'), 'Func0', _Source.ANALYSIS)
    assert named[F + 0x40] == (('Processor',), 'Func0', _Source.ANALYSIS)
    assert named[F + 0xA0] == (native, 'Func0', _Source.ANALYSIS)
    # Left alone: another slot, USER_DEFINED, IMPORTED, a real name, shared.
    assert named[F + 0x20] == (_garbled_path(NATIVE), 'Func0', _Source.ANALYSIS)
    assert named[F + 0x50] == (_garbled_path(OTHER), 'Func0', _Source.USER_DEFINED)
    assert named[F + 0x60] == (_garbled_path(OTHER), 'Func1', _Source.IMPORTED)
    assert named[F + 0x70] == (_garbled_path(NATIVE), 'Call', _Source.ANALYSIS)
    assert named[F + 0x90][1] == 'FUN_140001090'
    assert stats['repaired'] == 3 and stats['renamed'] == 3
    assert stats['already_named'] == 4 and stats['errors'] == 0

    # The shared-claims note is rewritten in place, never duplicated.
    assert program.units[F + 0x90].comment == 'keep me\n' + P._SHARED_NOTE + \
        'BSTEventSink<PlayerEnableLayerDestroyedEvent>::Func3 | ' \
        'BSTEventSource<ExperienceMeterDisplayEvent>::Processor::Func1'
    assert stats['comments_repaired'] == 1

    spaces = {db.path(n) for n in db.nodes if isinstance(n, _Namespace)}
    # SINK's garbled chain below T_BSTEventSink (3) and PROC's below the real
    # Processor namespace (4) emptied and went.
    assert stats['namespaces_removed'] == 7
    assert not any(path[:2] == _garbled_path(SINK)[:2] for path in spaces)
    assert not any(path[:2] == ('Processor', 'T_BSTEventSource') for path in spaces)
    # Kept: T_BSTEventSink (still holds OTHER and MENU), OTHER's chain (3,
    # USER_DEFINED / IMPORTED functions), NATIVE's chain (6, functions the
    # walk does not repair) and MENU's empty USER_DEFINED namespace.
    assert stats['garbled_namespaces_kept'] == 11
    assert _garbled_path(OTHER) in spaces and _garbled_path(NATIVE) in spaces
    assert _garbled_path(MENU)[:2] in spaces
    assert ('Processor',) in spaces and sink in spaces and native in spaces

    # A second run finds nothing left to repair.
    again = P.apply_naming(program, walk, None, legacy_names=legacy)
    assert again['repaired'] == again['renamed'] == 0
    assert again['namespaces_removed'] == again['comments_repaired'] == 0


def test_owner_approved_repair_also_takes_user_defined_garbled_names(naming):
    program, walk, legacy = _earlier_run()
    db = program.db
    stats = P.apply_naming(program, walk, None, legacy_names=legacy, repair_user_defined=True)
    F = 0x140001000
    named = {f.entry: (db.path(f.parent), f.name, f.source)
             for f in program.functions.values()}
    other = P.class_names_for([OTHER])[OTHER]
    # The USER_DEFINED garbled slot name is repaired now; IMPORTED never is.
    assert named[F + 0x50] == (tuple(P.split_rendered(other + '::Func0')[:-1]), 'Func0',
                               _Source.ANALYSIS)
    assert named[F + 0x60] == (_garbled_path(OTHER), 'Func1', _Source.IMPORTED)
    assert stats['repaired'] == 4 and stats['errors'] == 0
    # MENU's empty USER_DEFINED garbled namespace goes as well.
    spaces = {db.path(n) for n in db.nodes if isinstance(n, _Namespace)}
    assert _garbled_path(MENU)[:2] not in spaces


def test_dry_run_counts_the_repair_without_touching_the_program(naming):
    program, walk, legacy = _earlier_run()
    before = program.snapshot()
    dry = P.apply_naming(program, walk, None, dry_run=True, legacy_names=legacy)
    assert program.snapshot() == before and program.transactions == []

    real_program, walk, legacy = _earlier_run()
    real = P.apply_naming(real_program, walk, None, legacy_names=legacy)
    for key in ('repaired', 'renamed', 'already_named', 'comments_repaired',
                'namespaces_removed', 'garbled_namespaces_kept'):
        assert dry[key] == real[key], key


def test_without_template_classes_naming_is_exactly_as_before(naming):
    db = _Db()
    F = 0x140001000
    functions = [_Fn(db, F), _Fn(db, F + 0x10), _Fn(db, F + 0x20, 'Func0',
                                                     db.namespace('T_Old', '_'))]
    program = _NamingProgram(db, functions)
    walk = [(F, 'Actor::Func0'), (F + 0x10, 'Scaleform::GFx::Value::Func2'),
            (F + 0x20, 'Actor::Func1')]
    stats = P.apply_naming(program, walk, None, legacy_names={})
    named = {f.entry: (db.path(f.parent), f.name) for f in functions}
    assert named[F] == (('Actor',), 'Func0')
    assert named[F + 0x10] == (('Scaleform', 'GFx', 'Value'), 'Func2')
    assert named[F + 0x20] == (('T_Old', '_'), 'Func0')
    assert stats['renamed'] == 2 and stats['already_named'] == 1
    assert stats['repaired'] == stats['namespaces_removed'] == 0


def test_a_namespace_that_still_holds_a_label_is_kept(naming):
    db = _Db()
    sink_ns = db.namespace(*_garbled_path(SINK))
    F = 0x140001000
    functions = [_Fn(db, F, 'Func0', sink_ns)]
    label = _Fn(db, F + 0x500, 'VTABLE_marker', sink_ns, _Source.ANALYSIS)
    program = _NamingProgram(db, functions)
    sink = P.demangle_class(SINK)
    for dry_run in (True, False):
        stats = P.apply_naming(program, [(F, sink + '::Func0')], None,
                               dry_run=dry_run, legacy_names=_legacy(SINK))
        assert stats['repaired'] == 1
        assert stats['namespaces_removed'] == 0
        assert stats['garbled_namespaces_kept'] == 4
    assert label.parent is sink_ns and not sink_ns.deleted
