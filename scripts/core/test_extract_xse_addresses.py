"""Script-extender address tables: source reading, binary checks, audit."""

import csv
import struct
from pathlib import Path

import pytest

import extract_xse_addresses as X


# ---------------------------------------------------------------------------
# Synthetic checkouts
# ---------------------------------------------------------------------------

VERSION_H = """\
#pragma once
#define MAKE_EXE_VERSION_EX(major, minor, build, sub)\t((((major) & 0xFF) << 24) | (((minor) & 0xFF) << 16) | (((build) & 0xFFF) << 4) | ((sub) & 0xF))
#define MAKE_EXE_VERSION(major, minor, build)\t\t\tMAKE_EXE_VERSION_EX(major, minor, build, 0)
#define RUNTIME_VERSION_1_6_1170\tMAKE_EXE_VERSION(1, 6, 1170)
#define RUNTIME_VERSION_1_7_104\tMAKE_EXE_VERSION(1, 7, 104)\t// 0x01070680
// #define CURRENT_RELEASE_RUNTIME RUNTIME_VERSION_1_6_1170
#define CURRENT_RELEASE_RUNTIME\t\tRUNTIME_VERSION_1_7_104
"""

CMAKE = """\
set(RUNTIME_VERSION_MAJOR 1)
set(RUNTIME_VERSION_MINOR 7)
set(RUNTIME_VERSION_PATCH 104)
"""

UTILITIES_H = """\
#pragma once
#define MEMBER_FN_PREFIX(className)\ttypedef className _MEMBER_FN_BASE_TYPE
#define DEFINE_MEMBER_FN(functionName, retnType, address, ...)\t\\
\tstatic const std::uintptr_t functionName##_Address = address;
"""


def make_tree(root: Path, files: dict, version_h: str = VERSION_H,
              cmake: str = CMAKE) -> Path:
    (root / 'skse64_common').mkdir(parents=True, exist_ok=True)
    (root / 'skse64').mkdir(parents=True, exist_ok=True)
    (root / 'cmake').mkdir(parents=True, exist_ok=True)
    (root / 'skse64_common' / 'skse_version.h').write_text(version_h)
    (root / 'skse64_common' / 'Utilities.h').write_text(UTILITIES_H)
    (root / 'cmake' / 'versioning.cmake').write_text(cmake)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def extract(tmp_path, files):
    tree = X.identify_tree(make_tree(tmp_path / 'skse64', files))
    return X.extract(tree)


def by_name(extraction):
    return {d.name: d for d in extraction.decls}


def reasons(extraction):
    return {(r.name, r.reason) for r in extraction.rejects}


def test_runtime_version_is_read_from_the_live_header(tmp_path):
    tree = X.identify_tree(make_tree(tmp_path / 't', {}))
    assert tree.extender.name == 'skse64'
    assert tree.runtime == (1, 7, 104) and tree.runtime_type == 0
    assert X.release_defines(tree)['RUNTIME_VERSION'] == '0x01070680'


def test_runtime_version_disagreeing_with_cmake_is_refused(tmp_path):
    root = make_tree(tmp_path / 't', {}, cmake=CMAKE.replace('104', '99'))
    with pytest.raises(X.XSEError, match='cmake builds'):
        X.identify_tree(root)


def test_runtime_macro_must_spell_its_version(tmp_path):
    bad = VERSION_H.replace('MAKE_EXE_VERSION(1, 7, 104)', 'MAKE_EXE_VERSION(1, 7, 105)')
    with pytest.raises(X.XSEError, match='does not spell'):
        X.identify_tree(make_tree(tmp_path / 't', {}, version_h=bad))


def test_reloc_declarations_are_typed_and_scoped(tmp_path):
    ex = extract(tmp_path, {'skse64/GameForms.cpp': """
typedef TESForm * (* _LookupFormByID)(UInt32 id);
RelocAddr <_LookupFormByID> LookupFormByID(0x001E5860);
RelocPtr <DataHandler *> g_dataHandler(0x0219DED8);
RelocAddr <uintptr_t> Foo_Vtable(0x01938280);
RelocAddr <char *> g_gameVersion = 0x01802510;
RelocAddr <uintptr_t> NewGame_Enter(0x00959160 + 0x59);
extern RelocAddr <_LookupFormByID> Declared;
RelocAddr<TESForm::_GetFormByNumericID> TESForm::GetFormByNumericID(0x005DEF30);
RelocPtr <INISettingCollection *> SettingT<INISettingCollection>::pCollection(0x06202A48);
namespace Workshop { RelocAddr<_Scrap> ScrapReference(0x00393F30); }
"""})
    names = by_name(ex)
    assert names['LookupFormByID'].rva == 0x001E5860
    assert names['LookupFormByID'].hint == 'func'
    assert names['g_dataHandler'].hint == 'data'
    assert names['Foo_Vtable'].hint == 'untyped'
    assert names['g_gameVersion'].hint == 'data'
    assert 'TESForm::GetFormByNumericID' in names
    assert 'SettingT<INISettingCollection>::pCollection' in names
    assert 'Workshop::ScrapReference' in names
    assert ('NewGame_Enter', 'offset-expression') in reasons(ex)
    assert 'Declared' not in names and ex.stats['declaration-only'] == 1
    assert names['LookupFormByID'].location == 'skse64/GameForms.cpp:3'


def test_only_live_release_code_is_read(tmp_path):
    ex = extract(tmp_path, {'skse64/Live.cpp': """
// RelocAddr <_A> InComment(0x00001000);
/* RelocAddr <_A> InBlock(0x00001010); */
#if 0
RelocAddr <_A> InIfZero(0x00001020);
#endif
#ifdef _DEBUG
RelocAddr <_A> InDebug(0x00001030);
#else
RelocAddr <_A> InRelease(0x00001040);
#endif
#ifdef RUNTIME
RelocAddr <_A> InRuntime(0x00001050);
#endif
#ifdef EDITOR
RelocAddr <_A> InEditor(0x00001060);
#endif
const char * s = "RelocAddr <_A> InString(0x00001070);";
"""})
    assert set(by_name(ex)) == {'InRelease', 'InRuntime'}


def test_member_functions_take_their_class(tmp_path):
    ex = extract(tmp_path, {'skse64/GameTypes.h': """
class StringCache
{
public:
\tstruct Ref
\t{
\t\tMEMBER_FN_PREFIX(Ref);
\t\tDEFINE_MEMBER_FN(ctor, Ref *, 0x00EB0F90, const char * buf);
\t\tDEFINE_MEMBER_FN(Set, std::pair<int, int>, 0x00EB1120, const char * buf);
\t};
};
namespace NS {
class Material
{
\tMEMBER_FN_PREFIX(Material);
\tDEFINE_MEMBER_FN(CopyFrom, void, 0x015237E0, Material * other);
};
class MaterialEye : public Material
{
\tDEFINE_MEMBER_FN(dtor, void, 0x015251A0);
\tDEFINE_MEMBER_FN_1(Update, void, 0x016388A0, float);
};
}
class Odd
{
\tMEMBER_FN_PREFIX(Other);
\tDEFINE_MEMBER_FN(Load, void, 0x016BBDE0, void * stream);
};
DEFINE_MEMBER_FN_0(Loose, void, 0x00001000);
"""})
    names = by_name(ex)
    assert names['StringCache::Ref::ctor'].rva == 0x00EB0F90
    assert names['StringCache::Ref::Set'].rva == 0x00EB1120   # comma in the type
    assert 'NS::Material::CopyFrom' in names
    assert names['NS::MaterialEye::dtor'].rva == 0x015251A0  # inherited prefix
    assert 'NS::MaterialEye::Update' in names
    assert ('Load', 'member-fn-prefix-names-other-class:Other') in reasons(ex)
    assert ('Loose', 'member-fn-outside-class') in reasons(ex)


def test_function_locals_keep_their_name_or_get_scoped(tmp_path):
    ex = extract(tmp_path, {'skse64/Locals.cpp': """
BSTaskPool * BSTaskPool::GetSingleton()
{
\tstatic RelocPtr<BSTaskPool*> g_taskPool(0x03242650);
\treturn *g_taskPool;
}
class UI
{
\tstatic UI * GetSingleton() { RelocPtr<UI*> singleton(0x05FE1900); return *singleton; }
};
TESObjectREFR * GetSnapped(const TESObjectREFR & a)
{
\tusing func_t = decltype(&GetSnapped);
\tRelocAddr <func_t> func(0x003BE400);
\treturn func(a);
}
"""})
    names = by_name(ex)
    assert names['g_taskPool'].note == 'local-in:BSTaskPool::GetSingleton'
    assert names['UI::GetSingleton::singleton'].rva == 0x05FE1900
    assert ('func', 'generic-local-name') in reasons(ex)


def test_event_source_macros_name_their_getter(tmp_path):
    ex = extract(tmp_path, {'skse64/GameEvents.h': """
template<typename EventT> BSTEventSource<EventT>* GetEventSource() { };
#define DECLARE_EVENT_SOURCE(Event, address) \\
template<> inline BSTEventSource<Event> * GetEventSource() \\
{ \\
    typedef BSTEventSource<Event> * (*_GetEventSource)(); \\
    RelocAddr<_GetEventSource> GetEventSource(address); \\
    return GetEventSource(); \\
}
#define DECLARE_EVENT_SOURCE_EX(Event, address) \\
template<> inline BSTEventSource<Event> * GetEventSource() \\
{ \\
RelocPtr<BSTEventSource<Event>> es(address); \\
return es.getPtr(); \\
}
#define MYSTERY(name, address) RelocAddr<_X> name(address);
DECLARE_EVENT_SOURCE(Activation::Event, 0x00603C30)
//DECLARE_EVENT_SOURCE(Dead, 0x01984830)
DECLARE_EVENT_SOURCE_EX(ActorKill::Event, 0x05981E70)
MYSTERY(Hidden, 0x00001000)
"""})
    names = by_name(ex)
    getter = names['GetEventSource<Activation::Event>']
    assert (getter.rva, getter.hint, getter.no_args) == (0x00603C30, 'func', True)
    assert names['GetEventSource<ActorKill::Event>::es'].hint == 'data'
    assert ('MYSTERY', 'unhandled-address-macro') in reasons(ex)
    assert not any('Dead' in n for n in names)
    assert len([d for d in ex.decls if d.origin.startswith('reloc')]) == 0


def test_rtti_tables_are_read(tmp_path):
    ex = extract(tmp_path, {'skse64/GameRTTI.inl': """
const void * RTTI_Actor = (void *)0x020DF628;
const void * RTTI_ActiveEffect__ForEachHitEffectVisitor = (void *)0x02103800;
""", 'skse64/NiRTTI.cpp': """
const NiRTTI *\tNiRTTI_BSFadeNode = (NiRTTI *)0x021A3E10;
const RVA_NiRTTI *\tNiRTTI_NiNode = (RVA_NiRTTI *)0x030EB430;
"""})
    names = by_name(ex)
    assert names['RTTI_Actor'].rva == 0x020DF628
    assert names['RTTI_ActiveEffect__ForEachHitEffectVisitor'].origin == 'rtti'
    assert names['NiRTTI_BSFadeNode'].rva == 0x021A3E10
    assert names['NiRTTI_NiNode'].rva == 0x030EB430


def test_fnptr_typedefs_record_whether_they_take_arguments():
    types = X.collect_fnptr_types("""
typedef EventDispatcherList*(*_GetEventDispatcherList)();
typedef void (__fastcall * _SetIt)(int value);
typedef bool (TESForm::*_Member)();
typedef NiPoint3 (*_ByValue)(void);
using _Alias = Foo * (*)(void);
using func_t = decltype(&Something);
""")
    assert types == {'_GetEventDispatcherList': True, '_SetIt': False,
                     '_Member': False, '_ByValue': False, '_Alias': True,
                     'func_t': False}


def test_reloc_type_classification():
    fn = {'_Fn': False}
    assert X.classify_reloc_type('RelocAddr', 'TESForm::_Fn', fn) == 'func'
    assert X.classify_reloc_type('RelocAddr', 'void (*)(int)', fn) == 'func'
    assert X.classify_reloc_type('RelocAddr', 'uintptr_t', fn) == 'untyped'
    assert X.classify_reloc_type('RelocAddr', 'void *', fn) == 'untyped'
    assert X.classify_reloc_type('RelocAddr', 'UInt32 *', fn) == 'data'
    assert X.classify_reloc_type('RelocAddr', 'Unknown', fn) == 'untyped'
    assert X.classify_reloc_type('RelocPtr', '_Fn', fn) == 'data'


def test_literal_address_refuses_expressions():
    assert X.literal_address(' 0x001E5860 ') == (0x001E5860, '')
    assert X.literal_address('(uintptr_t)0x10') == (0x10, '')
    assert X.literal_address('0x10 + 0x8') == (None, 'offset-expression')
    assert X.literal_address('kAddress') == (None, 'non-literal-address')
    assert X.literal_address('0') == (None, 'zero-address')


# ---------------------------------------------------------------------------
# Synthetic AMD64 executable
# ---------------------------------------------------------------------------

IMAGE_BASE = 0x140000000
TEXT, RDATA, PDATA, DATA = 0x1000, 0x2000, 0x3000, 0x4000
TD_FOO, COL, CLASS_DESC, VTABLE = 0x2100, 0x2180, 0x2140, 0x2208
NIRTTI_A, NIRTTI_B = 0x4000, 0x4010


def _section(name, rva, raw_offset, chars, size=0x400):
    return struct.pack('<8sIIIIIIHHI', name.ljust(8, b'\0'), size, rva, size,
                       raw_offset, 0, 0, 0, 0, chars)


def build_pe(path: Path, version=(1, 7, 104, 0)) -> str:
    """.text 0x1000 (getter @0x1000, chained fragment @0x1040, rcx reader
    @0x1080, leaf without .pdata @0x1100), .rdata 0x2000 (unwind info, RTTI
    TypeDescriptor ``Foo``, its COL and vtable, version resource), .pdata
    0x3000, .data 0x4000 (two zeroed NiRTTI objects, only A referenced)."""
    data = bytearray(0x1400)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, 0x8664, 4, 0x5F000000, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into('<H', data, opt, 0x20B)
    struct.pack_into('<Q', data, opt + 24, IMAGE_BASE)
    struct.pack_into('<I', data, opt + 56, 0x5000)
    struct.pack_into('<I', data, opt + 108, 16)
    functions = [(0x1000, 0x1040, 0x2000), (0x1040, 0x1080, 0x2010),
                 (0x1080, 0x10C0, 0x2000)]
    struct.pack_into('<II', data, opt + 112 + 3 * 8, PDATA, 12 * len(functions))
    sh = opt + 0xF0
    data[sh:sh + 40] = _section(b'.text', TEXT, 0x400, 0x60000020)
    data[sh + 40:sh + 80] = _section(b'.rdata', RDATA, 0x800, 0x40000040)
    data[sh + 80:sh + 120] = _section(b'.pdata', PDATA, 0xC00, 0x40000040)
    data[sh + 120:sh + 160] = _section(b'.data', DATA, 0x1000, 0xC0000040)

    def put(rva, blob):
        for start, raw in ((TEXT, 0x400), (RDATA, 0x800), (PDATA, 0xC00), (DATA, 0x1000)):
            if start <= rva < start + 0x400:
                data[raw + rva - start:raw + rva - start + len(blob)] = blob
                return
        raise AssertionError(hex(rva))

    put(TEXT, b'\xCC' * 0x400)
    # 0x1000: lea rax, [rip + NiRTTI_A]; ret  -- a no-argument getter
    put(0x1000, b'\x48\x8D\x05' + struct.pack('<i', NIRTTI_A - (0x1000 + 7)) + b'\xC3')
    put(0x1080, b'\x48\x8B\x01\xC3')            # mov rax, [rcx]; ret
    put(0x1100, b'\x31\xC0\xC3')                # leaf: xor eax, eax; ret
    put(0x2000, bytes([0x01, 0, 0, 0]))
    put(0x2010, bytes([0x21, 0, 0, 0]) + struct.pack('<III', 0x1000, 0x1040, 0x2000))
    put(TD_FOO, struct.pack('<QQ', 0, 0) + b'.?AVFoo@@\0')
    put(COL, struct.pack('<6I', 1, 0, 0, TD_FOO, CLASS_DESC, COL))
    put(VTABLE - 8, struct.pack('<Q', IMAGE_BASE + COL))
    major, minor, build, sub = version
    put(0x2300, b'\xbd\x04\xef\xfe' + struct.pack(
        '<III', 0x00010000, (major << 16) | minor, (build << 16) | sub))
    for k, row in enumerate(functions):
        put(PDATA + 12 * k, struct.pack('<III', *row))
    path.write_bytes(bytes(data))
    return str(path)


@pytest.fixture
def layout(tmp_path):
    return X.load_layout(build_pe(tmp_path / 'SkyrimSE.exe'))


def _tree():
    return X.SourceTree(Path('.'), X.EXTENDERS[0], (1, 7, 104))


def _table(decls, layout):
    extraction = X.Extraction(_tree(), decls=list(decls))
    return X.build_table(extraction, layout)


def _decl(rva, name, hint, origin='reloc-addr', no_args=False):
    return X.Decl(rva, name, hint, origin, 'skse64/x.h:1', no_args=no_args)


def _rows(table):
    return {(r.rva, r.name): r.kind for r in table.rows}


def _rejected(table):
    return {(r.rva, r.name): r.reason for r in table.rejects}


def test_layout_reads_version_pdata_and_chained_fragments(layout):
    assert layout.version == (1, 7, 104, 0)
    assert layout.starts == {0x1000, 0x1080}            # 0x1040 is chained
    assert layout.range_begins == [0x1000, 0x1040, 0x1080]
    assert X.containing_range(layout, 0x1020) == 0x1000
    assert X.containing_range(layout, 0x1040) is None
    assert X.containing_range(layout, 0x10A0) == 0x1080


def test_func_rows_need_a_pdata_start(layout):
    table = _table([
        _decl(0x1080, 'Start', 'func'),
        _decl(0x1020, 'Interior', 'func'),
        _decl(0x1040, 'Fragment', 'func'),
        _decl(0x1100, 'Leaf', 'func'),
        _decl(0x2100, 'InData', 'func'),
        _decl(0x9000, 'Outside', 'func'),
    ], layout)
    assert _rows(table) == {(0x1080, 'Start'): 'func', (0x1100, 'Leaf'): 'label'}
    leaf = next(r for r in table.rows if r.name == 'Leaf')
    assert leaf.evidence == 'skse64 skse64/x.h:1;no-pdata-entry'
    rejected = _rejected(table)
    assert rejected[(0x1020, 'Interior')] == 'inside-function:0x00001000'
    assert rejected[(0x1040, 'Fragment')] == 'chained-fragment'
    assert rejected[(0x2100, 'InData')] == 'func-in-data-section:.rdata'
    assert rejected[(0x9000, 'Outside')] == 'outside-image'


def test_data_rows_need_a_non_executable_section(layout):
    table = _table([
        _decl(0x4020, 'g_global', 'data', 'reloc-ptr'),
        _decl(0x1100, 'g_inCode', 'data', 'reloc-ptr'),
        _decl(0x4030, 'kSomething_Data', 'untyped'),
        _decl(0x1080, 'kHook_Base', 'untyped'),
    ], layout)
    assert _rows(table) == {(0x4020, 'g_global'): 'label',
                            (0x4030, 'kSomething_Data'): 'label'}
    rejected = _rejected(table)
    assert rejected[(0x1100, 'g_inCode')] == 'data-in-executable-section'
    assert rejected[(0x1080, 'kHook_Base')] == 'untyped-code-address'


def test_rtti_nirtti_and_vtable_labels_are_checked_in_the_binary(layout):
    table = _table([
        _decl(TD_FOO, 'RTTI_Foo', 'data', 'rtti'),
        _decl(TD_FOO, 'RTTI_Bar', 'data', 'rtti'),
        _decl(0x2240, 'RTTI_Nothing', 'data', 'rtti'),
        _decl(NIRTTI_A, 'NiRTTI_A', 'data', 'rtti'),
        _decl(NIRTTI_B, 'NiRTTI_B', 'data', 'rtti'),
        _decl(VTABLE, 's_FooVtbl', 'untyped'),
        _decl(VTABLE, 'Bar_Vtable', 'untyped'),
        _decl(0x2250, 'Baz_Vtable', 'untyped'),
    ], layout)
    rows = {r.name: r for r in table.rows}
    assert rows['RTTI_Foo'].evidence.endswith('rtti-confirmed')
    assert rows['NiRTTI_A'].evidence.endswith('nirtti-code-referenced')
    assert rows['s_FooVtbl'].evidence.endswith('vtable-confirmed')
    assert rows['Bar_Vtable'].evidence.endswith('vtable-col-class:.?AVFoo@@')
    rejected = _rejected(table)
    assert rejected[(TD_FOO, 'RTTI_Bar')].startswith('rtti-mismatch')
    assert rejected[(0x2240, 'RTTI_Nothing')].startswith('rtti-no_col')
    assert rejected[(NIRTTI_B, 'NiRTTI_B')].startswith('nirtti-unreferenced')
    assert rejected[(0x2250, 'Baz_Vtable')].startswith('not-an-rtti-vtable')


def test_no_argument_getters_must_not_read_argument_registers(layout):
    pytest.importorskip('capstone')
    table = _table([
        _decl(0x1000, 'GetEventSource<Good>', 'func', 'macro:X', no_args=True),
        _decl(0x1080, 'GetEventSource<Bad>', 'func', 'macro:X', no_args=True),
    ], layout)
    good = next(r for r in table.rows if r.name == 'GetEventSource<Good>')
    assert good.evidence.endswith('takes-no-arguments')
    assert _rejected(table)[(0x1080, 'GetEventSource<Bad>')].startswith(
        'signature-mismatch')


def test_reads_argument_register_shapes():
    pytest.importorskip('capstone')
    assert X.reads_argument_register(b'\x48\x8B\x01\xC3', 0x1000) == 'rcx'
    assert X.reads_argument_register(b'\x31\xC9\x48\x8B\x01\xC3', 0x1000) == ''
    assert X.reads_argument_register(b'\x4C\x89\x4C\x24\x20\xC3', 0x1000) == 'r9'
    assert X.reads_argument_register(b'', 0x1000) is None


def test_names_at_one_rva_conflict_unless_one_qualifies_the_other(layout):
    table = _table([
        _decl(0x1080, 'SetCameraState', 'func'),
        _decl(0x1080, 'TESCamera::SetCameraState', 'func', 'member-fn'),
        _decl(0x1000, 'A::One', 'func'),
        _decl(0x1000, 'B::Two', 'func'),
        _decl(0x4020, 'g_twice', 'data', 'reloc-ptr'),
        _decl(0x4028, 'g_twice', 'data', 'reloc-ptr'),
    ], layout)
    assert _rows(table) == {(0x1080, 'TESCamera::SetCameraState'): 'func'}
    rejected = _rejected(table)
    assert rejected[(0x1000, 'A::One')].startswith('conflicting-func-names')
    assert rejected[(0x4020, 'g_twice')].startswith('name-at-several-rvas')
    assert table.stats['merged-unqualified-alias'] == 1


def test_unverified_tables_keep_typed_rows_only():
    table = _table([
        _decl(0x1000, 'Func', 'func'),
        _decl(0x4000, 'g_data', 'data', 'reloc-ptr'),
        _decl(0x4010, 'Hook_Base', 'untyped'),
    ], None)
    assert _rows(table) == {(0x1000, 'Func'): 'func', (0x4000, 'g_data'): 'label'}
    assert _rejected(table)[(0x4010, 'Hook_Base')] == 'untyped-unverified'
    assert table.directory == 'unverified-skyrim-1.7.104'
    assert table.exe_sha256 == 'unverified-1.7.104'


def test_rendered_table_follows_the_name_table_contract(layout):
    table = _table([_decl(0x1080, 'Start', 'func'),
                    _decl(0x4020, 'g_global', 'data', 'reloc-ptr')], layout)
    table.tree.commit, table.tree.describe = 'ab' * 20, 'v2.3.1'
    text = X.render_table(table)
    lines = text.split('\n')
    assert lines[:4] == ['# bgs-name-table v1',
                         '# exe_sha256=' + layout.sha256,
                         '# source=xse',
                         '# generator=extract_xse_addresses.py skse64 v2.3.1 ' + 'ab' * 20]
    body = [line for line in lines if line and not line.startswith('#')]
    assert body == ['rva,name,kind,evidence',
                    '0x00001080,Start,func,skse64 skse64/x.h:1',
                    '0x00004020,g_global,label,skse64 skse64/x.h:1']
    assert '\r' not in text


def test_pairing_requires_the_exact_runtime(tmp_path):
    tree = _tree()
    same = X.load_layout(build_pe(tmp_path / 'SkyrimSE.exe'))
    (tmp_path / 'other').mkdir()
    older = X.load_layout(build_pe(tmp_path / 'other' / 'SkyrimSE.exe', (1, 6, 1170, 0)))
    (tmp_path / 'f4').mkdir()
    other_game = X.load_layout(build_pe(tmp_path / 'f4' / 'Fallout4.exe'))
    assert X.pair_layout(tree, [older, other_game]) is None
    assert X.pair_layout(tree, [older, same, other_game]) is same


# ---------------------------------------------------------------------------
# Audit and command line
# ---------------------------------------------------------------------------

def _importer(path: Path, symbols: str) -> Path:
    path.write_text(
        "VERSION = '17104'\n"
        "VERSION_KEYS = {'17104': ('17104', 'ai')}\n"
        "TARGET_MANIFESTS = _json_target.loads('[{\"file_name\":"
        "\"SkyrimSE.exe.unpacked.exe\",\"file_version\":[1,7,104,0]}]')\n"
        "SYMBOLS = _json_sym.loads('" + symbols + "')\n"
        "FALLBACK_SYMBOLS = _json.loads('[]')\n", encoding='utf-8')
    return path


def test_audit_compares_with_importer_names(tmp_path):
    importer = _importer(tmp_path / 'CommonLibImport_T.py', (
        '[{"n":"RE::Same::Name","t":"func","17104":4096},'
        '{"n":"Foo::Foo","t":"func","17104":4112},'
        '{"n":"Other::Leaf","t":"func","17104":4128},'
        '{"n":"Totally::Different(int,bool)","t":"func","17104":4144},'
        '{"n":"Thing::Func12","t":"func","17104":4160},'
        '{"n":"Moved","t":"func","17104":8192},'
        '{"n":"Rejected","t":"func","17104":4192,"rejected_offsets":{"17104":"label"}}]'))
    rows = [X.Row(0x1000, 'Same::Name', 'func', ''),
            X.Row(0x1010, 'Foo::ctor', 'func', ''),
            X.Row(0x1020, 'Mine::Leaf', 'func', ''),
            X.Row(0x1030, 'Mine::Else', 'func', ''),
            X.Row(0x1040, 'Thing::Real', 'func', ''),
            X.Row(0x1050, 'Moved', 'func', ''),
            X.Row(0x1060, 'Rejected', 'func', ''),
            X.Row(0x1070, 'Unknown', 'func', '')]
    table = X.Table(_tree(), None, rows, [], X.Counter())
    name, counts, details = X.run_audit(table, [importer])
    assert name == 'CommonLibImport_T.py'
    got = {row.name: category for row, category, _at in details}
    assert got == {'Same::Name': 'same', 'Foo::ctor': 'convention',
                   'Mine::Leaf': 'same-leaf', 'Mine::Else': 'differs',
                   'Thing::Real': 'importer-placeholder',
                   'Moved': 'name-elsewhere', 'Rejected': 'importer-none',
                   'Unknown': 'importer-none'}
    assert counts[('func', 'same')] == 1
    differs = next(at for row, c, at in details if c == 'differs')
    assert differs == ['Totally::Different']       # parameter list stripped


def test_convention_forms():
    assert 'VTABLE_ExtraHealth' in X.convention_forms('s_ExtraHealthVtbl')
    assert 'VTABLE_BowDrawnHandler' in X.convention_forms('BowDrawnHandler_Vtable')
    assert 'Activation::Event::GetEventSource' in X.convention_forms(
        'GetEventSource<Activation::Event>')
    assert 'A::~A' in X.convention_forms('A::dtor')
    assert 'UI::Singleton' in X.convention_forms('UI::GetSingleton::singleton')
    assert X.strip_re('RE::A::B(int,char*)') == 'A::B'
    assert X.strip_re('A::operator()') == 'A::operator()'


def test_command_line_writes_verified_and_unverified_tables(tmp_path):
    pytest.importorskip('capstone')
    tree = make_tree(tmp_path / 'skse', {'skse64/GameAPI.cpp': """
typedef int (*_Get)();
RelocAddr <_Get> GetThing(0x00001000);
RelocPtr <Main*> g_main(0x00004020);
"""})
    other = make_tree(tmp_path / 'skse-old', {'skse64/GameAPI.cpp': """
RelocPtr <Main*> g_main(0x00004028);
"""}, version_h=VERSION_H.replace('CURRENT_RELEASE_RUNTIME\t\tRUNTIME_VERSION_1_7_104',
                                  'CURRENT_RELEASE_RUNTIME\t\tRUNTIME_VERSION_1_6_1170'),
        cmake=CMAKE.replace('7)', '6)').replace('104', '1170'))
    exe = build_pe(tmp_path / 'SkyrimSE.exe')
    out, evidence = tmp_path / 'name_tables', tmp_path / 'evidence'
    assert X.main([str(tree), str(other), '--exe', exe, '--out-dir', str(out),
                   '--evidence-dir', str(evidence)]) == 0
    sha12 = X.load_layout(exe).sha256[:12]
    verified = (out / sha12 / 'xse.csv').read_text(encoding='utf-8')
    rows = list(csv.reader(l for l in verified.splitlines() if not l.startswith('#')))
    assert rows[1:] == [
        ['0x00001000', 'GetThing', 'func', 'skse64 skse64/GameAPI.cpp:3;takes-no-arguments'],
        ['0x00004020', 'g_main', 'label', 'skse64 skse64/GameAPI.cpp:4']]
    unverified = (out / 'unverified-skyrim-1.6.1170' / 'xse.csv').read_text(encoding='utf-8')
    assert '# exe_sha256=unverified-1.6.1170\n' in unverified
    assert '0x00004028,g_main,label,' in unverified
    assert (evidence / (sha12 + '.rejects.csv')).is_file()
