from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import extract_wrapper_targets as ewt
from dump_fnv_anchors import (build_anchors, classify_symbol,
                              load_ghidra_functions)
from extract_wrapper_targets import (EVIDENCE, RUNTIME_DEFINES, SourceRoot,
                                     eval_pp, extract, load_wrapper_targets,
                                     preprocess, strip_source, write_output)


def _names(result):
    return {va: name for va, name, _loc in result.rows}


def _tree(tmp_path, files, label='src'):
    root = tmp_path / label
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
    return SourceRoot(label, root)


def test_strip_source_keeps_offsets_and_blanks_comments_strings_and_asm():
    text = ('int a; // ThisCall(0x401000, this)\n'
            'const char *s = "ThisCall(0x401000)"; /* {\n } */\n'
            "char c = '{'; int n = 1'000;\n"
            '__asm { mov eax, 0x401000 ; don\'t }\n'
            'int b;\n')
    out = strip_source(text)
    assert len(out) == len(text)
    assert out.count('\n') == text.count('\n')
    assert 'ThisCall' not in out and "don't" not in out
    assert out.count('{') == 1 and out.count('}') == 1     # asm braces stay
    assert 'int b;' in out and "1'000" in out


def test_preprocessor_reads_only_the_release_runtime_branch():
    code = ('#if RUNTIME\nruntime_a\n#elif EDITOR\neditor_a\n#endif\n'
            '#ifdef EDITOR\neditor_b\n#else\nruntime_b\n#endif\n'
            '#if _DEBUG && NVSE_CORE\ndebug_c\n#endif\n'
            '#if 0\nzero\n#else\nlive_d\n#endif\n'
            '#if FUNCLIKE(1)\nunknown_e\n#else\nunknown_else_e\n#endif\n'
            '#define FUNCLIKE(x) x\n')
    pre = preprocess(code, RUNTIME_DEFINES)
    live = pre.code.split()
    assert live == ['runtime_a', 'runtime_b', 'live_d']
    assert pre.unevaluated == 1        # undecidable -> whole group dead


def test_pp_expressions_follow_c_precedence():
    macros = {'A': '1', 'B': '0', 'V': '0x040020D0', 'F': None}
    assert eval_pp('A && !B || B', macros) == 1
    assert eval_pp('defined(A) && defined B', macros) == 1
    assert eval_pp('UNDEFINED_NAME', macros) == 0
    assert eval_pp('V == 0x040020D0 ? 2 : 3', macros) == 2
    assert eval_pp('!B == 1', macros) == 1
    assert eval_pp('F', macros) is None
    assert eval_pp('A +', macros) is None


_GAME_H = '''
#define ADDR_Equip 0x00401230
static const UInt32 s_Free = 0x00401900;
class Actor : public TESObjectREFR
{
public:
	bool IsFoo() const {return ThisCall<bool>(0x00401100, this);}
	void Equip(int a) {ThisCall(ADDR_Equip, this, a);}
	void Other() {ThisCall(0x00401200, this->process);}
	bool Negated() {return !ThisCall<bool>(0x00401300, this);}
	void Two() {ThisCall(0x00401400, this); ThisCall(0x00401500, this);}
	struct Inner
	{
		Inner *Get() {return (Inner*)ThisCall<void*>(0x00401600, (void*)this);}
	};
	void Out(int x);
};
void Actor::Out(int x)
{
#if RUNTIME
	ThisStdCall(0x00401700, this, x);
#else
	ThisStdCall(0x00501700, this, x);
#endif
}
// ThisCall(0x00401800, this);
float Free(int a) {return CdeclCall<float>(s_Free, a);}
void FreeThis(Actor *a) {ThisCall(0x00401A00, a);}
bool Cmd_Foo_Execute(COMMAND_ARGS) {return CdeclCall<bool>(0x00401B00);}
void Lam() {auto f = [](int v) {CdeclCall(0x00401C00, v);}; f(1);}
void Elsewhere() {CdeclCall(0x00300000);}
typedef void *(*_Alloc)(UInt32 size);
const _Alloc Game_Alloc = (_Alloc)0x00401D00;
void Make() {auto *s = New<Script, 0x00401E00>(); ::Delete<Script, 0x00401F00>(s);}
'''


def test_extractor_names_only_single_statement_forwards(tmp_path):
    result = extract([_tree(tmp_path, {'Game.h': _GAME_H})])
    names = _names(result)
    assert names[0x00401100] == 'Actor::IsFoo'
    assert names[0x00401230] == 'Actor::Equip'          # #define address
    assert names[0x00401600] == 'Actor::Inner::Get'     # casts peeled
    assert names[0x00401700] == 'Actor::Out'            # out-of-class body
    assert names[0x00401900] == 'Free'                  # const address
    assert names[0x00401D00] == 'Game_Alloc'            # typed fn pointer
    assert names[0x00401E00] == 'Script::Script'
    assert names[0x00401F00] == 'Script::~Script'
    # Called entries without a safe name stay as anchors only.
    for va in (0x00401200, 0x00401300, 0x00401400, 0x00401500,
               0x00401A00, 0x00401B00, 0x00401C00):
        assert names[va] == '', hex(va)
    reasons = {c.va: c.reason for c in result.claims if not c.name}
    assert reasons[0x00401200] == 'thiscall-on-other-object'
    assert reasons[0x00401300] == 'not-single-forward'
    assert reasons[0x00401400] == 'several-calls'
    assert reasons[0x00401A00] == 'thiscall-in-free-function'
    assert reasons[0x00401B00] == 'command-handler'
    assert reasons[0x00401C00] == 'lambda'
    # Editor branch, comment and out-of-image targets never appear.
    assert not {0x00501700, 0x00401800, 0x00300000} & set(names)
    assert 0x00501700 in result.dead


def test_one_address_with_two_names_keeps_the_entry_but_no_name(tmp_path):
    a = _tree(tmp_path, {'a.h': 'struct A { void F() {ThisCall(0x00402000, this);} '
                                 'void G() {ThisCall(0x00403000, this);} };'}, 'a')
    b = _tree(tmp_path, {'b.h': 'struct B { void H() {ThisCall(0x00402000, this);} };'
                                '\nstruct A { void G() {ThisCall(0x00403000, this);} };'},
              'b')
    result = extract([a, b])
    names = _names(result)
    assert names[0x00402000] == ''
    assert sorted(n for n, _ in result.ambiguous[0x00402000]) == ['A::F', 'B::H']
    assert names[0x00403000] == 'A::G'                  # agreement is fine


def test_constant_with_two_live_values_is_not_resolved(tmp_path):
    root = _tree(tmp_path, {
        'x.h': 'const UInt32 kAddr = 0x00404000;',
        'y.h': 'const UInt32 kAddr = 0x00405000;',
        'z.h': 'struct Z { void F() {ThisCall(kAddr, this);} };'})
    result = extract([root])
    assert result.rows == []
    assert result.stats['calls_unresolved_ambiguous-constant'] == 1


def test_inc_fragments_count_only_when_a_live_include_pulls_them_in(tmp_path):
    root = _tree(tmp_path, {
        'Rtti.cpp': '#if RUNTIME\n#include "Rtti_runtime.inc"\n'
                    '#else\n#include "Rtti_editor.inc"\n#endif\n',
        'Rtti_runtime.inc': 'typedef void *(*_Cast)(void *);\n'
                            'const _Cast DynamicCast = (_Cast)0x00406000;\n',
        'Rtti_editor.inc': 'typedef void *(*_Cast)(void *);\n'
                           'const _Cast DynamicCast = (_Cast)0x00407000;\n'})
    result = extract([root])
    assert _names(result) == {0x00406000: 'DynamicCast'}
    assert result.stats['inc_not_included'] == 1


def test_output_round_trips_and_loader_fails_closed(tmp_path):
    result = extract([_tree(tmp_path, {'Game.h': _GAME_H})])
    out = tmp_path / 'fnv_wrapper_targets.txt'
    write_output(out, result, [SourceRoot('src', tmp_path, 'url', 'abc123')])
    text = out.read_text(encoding='utf-8')
    assert '# SOURCE=src|url|abc123' in text
    rows = load_wrapper_targets(out)
    assert dict(rows)[0x00401100] == 'Actor::IsFoo'
    assert len(rows) == len(result.rows)
    named = load_wrapper_targets(out, named_only=True)
    assert all(name for _va, name in named)
    out.write_text(text.replace(EVIDENCE, 'something-else'), encoding='utf-8')
    assert load_wrapper_targets(out) == []


def test_wrapper_names_are_verified_entries_below_pdb_tiers(tmp_path, monkeypatch):
    import pdb_naming
    (tmp_path / 'fnv_pc_symbols.txt').write_text(
        '0x00401000|ThisCall|x.h:1\n0x00402000|kHook_RetnAddr|x.h:2\n',
        encoding='utf-8')
    (tmp_path / 'fnv_pc_vtables.txt').write_text(
        'VTABLE|0x00403000|Foo|1 vfuncs\n  VFUNC|0x00405000|Foo::vf000\n',
        encoding='utf-8')
    (tmp_path / 'fnv_string_anchored.csv').write_text(
        '0x00004000|Pdb::Name|string\n', encoding='utf-8')
    (tmp_path / 'fnv_wrapper_targets.txt').write_text(
        '# ADDRESS_COORDINATE=VA\n# EVIDENCE=%s\n'
        '0x00401000|Foo::Bar|a.h:1\n0x00402000|Foo::Baz|a.h:2\n'
        '0x00403000|Foo::Vtable|a.h:3\n0x00404000|Plugin::Name|a.h:4\n'
        '0x00406000||a.h:5\n' % EVIDENCE, encoding='utf-8')
    monkeypatch.setattr(pdb_naming, 'REFS_DIR', tmp_path)
    monkeypatch.delenv('BGS_FNV_INCLUDE_EXPERIMENTAL', raising=False)
    syms = {s['a']: s for s in pdb_naming.build_fallback_symbols()}
    assert syms[0x1000]['n'] == 'Foo::Bar' and syms[0x1000]['t'] == 'func'
    assert syms[0x1000]['verified_entry'] is True
    assert syms[0x1000]['src'] == 'nvse_wrapper'
    assert syms[0x2000]['n'] == 'Foo::Baz'              # beats scraped label
    assert syms[0x3000]['n'].startswith('VTABLE_')      # vtable never a call
    assert syms[0x4000]['n'] == 'Pdb::Name'             # PDB tier wins
    assert 0x6000 not in syms                           # unnamed: anchors only
    assert pdb_naming._verified_entry_source('nvse_wrapper')


def test_symbol_rows_are_classified_before_any_becomes_an_anchor():
    assert classify_symbol(0x00400000, ['kEvent_OnFire']) == 'image base'
    assert classify_symbol(0x01011964, ['kVtbl_AlchemyItem']) == \
        'vtable (outside .text)'
    assert classify_symbol(0x011D06DC, ['kGMST_fFoo']) == \
        'setting/global data (outside .text)'
    assert classify_symbol(0x0041AF70, ['WriteRelJump', 'ThisCall']) == \
        'call-wrapper target'
    assert classify_symbol(0x00418B10, ['WriteRelJump']) == \
        'hook/patch/return/call site'
    assert classify_symbol(0x004072AF, ['in_ApplyPatch']) == \
        'interior address (in_<function>)'
    assert classify_symbol(0x004094B1, ['see 0x40E600, 0x40E577']) == \
        'comment or prose fragment'
    assert classify_symbol(0x00401000, ['FormHeap_Allocate (global/data)']) == \
        'declared constant (global/data)'


def test_anchor_list_holds_confirmed_entries_only(tmp_path):
    (tmp_path / 'fnv_pc_vtables.txt').write_text(
        'VTABLE|0x01010000|Foo|2 vfuncs\n'
        '  VFUNC|0x00401000|Foo::vf000\n  VFUNC|0x00401100|Foo::vf001\n',
        encoding='utf-8')
    (tmp_path / 'fnv_wrapper_targets.txt').write_text(
        '# ADDRESS_COORDINATE=VA\n# EVIDENCE=%s\n'
        '0x00402000|Foo::Bar|a.h:1\n0x00402100||a.h:2\n' % EVIDENCE,
        encoding='utf-8')
    (tmp_path / 'fnv_pc_symbols.txt').write_text(
        '0x00400000|kFlag1|x.h:1\n'
        '0x01010000|kVtbl_Foo|x.h:2\n'
        '0x00402000|ThisCall|x.h:3\n'           # confirmed by the wrapper file
        '0x005C6190|CdeclCall|x.h:4\n'          # GECK address: unconfirmed
        '0x00402345|WriteRelCall|x.h:5\n'       # hook site inside a function
        '0x00402346|in_Foo|x.h:6\n', encoding='utf-8')
    ghidra = tmp_path / 'functions.csv'
    ghidra.write_text('"Location","Name"\nram:00403000,FUN_00403000\n'
                      '0x00403100\n00000010\n', encoding='utf-8')
    vas, rejected = load_ghidra_functions(ghidra)
    assert vas == {0x00403000, 0x00403100} and rejected == 2

    anchors, report = build_anchors(tmp_path, verbose=False)
    assert anchors == {0x00401000, 0x00401100, 0x00402000, 0x00402100}
    assert report['symbols_confirmed'] == 1
    assert report['symbols_dropped'] == {
        'image base': 1, 'vtable (outside .text)': 1,
        'unconfirmed call-wrapper target': 1,
        'hook/patch/return/call site': 1,
        'interior address (in_<function>)': 1}

    anchors, report = build_anchors(tmp_path, ghidra, verbose=False)
    assert {0x00403000, 0x00403100} <= anchors
    assert report['not_in_ghidra']['pc_vtable_slots'] == 2


def test_committed_wrapper_targets_are_well_formed():
    path = HERE / 'refs' / 'fnv_wrapper_targets.txt'
    rows = load_wrapper_targets(path)
    assert rows, 'regenerate with extract_wrapper_targets.py'
    vas = [va for va, _ in rows]
    assert len(vas) == len(set(vas))
    assert all(ewt.FNV_TEXT_START <= va < ewt.FNV_TEXT_END for va in vas)
    head = path.read_text(encoding='utf-8').splitlines()[:12]
    assert any(ln.startswith('# SOURCE=xNVSE|') for ln in head)
    assert any(ln.startswith('# SOURCE=JIP-LN-NVSE|') for ln in head)


def test_primary_xnvse_scan_reads_only_live_runtime_code(tmp_path):
    from addresses import _scan_header
    header = tmp_path / 'GameAPI.h'
    header.write_text(
        '#if RUNTIME\n'
        'const _Lookup LookupFormByID = (_Lookup)0x004839C0;\n'
        '#elif EDITOR\n'
        'const _Lookup LookupFormByID = (_Lookup)0x004F9620;\n'
        '#endif\n'
        '// static const UInt32 kOld = 0x00500000;\n'
        '#if DW_FEATURE_NOBODY_DEFINES\n'
        'static const UInt32 kDead = 0x00510000;\n'
        '#endif\n'
        'class DataHandler : public Base\n'
        '{\n'
        'public:\n'
        '\tDEFINE_MEMBER_FN(DoAddForm, UInt32, 0x004603B0, TESForm *f);\n'
        '\tclass Inner\n\t{\n'
        '\t\tDEFINE_MEMBER_FN(Get, void, 0x00460000);\n'
        '\t};\n'
        '};\n', encoding='utf-8')
    rows = {(r['class_'], r['name']): r['rva'] for r in _scan_header(str(header))}
    assert rows[(None, 'LookupFormByID')] == 0x000839C0
    assert 0x000F9620 not in rows.values()               # GECK address
    assert 0x00100000 not in rows.values()               # comment
    assert 0x00110000 not in rows.values()               # dead feature
    assert rows[('DataHandler', 'DoAddForm')] == 0x000603B0
    assert rows[('DataHandler::Inner', 'Get')] == 0x00060000


def test_symbol_filter_drops_rows_whose_source_line_is_not_live(tmp_path):
    from filter_fnv_pc_symbols import (DROP_COMMENT, DROP_NOT_COMPILED,
                                       KEEP_LIVE, KEEP_UNLOCATED, SourceIndex,
                                       filter_rows, write_filtered)
    root = _tree(tmp_path, {
        'nvse/nvse/GameAPI.cpp':
            'void A() {ThisCall(0x401100, this);}\n'           # 1 live
            '// see 0x401200\n'                                # 2 comment
            '#if EDITOR\nvoid B() {CdeclCall(0x401300);}\n'    # 4 GECK
            '#endif\n'
            '#define ADDR_Foo 0x401400\n'                      # 6 live define
            '__declspec(naked) void C()\n{\n'
            '\t__asm {\n\t\tmov eax, 0x401500\n'               # 10 asm code
            '\t\tjmp eax ; was 0x401600\n\t}\n}\n'             # 11 asm comment
            'void D() {}\nvoid E() {ThisCall(0x401700, this);}\n',  # 15 live
        'nvse/nvse/Moved.cpp': '#if 0\nint x = 0x401800;\n#endif\n'},
        'xNVSE')
    lines = ['# scraped header', '',
             '0x00401100|ThisCall|nvse\\GameAPI.cpp:1',
             '0x00401200|see 0x401200|nvse\\GameAPI.cpp:2',
             '0x00401300|CdeclCall|nvse\\GameAPI.cpp:4',
             '0x00401400|ADDR_Foo|nvse\\GameAPI.cpp:6',
             '0x00401500|in_C|nvse\\GameAPI.cpp:10',
             '0x00401600|in_C|nvse\\GameAPI.cpp:11',
             '0x00401700|ThisCall|nvse\\GameAPI.cpp:3',      # drifted line
             '0x00401800|kGone|nvse\\Renamed.cpp:2',         # file renamed
             '0x00401900|kElsewhere|nvse\\Missing.cpp:5',    # not in trees
             '0x00402000|a|b|nvse\\GameAPI.cpp:1']           # '|' in name
    index = SourceIndex([root])
    header, kept, counts = filter_rows(lines, index)
    assert header == ['# scraped header']
    assert [ln.split('|')[0] for ln in kept] == [
        '0x00401100', '0x00401400', '0x00401500', '0x00401700',
        '0x00401900', '0x00402000']
    assert counts == {KEEP_LIVE: 4, DROP_COMMENT: 2, DROP_NOT_COMPILED: 2,
                      KEEP_UNLOCATED: 2}
    out = tmp_path / 'filtered.txt'
    write_filtered(out, header, kept, counts, [root])
    again = filter_rows(out.read_text(encoding='utf-8').splitlines(), index)
    assert again[1] == kept and again[2][DROP_COMMENT] == 0
    assert out.read_bytes().count(b'\r') == 0


def test_wrapper_name_takes_entries_xnvse_only_labels(tmp_path):
    import importlib.util
    from pdb_naming import promote_wrapper_names
    funcs = [{'name': 'Run', 'class_': 'Script', 'rva': 0x100, 'kind': 'func',
              'src': 'xNVSE/DEFINE_MEMBER_FN', 'verified_entry': True}]
    labels = [{'name': 'kRun_Addr', 'class_': None, 'rva': 0x100,
               'kind': 'label'},
              {'name': 'kScript_ExecuteFnAddr', 'class_': None, 'rva': 0x200,
               'kind': 'label'},
              {'name': 'kVtbl_Foo', 'class_': None, 'rva': 0x300,
               'kind': 'label'}]
    fallback = [
        {'n': 'Script::Run2', 't': 'func', 'a': 0x100, 'src': 'nvse_wrapper'},
        {'n': 'Script::Execute', 't': 'func', 'a': 0x200,
         'src': 'nvse_wrapper / Script.obj'},
        {'n': 'Foo::Bar', 't': 'func', 'a': 0x300, 'src': 'nvse_wrapper'},
        {'n': 'Pdb::Name', 't': 'func', 'a': 0x200, 'src': 'string_anchor'},
        {'n': 'Gap::Fill', 't': 'func', 'a': 0x400, 'src': 'nvse_wrapper'}]
    promoted = promote_wrapper_names(funcs, labels, fallback)
    assert [(p['rva'], p['name']) for p in promoted] == [
        (0x200, 'Script::Execute')]
    assert promoted[0]['verified_entry'] is True

    spec = importlib.util.spec_from_file_location(
        'nvse_parse_symbols_under_test', HERE / 'parse_commonlib_types.py')
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    symbols = gen._make_symbols(promoted + funcs, labels)
    at_200 = [(s['t'], s['n']) for s in symbols if s['fnv'] == 0x200]
    # The function row precedes the constant, which stays a second label.
    assert at_200 == [('func', 'Script::Execute'),
                      ('label', 'kScript_ExecuteFnAddr')]
    assert symbols[0]['confidence'] == 'heuristic'
    assert [s['n'] for s in symbols if s['fnv'] == 0x100][0] == 'Script::Run'
