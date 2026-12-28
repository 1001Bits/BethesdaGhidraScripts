"""Tests for adopted fork upgrades (F1-F4, F6-F11) and dedup/API hardening."""
from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

CORE_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = CORE_DIR.parent
REPO_DIR = SCRIPTS_DIR.parent
for d in (CORE_DIR, SCRIPTS_DIR, SCRIPTS_DIR / "commonlibvr"):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import bytesig_common  # noqa: E402
import clang_types  # noqa: E402
import fake_ghidra as fg  # noqa: E402
import games  # noqa: E402
import ghidra_import_gen as gig  # noqa: E402
import ghidra_project  # noqa: E402
import gzf_backup  # noqa: E402
import idport  # noqa: E402
import patch_site_check  # noqa: E402
import runtime_guard  # noqa: E402
import test_import_gen_fixes as emitter  # noqa: E402
import vtable_name_reconciler as vnr  # noqa: E402
import vtable_policy_base  # noqa: E402


# ------------------------------------------------------------------ F1: nested enums
def test_enum_emit_name_keeps_owner_for_class_nested_enums():
    en_ns = {'full_name': 'RE::Mode', 'name': 'Mode', 'category': '/CommonLibSSE/RE'}
    en_nested = {'full_name': 'RE::TESWeather::Flag', 'name': 'Flag',
                 'category': '/CommonLibSSE/RE'}
    en_deep = {'full_name': 'RE::Outer::Inner::Type', 'name': 'Type',
               'category': '/CommonLibSSE/RE'}
    assert gig._enum_emit_name(en_ns) == 'Mode'
    assert gig._enum_emit_name(en_nested) == 'TESWeather::Flag'
    assert gig._enum_emit_name(en_deep) == 'Outer::Inner::Type'


def test_enum_emit_names_disambiguates_only_collisions():
    enums = {
        'std::_Weak_order::_Cpo::_St': {
            'full_name': 'std::_Weak_order::_Cpo::_St', 'name': '_St',
            'category': '/CommonLibSSE/std/_Weak_order',
        },
        'std::_Strong_order::_Cpo::_St': {
            'full_name': 'std::_Strong_order::_Cpo::_St', 'name': '_St',
            'category': '/CommonLibSSE/std/_Strong_order',
        },
        'RE::TESWeather::Flag': {
            'full_name': 'RE::TESWeather::Flag', 'name': 'Flag',
            'category': '/CommonLibSSE/RE',
        },
    }
    names = gig._enum_emit_names(enums)
    assert names['std::_Weak_order::_Cpo::_St'] == '_Weak_order::_Cpo::_St'
    assert names['std::_Strong_order::_Cpo::_St'] == '_Strong_order::_Cpo::_St'
    assert names['RE::TESWeather::Flag'] == 'TESWeather::Flag'


# ------------------------------------------------------------------ F2: ::VFTable
def test_vtable_reconciler_accepts_demangled_namespace_vftable():
    class _Ns:
        def __init__(self, name):
            self._name = name
        def isGlobal(self):
            return False
        def getName(self, _inc=False):
            return self._name

    class _Sym:
        def __init__(self, ns):
            self._ns = ns
        def getParentNamespace(self):
            return self._ns

    class _SymTab:
        def __init__(self, syms):
            self._syms = syms
        def getSymbols(self, name):
            return self._syms.get(name, [])

    s = _Sym(_Ns('RE::Actor'))
    st = _SymTab({'vftable': [s]})
    assert vnr._vtbl_symbol(st, 'RE::Actor') is s
    assert vnr._vtbl_symbol(st, 'RE__Actor') is s


# ------------------------------------------------------------------ F3: setName read-back
def test_clvr_set_name_verified_warns_on_silent_mangling(capsys):
    import clvr_ghidra_util as gu

    class _ManglingFunc:
        def __init__(self):
            self._name = 'FUN_0'
        def setName(self, name, _src):
            self._name = name.replace('::', ':')
        def getName(self):
            return self._name
        def getEntryPoint(self):
            return '0x140001000'

    fn = _ManglingFunc()
    assert gu.set_name_verified(fn, 'Actor::Update', 'IMPORTED') is False
    assert 'setName mismatch' in capsys.readouterr().out
    assert gu.set_name_verified(fn, 'PlainName', 'IMPORTED') is True


# ------------------------------------------------------------------ F4: flagship struct gate
def test_require_flagship_struct_passes_and_fails_closed():
    clang_types.require_flagship_struct(
        {'RE::Actor': {'name': 'Actor', 'full_name': 'RE::Actor', 'size': 0x2B0}},
        'Actor', 'RE::Actor')
    with pytest.raises(RuntimeError, match='no layout for RE::Actor'):
        clang_types.require_flagship_struct(
            {'RE::Actor': {'name': 'Actor', 'full_name': 'RE::Actor', 'size': 0}},
            'Actor', 'RE::Actor')
    with pytest.raises(RuntimeError, match='no layout for RE::Actor'):
        clang_types.require_flagship_struct({}, 'Actor', 'RE::Actor')


# ------------------------------------------------------------------ F6: Skyrim vtable upgrades
def test_skyrim_vtable_pass_upgrades_placeholder_and_fallback_respecting_user_defined(tmp_path):
    base = 0x140000000
    manifest = emitter._manifest()
    category = '/CommonLibSSE/RE'
    actor = emitter._struct(
        'RE::Actor', category, fields=[('vtbl', 'void*', 0, 8)], size=8,
        has_vtable=True,
        vfuncs=[('Update', 0), ('Process', 8), ('HandEdited', 16)],
        vmethods={
            'Update': ('void', []),
            'Process': ('void', []),
            'HandEdited': ('void', []),
        })
    vtables = gig.build_vtable_structs({'RE::Actor': actor})
    vtable_rva = 0x4010
    rva_placeholder, rva_fallback, rva_user = 0x1000, 0x1100, 0x1200
    symbols = [{'n': 'VTABLE_Actor', 't': 'label', 's': vtable_rva}]
    fallbacks = [{'n': 'Actor::OldFallback', 't': 'func', 's': rva_fallback, 'src': 'SkyrimSE.pdb'}]

    program = fg.Program(manifest)
    f_ph = program.add_function(rva_placeholder, 'Actor::Func0')
    f_ph.name_source = fg.SourceType.ANALYSIS
    f_fb = program.add_function(rva_fallback, 'Actor::OldFallback')
    f_fb.name_source = fg.SourceType.ANALYSIS
    f_ud = program.add_function(rva_user, 'Actor::Func2')
    f_ud.name_source = fg.SourceType.USER_DEFINED

    program.memory.qwords[base + vtable_rva] = base + rva_placeholder
    program.memory.qwords[base + vtable_rva + 8] = base + rva_fallback
    program.memory.qwords[base + vtable_rva + 16] = base + rva_user

    prog, _ns = emitter._run(
        tmp_path, program=program, manifest=manifest, version='se',
        structs=[actor], vtables=vtables, symbols=symbols, fallback=fallbacks)

    assert prog.function_at(rva_placeholder).getName() == 'Actor::Update'
    assert prog.function_at(rva_fallback).getName() == 'Actor::Process'
    # Old fallback name kept searchable as a secondary label
    assert any(s.name == 'Actor::OldFallback' and s.address.offset == base + rva_fallback
               for s in prog.labels)
    # Analyst USER_DEFINED name is NEVER overwritten even if named Func2
    assert prog.function_at(rva_user).getName() == 'Actor::Func2'


# ------------------------------------------------------------------ F7: idport
def test_idport_parse_spec_and_address_library_readers(tmp_path):
    assert idport.parse_spec('36540') == (36540, 0)
    assert idport.parse_spec('36540+0x62D') == (36540, 0x62D)
    assert idport.parse_spec('36541-0x63') == (36541, -0x63)
    with pytest.raises(ValueError):
        idport.parse_spec('not_an_id')

    assert idport.normalize_version('se') == ('se', '1.5.97.0')
    assert idport.normalize_version('1.7.104') == ('17104', '1.7.104.0')

    # Format-5 binary table
    v5 = tmp_path / 'v5.bin'
    hdr = struct.pack('<I', 5) + b'\x00' * (0x60 - 4)
    v5.write_bytes(hdr + struct.pack('<4I', 0, 0x1000, 0, 0x2000))
    assert idport.read_library(v5) == {1: 0x1000, 3: 0x2000}

    # VR CSV table
    vr_csv = tmp_path / 'vr.csv'
    vr_csv.write_text('id,rva\n100,0x1234\n200,0x5678\n', encoding='utf-8')
    assert idport.read_library(vr_csv) == {100: 0x1234, 200: 0x5678}


# ------------------------------------------------------------------ F8: patch_site_check
def test_patch_site_check_safe_and_unsafe_boundaries():
    class _Ins:
        def __init__(self, addr, length, nxt=None):
            self._a, self._l, self._n = addr, length, nxt
        def getAddress(self): return hex(self._a)
        def getLength(self): return self._l
        def getNext(self): return self._n

    class _Prog:
        def __init__(self, first):
            self._first = first
        def getListing(self):
            return SimpleNamespace(getInstructionAt=lambda _a: self._first)

    # Exact 5-byte boundary across 2 instructions -> safe
    i2 = _Ins(0x1002, 3)
    i1 = _Ins(0x1000, 2, i2)
    ok, msg = patch_site_check.check_write_branch(_Prog(i1), 0x1000, 5)
    assert ok and 'boundary' in msg

    # Inside single 7-byte instruction -> safe
    ok, msg = patch_site_check.check_write_branch(_Prog(_Ins(0x1000, 7)), 0x1000, 5)
    assert ok and 'single 7-byte' in msg

    # 4-byte + 1 byte of next 3-byte insn -> UNSAFE (EngineFixes incident!)
    b2 = _Ins(0x1004, 3)
    b1 = _Ins(0x1000, 4, b2)
    ok, msg = patch_site_check.check_write_branch(_Prog(b1), 0x1000, 5)
    assert not ok and 'UNSAFE' in msg and '0x1004' in msg

    # Missing instruction -> UNSAFE
    ok, _ = patch_site_check.check_write_branch(_Prog(None), 0x1000, 5)
    assert not ok


# ------------------------------------------------------------------ F9: select_types + dump_struct
def test_select_types_and_dump_struct_support_8_field_and_legacy_scripts(tmp_path):
    import dump_struct

    def _st(full, fields=(), bases=()):
        return {'full_name': full, 'name': full.split('::')[-1], 'size': 8,
                'record_kind': 'struct', 'category': '/CommonLibSSE/RE',
                'has_vtable': False,
                'fields': [{'name': f'f{i}', 'type': t, 'offset': 0, 'size': 4}
                           for i, t in enumerate(fields)],
                'bases': list(bases)}

    structs = {s['full_name']: s for s in (
        _st('RE::Outer::State', ['struct:RE::NiPoint2', 'ptr:struct:RE::Far', 'enum:RE::Mode:1'], ['RE::Base']),
        _st('RE::BSGraphics::State'),
        _st('RE::NiPoint2'), _st('RE::Far'), _st('RE::Base'), _st('RE::Unrelated'),
    )}
    enums = {'RE::Mode': {'full_name': 'RE::Mode', 'name': 'Mode', 'size': 4,
                          'category': '/CommonLibSSE/RE', 'values': []}}
    vts = {'a': {'class_full_name': 'RE::Base'}, 'b': {'class_full_name': 'RE::Unrelated'}}

    sel_s, sel_e, sel_v = gig.select_types(structs, enums, vts, ['Outer::State'])
    assert sorted(sel_s) == ['RE::Base', 'RE::NiPoint2', 'RE::Outer::State']
    assert sorted(sel_e) == ['RE::Mode']
    assert [x['class_full_name'] for x in sel_v.values()] == ['RE::Base']
    with pytest.raises(ValueError, match='not unique'):
        gig.select_types(structs, enums, vts, ['State'])

    # Test dump_struct.load_structs on a real generated 8-field script
    out_py = tmp_path / 'Import.py'
    gig.generate_script(enums, sel_s, {}, str(out_py), 'se', '[]',
                        target_manifest=emitter._manifest())
    loaded = dump_struct.load_structs(str(out_py))
    picked = dump_struct.pick(loaded, 'Outer::State')
    assert picked[0] == 'RE::Outer::State' and picked[2] == 8

    # Legacy 6-field STRUCTS + STRUCT_FULL_NAMES
    legacy_py = tmp_path / 'Legacy.py'
    legacy_py.write_text(
        "STRUCTS = [\n    ('State', 328, '/C/RE', [('x', 'u32', 0, 4)], [], False),\n]\n"
        "STRUCT_FULL_NAMES = [\n    'RE::BSShaderManager::State',\n]\n",
        encoding='utf-8')
    picked_legacy = dump_struct.pick(dump_struct.load_structs(str(legacy_py)), 'BSShaderManager::State')
    assert picked_legacy[0] == 'RE::BSShaderManager::State' and picked_legacy[2] == 328


# ------------------------------------------------------------------ F10: games.py
def test_games_set_aside_and_import_installed_never_deletes_old_exe(tmp_path, monkeypatch):
    skyrim = games.TITLES[0]
    assert games.folder_for_version(skyrim, (1, 5, 97, 0)) == 'se'
    assert games.folder_for_version(skyrim, (1, 7, 104, 0)) == '17104'
    assert games.folder_for_version(skyrim, (9, 9, 9, 0)) is None

    exes_dir = tmp_path / 'exes'
    dest_dir = exes_dir / 'skyrim' / 'se'
    dest_dir.mkdir(parents=True)
    old_exe = dest_dir / 'SkyrimSE.exe'
    old_exe.write_bytes(b'old-exe')
    stale_unpacked = dest_dir / 'SkyrimSE.exe.unpacked.exe'
    stale_unpacked.write_bytes(b'stale')
    new_src = tmp_path / 'steam' / 'SkyrimSE.exe'
    new_src.parent.mkdir()
    new_src.write_bytes(b'new-exe')

    versions = {str(old_exe): (1, 5, 80, 0), str(new_src): (1, 5, 97, 0)}
    monkeypatch.setattr(games, 'get_pe_version', lambda p: versions.get(str(p)))

    copied = games.import_installed(skyrim, new_src, exes_dir=exes_dir)
    assert copied == old_exe
    assert old_exe.read_bytes() == b'new-exe'
    assert not stale_unpacked.exists()
    replaced = dest_dir / 'SkyrimSE.exe.replaced-1.5.80.0'
    assert replaced.is_file() and replaced.read_bytes() == b'old-exe'


def test_games_titles_align_with_version_catalog():
    from version_catalog import VERSION_CATALOG
    catalog_subdirs = {entry[3] for entry in VERSION_CATALOG}
    for title in games.TITLES:
        for folder in title.folders:
            assert f'{title.game}/{folder}' in catalog_subdirs
    sf = next(t for t in games.TITLES if t.game == 'starfield')
    assert games.folder_for_version(sf, (1, 16, 236, 0)) == 'sf'
    assert games.folder_for_version(sf, (1, 16, 244, 0)) == '244'
    fo76 = next(t for t in games.TITLES if t.game == 'fo76')
    assert games.folder_for_version(fo76, None) == 'profile'
    eso = next(t for t in games.TITLES if t.game == 'eso')
    assert games.folder_for_version(eso, (1, 0, 0, 1)) == 'live'


# ------------------------------------------------------------------ F11 + C-PATHS + C-DEDUP
def test_env_overrides_and_shared_helpers(tmp_path, monkeypatch):
    custom_ghidra = tmp_path / 'my_ghidra'
    custom_ghidra.mkdir()
    monkeypatch.delenv('GHIDRA_INSTALL_DIR', raising=False)
    monkeypatch.setenv('BGS_GHIDRA_DIR', str(custom_ghidra))
    assert runtime_guard.resolve_ghidra_dir() == custom_ghidra.resolve()

    custom_llvm = tmp_path / 'my_llvm'
    bin_dir = custom_llvm / 'bin'
    bin_dir.mkdir(parents=True)
    clang_exe = bin_dir / ('clang.exe' if sys.platform == 'win32' else 'clang')
    clang_exe.write_bytes(b'clang')
    monkeypatch.delenv('BGS_CLANG_BINARY', raising=False)
    monkeypatch.setenv('BGS_LLVM_DIR', str(custom_llvm))
    assert Path(clang_types.find_clang_binary()) == clang_exe

    custom_proj = tmp_path / 'my_projects'
    monkeypatch.setenv('BGS_GHIDRA_PROJECTS_DIR', str(custom_proj))
    assert ghidra_project.default_projects_dir('Skyrim') == custom_proj / 'Skyrim'

    # bytesig_common.section_for_rva handles both PE manifests and Ghidra manifests
    assert bytesig_common.section_for_rva(
        {'sections': [{'name': '.text', 'rva': 0x1000, 'virtual_size': 0x500, 'raw_size': 0x400}]},
        0x1200) == '.text'
    assert bytesig_common.section_for_rva(
        {'sections': [{'name': '.rdata', 'rva': 0x8000, 'size': 0x200}]},
        0x8100) == '.rdata'

    # vtable_policy_base
    anchors = tmp_path / 'se.csv'
    anchors.write_text('h\n', encoding='utf-8')
    ok, _ = vtable_policy_base.allow_native_vtable_emission(
        'se', str(anchors), str(tmp_path / 'no_shift.json'),
        native_runtimes=('se',), unsupported_reason='bad {}')
    assert ok

    # gzf_backup.guarded_transaction rolls back on exception and checks target
    prog = fg.Program(emitter._manifest())
    with pytest.raises(ValueError):
        with gzf_backup.guarded_transaction(prog, 'test-tx', apply=True):
            raise ValueError('boom')
    assert prog.committed('test-tx') == [False]

    # build_f4_240_symbol_bundle rejects a 1.11.221.0 target (fixed copy-paste bug)
    spec = importlib.util.spec_from_file_location(
        'f4_240_bundle_under_test',
        SCRIPTS_DIR / 'commonlibf4' / 'build_f4_240_symbol_bundle.py')
    mod_240 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod_240)
    monkeypatch.setattr(
        sys.modules['f4_symbol_bundle_common'], 'inspect_pe',
        lambda _p: {'file_version': [1, 11, 221, 0], 'sha256': '0' * 64})
    with pytest.raises(ValueError, match='1.11.240.0'):
        mod_240.build(tmp_path / 'fake.exe', tmp_path / 'out')


def test_clang_subprocess_env_injects_vctools_dir_on_windows(monkeypatch):
    monkeypatch.setattr(clang_types.sys, 'platform', 'win32')
    monkeypatch.delenv('VCToolsInstallDir', raising=False)
    monkeypatch.setattr(clang_types, '_find_vctools_install_dir', lambda: r'C:\VC\14.40\\')
    env = clang_types._clang_subprocess_env()
    assert env is not None and env['VCToolsInstallDir'] == r'C:\VC\14.40\\'

    # Respects an already-set VCToolsInstallDir (e.g. VS Developer Prompt).
    monkeypatch.setenv('VCToolsInstallDir', r'C:\CustomVC\\')
    assert clang_types._clang_subprocess_env() is None
