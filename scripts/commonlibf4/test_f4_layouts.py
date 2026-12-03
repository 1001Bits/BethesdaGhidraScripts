"""Per-runtime Fallout 4 layout rewrites (f4_layouts) and their generator hooks."""
from __future__ import annotations

import copy
import importlib.util
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'core'))

import f4_layouts as L  # noqa: E402
from ghidra_import_gen import flatten_structs  # noqa: E402


def _rec(full, size, fields, pdb_bases=(), **extra):
    rec = {'name': full.split('::')[-1], 'full_name': full, 'size': size,
           'record_kind': 'class', 'category': '/CommonLibF4/RE',
           'fields': [L._f(*f) for f in fields],
           'bases': [b for b, _o in pdb_bases], 'pdb_bases': list(pdb_bases),
           'has_vtable': True, 'vmethods': {}, 'methods': {}}
    rec.update(extra)
    return rec


def _layout(rec):
    return [(f['name'], f['offset'], f['size']) for f in
            sorted(rec['fields'], key=lambda f: f['offset'])]


def _no_overlap(rec):
    fields = sorted(rec['fields'], key=lambda f: f['offset'])
    for a, b in zip(fields, fields[1:]):
        assert a['offset'] + a['size'] <= b['offset'], (a, b)
    assert all(f['offset'] + f['size'] <= rec['size'] for f in fields)


def _patch(runtime, name):
    return next(p for p in L.RUNTIMES[runtime].records if p.name == name)


# ---------------------------------------------------------------------------
# Patch tables
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('runtime', sorted(L.RUNTIMES))
def test_record_patch_tables_are_self_consistent(runtime):
    patches = L.RUNTIMES[runtime].records
    names = [p.name for p in patches]
    assert len(names) == len(set(names))
    for patch in patches:
        assert sum(s.delta for s in patch.splices) == patch.new_size - patch.old_size
        for splice in patch.splices:
            assert len(set(splice.expect)) == len(splice.expect)
            spans = []
            for spec in splice.fields:
                if isinstance(spec, tuple):
                    assert spec[0] in ('moved', 'resized')
                    assert spec[1] in splice.expect, (patch.name, spec)
                    offset = spec[2]
                else:
                    offset = spec['offset']
                    spans.append((offset, offset + spec['size']))
                assert splice.at <= offset < splice.at + splice.new_len, (patch.name, spec)
            spans.sort()
            for (_a0, a1), (b0, _b1) in zip(spans, spans[1:]):
                assert a1 <= b0, (patch.name, a1, b0)
            assert all(end <= splice.at + splice.new_len for _s, end in spans)


def test_patch_sets_cover_every_clear_cut_binary_mismatch():
    # Header size -> size the executable frees/allocates (layout_binary_check).
    sizes = {rt: {p.name: (p.old_size, p.new_size) for p in table.records}
             for rt, table in L.RUNTIMES.items()}
    common = {
        'RE::BGSDefaultObjectManager': (0xE00, 0xE10),
        'RE::BSMemStorage': (0x30, 0x38),
        'RE::BSScaleformManager': (0x40, 0x48),
        'RE::BSShader': (0x118, 0x190),
        'RE::ConeProjectile': (0x280, 0x2B0),
        'RE::GameUIModel': (0x30, 0xA8),
    }
    assert sizes['ng'] == dict(common, **{
        'RE::BSTimer': (0x50, 0x40),
        'RE::StartMenuBase': (0x228, 0x238),
        'RE::PauseMenu': (0x278, 0x2B0),          # after StartMenuBase +0x10
    })
    assert sizes['240'] == dict(common, **{
        'RE::BSResource::StreamBase': (0x10, 0x18),
        'RE::BSResource::Archive2::Index': (0x1C60, 0x7060),
        'RE::MessageBoxData': (0x68, 0x70),
        'RE::MessageBoxMenu': (0xF0, 0x100),
        'RE::BGSSaveLoadManager': (0x980, 0xA00),
        'RE::StartMenuBase': (0x228, 0x248),
        'RE::PauseMenu': (0x288, 0x2C0),          # after StartMenuBase +0x20
        'RE::MainMenu': (0x408, 0x438),
    })
    assert sizes['clf4vr'] == {
        'RE::BSShaderMaterial': (0x38, 0x28),
        'RE::BSUtilityShader': (0x120, 0x118),
        'RE::ImageSpaceEffectPipboyScreen': (0xC0, 0xB0),
        'RE::ActorValueInfo': (0x1D0, 0x190),
        'RE::BSShaderData': (0x1E0, 0x1C8),
        'RE::Sky': (0x480, 0x460),
        L._SUSPEND_QUEUE: (0x1D00, 0x1B00),
    }
    assert [e.name for e in L.RUNTIMES['ng'].enums] == ['RE::DEFAULT_OBJECT']
    assert [e.name for e in L.RUNTIMES['240'].enums] == ['RE::DEFAULT_OBJECT']
    assert not L.RUNTIMES['clf4vr'].enums


def test_derived_patches_follow_their_patched_base():
    for runtime, derived in (('ng', ('RE::PauseMenu',)),
                             ('240', ('RE::PauseMenu', 'RE::MainMenu'))):
        order = [p.name for p in L.RUNTIMES[runtime].records]
        for name in derived:
            assert order.index('RE::StartMenuBase') < order.index(name)


# ---------------------------------------------------------------------------
# Splices
# ---------------------------------------------------------------------------

def _streams():
    base = _rec('RE::BSResource::StreamBase', 0x10, [
        ('totalSize', 'u32', 0x8, 4), ('flags', 'u32', 0xC, 4)])
    stream = _rec('RE::BSResource::Stream', 0x10, [
        ('totalSize', 'u32', 0x8, 4), ('flags', 'u32', 0xC, 4)],
        pdb_bases=[('RE::BSResource::StreamBase', 0)])
    reader = _rec('RE::BSResource::Archive2::ReaderStream', 0x40, [
        ('totalSize', 'u32', 0x8, 4), ('flags', 'u32', 0xC, 4),
        ('source', 'ptr:void', 0x10, 8), ('name', 'ptr:void', 0x28, 8),
        ('flags', 'u32', 0x3C, 4)],
        pdb_bases=[('RE::BSResource::Stream', 0), ('RE::BSResource::StreamBase', 0)])
    return {r['full_name']: r for r in (base, stream, reader)}


def test_64bit_stream_size_reaches_every_derived_stream_once():
    structs = _streams()
    patch = _patch('240', 'RE::BSResource::StreamBase')
    L._check_anchors(structs[patch.name], patch)
    splice = patch.splices[0]
    L._splice_record(structs[patch.name], splice, validate=True)
    log = []
    L._propagate(structs, patch.name, lambda s, o: L._splice_record(s, splice, o),
                 splice.delta, log)
    assert _layout(structs[patch.name]) == [
        ('totalSize', 0x8, 8), ('flags', 0x10, 4), ('pad14', 0x14, 4)]
    # The derived class's own ``flags`` (0x3C) is not the base's and only moves.
    assert _layout(structs['RE::BSResource::Archive2::ReaderStream']) == [
        ('totalSize', 0x8, 8), ('flags', 0x10, 4), ('pad14', 0x14, 4),
        ('source', 0x18, 8), ('name', 0x30, 8), ('flags', 0x44, 4)]
    assert structs['RE::BSResource::Archive2::ReaderStream']['size'] == 0x48
    assert structs['RE::BSResource::Stream']['size'] == 0x18
    assert len(log) == 2


def test_resized_arrays_keep_their_element_type():
    st = _rec('RE::BSResource::Archive2::Index', 0x1C60, [
        ('nameTable', 'arr:u8:32', 0x10, 0x20),
        ('dataFiles', 'arr:struct:RE::BSTSmartPointer<RE::BSResource::Stream>:256', 0x30, 0x800),
        ('asyncDataFiles', 'arr:struct:RE::BSTSmartPointer<RE::BSResource::AsyncStream>:256',
         0x830, 0x800),
        ('dataFileNameIDs', 'arr:struct:RE::BSResource::ID:256', 0x1030, 0xC00),
        ('dataFileCount', 'u32', 0x1C30, 4), ('lock', 'u64', 0x1C58, 8)])
    patch = _patch('240', 'RE::BSResource::Archive2::Index')
    L._check_anchors(st, patch)
    L._splice_record(st, patch.splices[0], validate=True)
    assert _layout(st) == [('nameTable', 0x10, 0x20), ('dataFiles', 0x30, 0x2000),
                           ('asyncDataFiles', 0x2030, 0x2000),
                           ('dataFileNameIDs', 0x4030, 0x3000),
                           ('dataFileCount', 0x7030, 4), ('lock', 0x7058, 8)]
    types = {f['name']: f['type'] for f in st['fields']}
    assert types['dataFileNameIDs'] == 'arr:struct:RE::BSResource::ID:1024'
    assert st['size'] == 0x7060


def test_shrinking_an_embedded_queue_moves_every_later_member():
    queue = _rec(L._SUSPEND_QUEUE, 0x1D00, [
        ('queueBuffer', 'arr:i8:7168', 0x80, 0x1C00),
        ('locklessQueue', 'ptr:void', 0x1C80, 8)])
    vm = _rec('RE::BSScript::Internal::VirtualMachine', 0xC080, [
        ('initialized', 'bool', 0x82BD, 1),
        ('suspendQueue1', 'struct:' + L._SUSPEND_QUEUE, 0x8300, 0x1D00),
        ('suspendQueue2', 'struct:' + L._SUSPEND_QUEUE, 0xA000, 0x1D00),
        ('overflowSuspendArray1', 'arr:u8:24', 0xBD00, 0x18),
        ('tail', 'arr:u8:64', 0xC040, 0x40)])
    structs = {queue['full_name']: queue, vm['full_name']: vm}
    patch = _patch('clf4vr', L._SUSPEND_QUEUE)
    L._check_anchors(queue, patch)
    splice = patch.splices[0]
    L._splice_record(queue, splice, validate=True)
    L._propagate(structs, patch.name, lambda s, o: L._splice_record(s, splice, o),
                 splice.delta, [])
    assert _layout(queue) == [('queueBuffer', 0x80, 0x1A00), ('locklessQueue', 0x1A80, 8)]
    assert queue['size'] == 0x1B00
    assert _layout(vm) == [('initialized', 0x82BD, 1), ('suspendQueue1', 0x8300, 0x1B00),
                           ('suspendQueue2', 0x9E00, 0x1B00),
                           ('overflowSuspendArray1', 0xB900, 0x18), ('tail', 0xBC40, 0x40)]
    assert vm['size'] == 0xBC80


def test_size_neutral_splice_adds_the_member_to_derived_records():
    base = _rec('RE::StartMenuBase', 0x238, [
        ('gameDataReady', 'bool', 0x230, 1), ('controlsChanged', 'bool', 0x231, 1)])
    menu = _rec('RE::PauseMenu', 0x240, [
        ('gameDataReady', 'bool', 0x230, 1), ('controlsChanged', 'bool', 0x231, 1),
        ('help', 'u64', 0x238, 8)], pdb_bases=[('RE::StartMenuBase', 0)])
    structs = {r['full_name']: r for r in (base, menu)}
    splice = L.Splice(0x232, 6, 6, fields=[L._f('unk232', 'bool', 0x232, 1)])
    L._splice_record(base, splice, validate=True)
    L._propagate(structs, 'RE::StartMenuBase',
                 lambda s, o: L._splice_record(s, splice, o), splice.delta, [])
    assert ('unk232', 0x232, 1) in _layout(menu)
    assert menu['size'] == 0x240


def test_unexpected_header_shapes_are_refused():
    st = _rec('RE::MessageBoxMenu', 0xF0, [('somethingElse', 'u64', 0xE8, 8)])
    patch = _patch('240', 'RE::MessageBoxMenu')
    with pytest.raises(L.LayoutPatchError):
        L._splice_record(st, patch.splices[0], validate=True)
    with pytest.raises(L.LayoutPatchError):           # already patched: 0x100
        L._check_anchors(_rec('RE::MessageBoxMenu', 0x100, []), patch)
    shader = _patch('ng', 'RE::BSShader')
    with pytest.raises(L.LayoutPatchError):           # anchors missing
        L._check_anchors(_rec('RE::BSShader', 0x118, []), shader)
    with pytest.raises(L.LayoutPatchError):           # a field straddles the splice
        L._splice_record(_rec('RE::X', 0x20, [('wide', 'u64', 0x8, 8)]),
                         L.Splice(0xC, 0, 8))
    with pytest.raises(L.LayoutPatchError):           # not an array
        L._resize_field(L._f('x', 'u64', 0, 8), 0, 2, 'RE::X')


def test_missing_target_and_unknown_runtime_fail_closed():
    with pytest.raises(L.LayoutPatchError):
        L.apply_f4_layouts({}, {}, 'ng', verbose=False)
    with pytest.raises(KeyError):
        L.layout_patcher('og')


# ---------------------------------------------------------------------------
# Enum
# ---------------------------------------------------------------------------

def _header_default_object():
    special = {229: 'kHelpManualXBox', 230: 'kKeywordTypeAmmo',
               393: 'kClothesitemkeyword'}
    values = [(special.get(v, 'k{}'.format(v)), v)
              for v in sorted(set(range(1, 394)) - {203, 271, 360, 362})]
    return values + [('kTotal', 394)]


def test_default_object_gains_installed_content_and_a_trailing_keyword():
    values = L._patch_default_object(_header_default_object())
    by_name = dict(values)
    assert by_name['kHelpManualXBox'] == 229
    assert by_name['kInstalledContent'] == 230
    assert by_name['kKeywordTypeAmmo'] == 231
    assert by_name['kClothesitemkeyword'] == 394
    assert by_name['kKeywordBypassDestroyedExplosionTest'] == 395
    assert values[-1] == ('kTotal', 396)
    numbers = [v for _n, v in values]
    assert len(numbers) == len(set(numbers)) == 392
    with pytest.raises(L.LayoutPatchError):           # already patched
        L._patch_default_object(values)


# ---------------------------------------------------------------------------
# Full table on a synthetic parse
# ---------------------------------------------------------------------------

def test_runtime_table_runs_end_to_end_and_checks_dependent_sizes(monkeypatch):
    table = L.RuntimeLayouts('test', records=[_patch('240', 'RE::BSResource::StreamBase')])
    monkeypatch.setitem(L.RUNTIMES, 'test', table)
    monkeypatch.setitem(L.EXPECTED_DEPENDENT_SIZES, 'test', {
        'RE::BSResource::Archive2::ReaderStream': 0x48})
    structs = _streams()
    summary = L.apply_f4_layouts(structs, {}, 'test', verbose=False)
    assert summary['records'] == ['RE::BSResource::StreamBase 0x10->0x18']
    assert len(summary['propagated']) == 2
    monkeypatch.setitem(L.EXPECTED_DEPENDENT_SIZES, 'test', {
        'RE::BSResource::Archive2::ReaderStream': 0x40})
    with pytest.raises(L.LayoutPatchError):           # dependent disagrees with the game
        L.apply_f4_layouts(_streams(), {}, 'test', verbose=False)


def test_flattening_a_patched_hierarchy_keeps_members_disjoint():
    base = _rec('RE::BSShader', 0x118, [
        ('refCount', 'u32', 0x8, 4), ('shaderType', 'i32', 0x18, 4),
        ('vertexShaders', 'arr:u8:48', 0x20, 0x30), ('fxpFilename', 'ptr:i8', 0x110, 8)])
    derived = _rec('RE::BSUtilityShader', 0x120, [
        ('refCount', 'u32', 0x8, 4), ('shaderType', 'i32', 0x18, 4),
        ('vertexShaders', 'arr:u8:48', 0x20, 0x30), ('fxpFilename', 'ptr:i8', 0x110, 8),
        ('currentTechniqueID', 'u32', 0x118, 4), ('currentDecl', 'u32', 0x11C, 4)],
        pdb_bases=[('RE::BSShader', 0)])
    structs = {r['full_name']: r for r in (base, derived)}
    patch = _patch('ng', 'RE::BSShader')
    L._check_anchors(base, patch)
    L._splice_record(base, patch.splices[0], validate=True)
    L._propagate(structs, patch.name,
                 lambda s, o: L._splice_record(s, patch.splices[0], o), 0x78, [])
    assert derived['size'] == 0x198
    assert ('currentTechniqueID', 0x190, 4) in _layout(derived)
    flatten_structs(copy.deepcopy(structs))
    for rec in structs.values():
        _no_overlap(rec)


# ---------------------------------------------------------------------------
# Generator hooks
# ---------------------------------------------------------------------------

def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_flat_generator_patches_only_the_measured_runtimes():
    parser = _load('f4_layout_parser_under_test', HERE / 'parse_commonlib_types.py')
    assert {k: v.runtime for k, v in parser.LAYOUT_PATCHES.items()} == {
        'f4_ng': 'ng', 'f4_240': '240'}
    targets = {t[0] for t in parser.F4_TARGETS}
    assert set(parser.LAYOUT_PATCHES) <= targets


_CLF4VR_DIR = HERE.parent / 'commonlibf4vr'
_CLF4VR_INCLUDE = HERE.parents[1] / 'extern' / 'CommonLibF4VR' / 'CommonLibF4' / 'include'


@pytest.mark.skipif(not os.path.isdir(_CLF4VR_INCLUDE),
                    reason='CommonLibF4VR submodule is not checked out')
def test_clf4vr_generator_uses_only_the_vr_table():
    source = (_CLF4VR_DIR / 'parse_commonlib_types.py').read_text(encoding='utf-8')
    assert "base.LAYOUT_PATCHES = {'f4_vr': _f4_layouts.layout_patcher('clf4vr')}" in source
    module = _load('clf4vr_layout_hook_under_test',
                   _CLF4VR_DIR / 'parse_commonlib_types.py')
    assert {k: v.runtime for k, v in module.base.LAYOUT_PATCHES.items()} == {
        'f4_vr': 'clf4vr'}
