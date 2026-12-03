"""Per-runtime header layout fixes (skyrim_header_fixes) and their hook wiring."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'core'))

import skyrim17_layouts as L  # noqa: E402
import skyrim_header_fixes as H  # noqa: E402
from ghidra_import_gen import flatten_structs  # noqa: E402


def _rec(full, size, fields, pdb_bases=(), **extra):
    rec = {'name': full.split('::')[-1], 'full_name': full, 'size': size,
           'record_kind': 'class', 'category': '/CommonLibSSE/RE',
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
    return next(p for p in H.patches_for(runtime) if p.name == name)


def _apply(structs, runtime, *names):
    patches = [p for p in H.patches_for(runtime) if p.name in names]
    assert len(patches) == len(names)
    return H.apply_header_fixes(structs, {}, runtime, record_patches=patches,
                                verbose=False)


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------

def test_fix_tables_are_self_consistent():
    for runtimes, patch in H.FIXES:
        assert runtimes and set(runtimes) <= set(H.RUNTIMES), patch.name
        assert patch.source == 'header'
        assert sum(s.delta for s in patch.splices) == patch.new_size - patch.old_size
        for splice in patch.splices + tuple(s for _n, s in patch.absorbers):
            assert len(set(splice.expect)) == len(splice.expect)
            spans = []
            for spec in splice.fields:
                if isinstance(spec, tuple):
                    assert spec[1] in splice.expect, (patch.name, spec)
                    offset = spec[2]
                else:
                    offset = spec['offset']
                    spans.append((offset, offset + spec['size']))
                assert splice.at <= offset < splice.at + splice.new_len, (patch.name, spec)
            spans.sort()
            for (_a0, a1), (b0, _b1) in zip(spans, spans[1:]):
                assert a1 <= b0, (patch.name, a1, b0)
        for _name, splice in patch.absorbers:
            assert splice.delta == 0
    for runtime in H.RUNTIMES:
        names = [p.name for p in H.patches_for(runtime)]
        assert len(names) == len(set(names)), runtime


_COMMON = {
    'RE::ExtraTresPassPackage': (0x20, 0x18),
    'RE::ExtraGIDBuffer': (0x18, 0x20),
    'RE::SaveStorageWrapper': (0x38, 0x30),
    'RE::BSStream': (0x638, 0x630),
    'RE::BGSImpactManager': (0x20, 0x58),
    'RE::bhkCharacterRigidBody': (0x270, 0x20),
    'RE::hkbCharacterSetup': (0x68, 0x58),
    'RE::hkbCharacterData': (0xA0, 0xB0),
    'RE::hkbAnimationBindingSet': (0x30, 0x20),
    'RE::hkbProjectStringData': (0x80, 0x78),
    'RE::hkpCompressedMeshShape': (0x120, 0x130),
}


def test_every_runtime_gets_exactly_its_binary_confirmed_fixes():
    # Sizes are the scalar deleting destructors of each staged executable.
    def sizes(runtime):
        return {p.name: (p.old_size, p.new_size) for p in H.patches_for(runtime)}

    ae_family = dict(_COMMON, **{'RE::BSCubeMapCamera': (0x188, 0x1C8)})
    assert sizes('ae') == ae_family
    assert sizes('17104') == ae_family
    assert sizes('16640') == dict(ae_family, **{
        'RE::BSWin32SystemUtility': (0x210, 0x188),
        'RE::BSResource::StreamBase': (0x18, 0x10),
        'RE::Console': (0x50, 0x58),
        'RE::TES': (0x2C0, 0x2B8),
        'RE::BGSSaveLoadManager': (0x418, 0x3D0)})
    assert sizes('se') == dict(ae_family, **{
        'RE::BSWin32SystemUtility': (0x210, 0x188),     # 0x178 after its base
        'RE::BSSystemUtility': (0x128, 0x118)})
    assert sizes('vr') == dict(_COMMON, **{
        'RE::BSCubeMapCamera': (0x208, 0x248),
        'RE::BSWin32SystemUtility': (0x210, 0x1E8),     # 0x1D8 after its base
        'RE::BSSystemUtility': (0x128, 0x118),
        'RE::BGSSaveLoadManager': (0x3D8, 0x3D0),       # 0x3D8 after BSThread
        'RE::BGSSaveLoadManager::RUNTIME_DATA': (0x128, 0x120),
        'RE::BSThread': (0x50, 0x58),
        'RE::Console': (0x70, 0x68)})
    with pytest.raises(ValueError):
        H.patches_for('svr')


def test_derived_patches_precede_their_base_patches():
    for runtime in ('se', 'vr'):
        names = [p.name for p in H.patches_for(runtime)]
        assert names.index('RE::BSWin32SystemUtility') < names.index('RE::BSSystemUtility')
    names = [p.name for p in H.patches_for('vr')]
    assert names.index('RE::BGSSaveLoadManager') < names.index('RE::BSThread')


# ---------------------------------------------------------------------------
# Rewrites
# ---------------------------------------------------------------------------

def test_tail_member_removal_and_fail_closed_on_a_fixed_header():
    st = _rec('RE::ExtraTresPassPackage', 0x20, [
        ('next', 'ptr', 0x8, 8), ('pack', 'ptr', 0x10, 8), ('unk18', 'u64', 0x18, 8)],
        [('RE::BSExtraData', 0)])
    structs = {st['full_name']: st}
    _apply(structs, 'se', 'RE::ExtraTresPassPackage')
    assert st['size'] == 0x18 and _layout(st) == [('next', 0x8, 8), ('pack', 0x10, 8)]
    # An upstream header that already dropped unk18 is not rewritten again.
    with pytest.raises(L.LayoutPatchError):
        _apply(structs, 'se', 'RE::ExtraTresPassPackage')


def test_havok_members_follow_the_engine_reflection():
    names = ['modelUpMS', 'modelForwardMS', 'modelRightMS', 'characterPropertyInfos',
             'numBonesPerLod', 'characterPropertyValues', 'footIkDriverInfo',
             'handIkDriverInfo', 'aiControlDriverInfo', 'stringData']
    offsets = [0x28, 0x38, 0x48, 0x58, 0x68, 0x78, 0x80, 0x88, 0x90, 0x98]
    sizes = [0x10] * 5 + [8] * 5
    data = _rec('RE::hkbCharacterData', 0xA0, [
        ('memSizeAndFlags', 'u16', 8, 2), ('characterControllerSetup', 'arr:u8:24', 0x10, 0x18)]
        + [(n, 'u64' if s == 8 else 'arr:f32:4', o, s)
           for n, o, s in zip(names, offsets, sizes)])
    holder = _rec('RE::hkbCharacterSetup', 0x68, [
        ('data', 'struct:RE::hkRefPtr<RE::hkbCharacterData>', 0x40, 8),
        ('unscaledAnimationSkeleton', 'u64', 0x48, 8), ('mirroredSkeleton', 'u64', 0x50, 8),
        ('characterPropertyIdMap', 'u64', 0x58, 8), ('criticalSection', 'ptr', 0x60, 8)])
    structs = {r['full_name']: r for r in (data, holder)}
    _apply(structs, 'ae', 'RE::hkbCharacterData', 'RE::hkbCharacterSetup')
    layout = dict((n, o) for n, o, _s in _layout(data))
    assert (layout['modelUpMS'], layout['characterPropertyInfos'], layout['stringData'],
            layout['mirroredSkeletonInfo'], layout['scale'], layout['numFloatSlots']) == (
        0x30, 0x60, 0x98, 0xA0, 0xA8, 0xAE)
    assert 'aiControlDriverInfo' not in layout and data['size'] == 0xB0
    assert _layout(holder)[1:] == [('mirroredSkeleton', 0x48, 8),
                                   ('characterPropertyIdMap', 0x50, 8)]
    assert holder['size'] == 0x58
    _no_overlap(data)


def _rigid_body_pair(derived=False):
    body = _rec('RE::bhkCharacterRigidBody', 0x270, [
        ('referencedObject', 'u64', 0x10, 8), ('serializable', 'ptr', 0x18, 8),
        ('rigidBody', 'ptr:struct:RE::bhkRigidBody', 0x20, 8),
        ('unk28', 'ptr:struct:RE::NiAVObject', 0x28, 8),
        ('ignoredCollisionStartCollector', 'struct:RE::bhkCharacterPointCollector',
         0x30, 0x240)], [('RE::bhkSerializable', 0)])
    controller = _rec('RE::bhkCharRigidBodyController', 0x5B0, [
        ('unk328', 'u64', 0x328, 8),
        ('charRigidBody', 'struct:RE::bhkCharacterRigidBody', 0x340, 0x270)],
        [('RE::bhkCharacterController', 0)])
    recs = [body, controller,
            _rec('RE::bhkCharacterPointCollector', 0x240, []),
            _rec('RE::bhkRigidBody', 0x40, []), _rec('RE::NiAVObject', 0x110, [])]
    if derived:
        recs.append(_rec('RE::DerivedController', 0x5C0, [
            ('charRigidBody', 'struct:RE::bhkCharacterRigidBody', 0x340, 0x270),
            ('extra', 'u64', 0x5B0, 8)], [('RE::bhkCharRigidBodyController', 0)]))
    return {r['full_name']: r for r in recs}


def test_misplaced_members_move_into_the_embedding_class_which_keeps_its_size():
    structs = _rigid_body_pair(derived=True)
    summary = _apply(structs, 'se', 'RE::bhkCharacterRigidBody')
    body = structs['RE::bhkCharacterRigidBody']
    assert body['size'] == 0x20 and [n for n, _o, _s in _layout(body)] == [
        'referencedObject', 'serializable']
    expected = [('charRigidBody', 0x340, 0x20), ('rigidBody', 0x360, 8),
                ('unk368', 0x368, 8), ('ignoredCollisionStartCollector', 0x370, 0x240)]
    controller = structs['RE::bhkCharRigidBodyController']
    assert controller['size'] == 0x5B0 and _layout(controller)[1:] == expected
    # A class deriving from the controller gets the same in-place rewrite and
    # is not shrunk by the generic propagation.
    derived = structs['RE::DerivedController']
    assert derived['size'] == 0x5C0
    assert _layout(derived) == expected + [('extra', 0x5B0, 8)]
    assert any('absorbs' in line for line in summary['propagated'])
    flatten_structs(structs)
    for rec in structs.values():
        _no_overlap(rec)


def _system_utility(win32_tail):
    base_fields = [('notifying', 'bool', 0x58, 1), ('unk060', 'arr:u64:24', 0x60, 0xC0),
                   ('unk120', 'u8', 0x120, 1), ('unk121', 'u8', 0x121, 1),
                   ('pad122', 'u16', 0x122, 2), ('pad124', 'u32', 0x124, 4)]
    base = _rec('RE::BSSystemUtility', 0x128, base_fields,
                [('RE::BSTEventSink<RE::BSGamepadEvent>', 0)])
    own = [('steamcallback_GameOverlayActivated', 'struct:RE::Cb', 0x128, 0x28),
           ('steamcallback_FloatingGamepadTextInputDismissed', 'struct:RE::Cb', 0x150, 0x28),
           ('steamcallback_GamepadTextInputDismissed', 'struct:RE::Cb', 0x178, 0x28),
           ('steamcallresult_EncryptedAppTicketResponse', 'struct:RE::Cr', 0x1A0, 0x30),
           ('virtualKeyboardDone', 'ptr', 0x1D0, 8), ('virtualKeyboardCancel', 'ptr', 0x1D8, 8),
           ('virtualKeyboardUserParam', 'ptr:void', 0x1E0, 8),
           ('steamAPIInitialized', 'bool', 0x1E8, 1), ('pad1E9', 'u8', 0x1E9, 1),
           ('pad1EA', 'u16', 0x1EA, 2), ('pad1EC', 'u32', 0x1EC, 4),
           ('steamClient', 'ptr', 0x1F0, 8), ('steamPipe', 'i32', 0x1F8, 4),
           ('pad1FC', 'u32', 0x1FC, 4), ('steamUtils', 'ptr', 0x200, 8),
           ('isRunningOnSteamDeck', 'bool', 0x208, 1)]
    win32 = _rec('RE::BSWin32SystemUtility', 0x210, base_fields + own,
                 [('RE::BSSystemUtility', 0), ('RE::BSTEventSink<RE::BSGamepadEvent>', 0)])
    return {r['full_name']: r for r in (base, win32)}


@pytest.mark.parametrize('runtime, base_size, expected, size', [
    # SE ctor: callback 0x118, steamAPIInitialized 0x140, call result 0x148.
    ('se', 0x118, [('steamcallback_GameOverlayActivated', 0x118),
                   ('steamAPIInitialized', 0x140),
                   ('steamcallresult_EncryptedAppTicketResponse', 0x148)], 0x178),
    # 1.6.640 ctor: callback 0x128, call result 0x150, steamAPIInitialized 0x180.
    ('16640', 0x128, [('steamcallback_GameOverlayActivated', 0x128),
                      ('steamcallresult_EncryptedAppTicketResponse', 0x150),
                      ('steamAPIInitialized', 0x180)], 0x188),
    # VR: the SE members, then the BSDAUUpdateThread at 0x178.
    ('vr', 0x118, [('steamcallback_GameOverlayActivated', 0x118),
                   ('steamAPIInitialized', 0x140),
                   ('steamcallresult_EncryptedAppTicketResponse', 0x148),
                   ('dauUpdateThread', 0x178)], 0x1D8),
])
def test_system_utilities_take_each_runtimes_own_order(runtime, base_size, expected, size):
    structs = _system_utility(True)
    names = [p.name for p in H.patches_for(runtime)
             if p.name in ('RE::BSWin32SystemUtility', 'RE::BSSystemUtility')]
    _apply(structs, runtime, *names)
    assert structs['RE::BSSystemUtility']['size'] == base_size
    win32 = structs['RE::BSWin32SystemUtility']
    assert win32['size'] == size
    layout = [(n, o) for n, o, _s in _layout(win32) if o >= base_size and not n.startswith('pad')]
    assert layout == expected
    _no_overlap(win32)


def test_stream_base_change_reaches_every_derived_stream():
    fields = [('totalSize', 'u32', 8, 4), ('unk0C', 'u32', 0xC, 4), ('flags', 'u32', 0x10, 4)]
    base = _rec('RE::BSResource::StreamBase', 0x18, fields)
    stream = _rec('RE::BSResource::Stream', 0x18, fields, [('RE::BSResource::StreamBase', 0)])
    archive = _rec('RE::BSResource::ArchiveStream', 0x30, fields + [
        ('source', 'ptr', 0x18, 8), ('startOffset', 'u32', 0x20, 4)],
        [('RE::BSResource::Stream', 0), ('RE::BSResource::StreamBase', 0)])
    compressed = _rec('RE::BSResource::CompressedArchiveStream', 0x40, fields + [
        ('source', 'ptr', 0x18, 8), ('startOffset', 'u32', 0x20, 4),
        ('buffer', 'ptr', 0x30, 8)],
        [('RE::BSResource::ArchiveStream', 0), ('RE::BSResource::Stream', 0),
         ('RE::BSResource::StreamBase', 0)])
    structs = {r['full_name']: r for r in (base, stream, archive, compressed)}
    _apply(structs, '16640', 'RE::BSResource::StreamBase')
    assert [r['size'] for r in (base, stream, archive, compressed)] == [0x10, 0x10, 0x28, 0x38]
    assert _layout(compressed) == [('totalSize', 8, 4), ('flags', 0xC, 4),
                                   ('source', 0x10, 8), ('startOffset', 0x18, 4),
                                   ('buffer', 0x28, 8)]


def test_vr_thread_growth_replaces_the_misattributed_save_manager_qword():
    thread_fields = [('threadID', 'u32', 0x40, 4), ('ownerThreadID', 'u32', 0x44, 4),
                     ('initialized', 'bool', 0x48, 1), ('pad49', 'u8', 0x49, 1),
                     ('pad4A', 'u16', 0x4A, 2), ('pad4C', 'u32', 0x4C, 4)]
    bs_thread = _rec('RE::BSThread', 0x50, thread_fields)
    save_thread = _rec('RE::BGSSaveLoadManager::Thread', 0xC0, thread_fields + [
        ('isRunnning', 'bool', 0x50, 1), ('haveTask', 'u64', 0x58, 8)],
        [('RE::BSThread', 0)])
    queue = 'struct:RE::Queue'
    manager = _rec('RE::BGSSaveLoadManager', 0x3D8, [
        ('unk2A8', 'u64', 0x2A8, 8),
        ('thread', 'struct:RE::BGSSaveLoadManager::Thread', 0x2B0, 0xC0),
        ('unk370', queue, 0x370, 0x60), ('unk3D0', 'u64', 0x3D0, 8)])
    view = _rec('RE::BGSSaveLoadManager::RUNTIME_DATA', 0x128, [
        ('thread', 'struct:RE::BGSSaveLoadManager::Thread', 0, 0xC0),
        ('unk370', queue, 0xC0, 0x60), ('unk3D0', 'u64', 0x120, 8)], has_vtable=False)
    structs = {r['full_name']: r for r in (bs_thread, save_thread, manager, view,
                                           _rec('RE::Queue', 0x60, []))}
    _apply(structs, 'vr', 'RE::BGSSaveLoadManager', 'RE::BGSSaveLoadManager::RUNTIME_DATA',
           'RE::BSThread')
    assert [r['size'] for r in (bs_thread, save_thread, manager, view)] == [
        0x58, 0xC8, 0x3D8, 0x128]
    assert _layout(save_thread)[2:4] == [('unk48', 0x48, 8), ('initialized', 0x50, 1)]
    assert _layout(manager)[-2:] == [('thread', 0x2B0, 0xC8), ('unk370', 0x378, 0x60)]
    assert _layout(view) == [('thread', 0, 0xC8), ('unk370', 0xC8, 0x60)]


def test_a_missing_field_type_or_target_fails_closed():
    structs = {'RE::BGSImpactManager': _rec('RE::BGSImpactManager', 0x20, [])}
    with pytest.raises(L.LayoutPatchError, match='RE::BSTArray<void \\*>'):
        _apply(copy.deepcopy(structs), 'se', 'RE::BGSImpactManager')
    structs['RE::BSTArray<void *>'] = _rec('RE::BSTArray<void *>', 0x18, [], has_vtable=False)
    _apply(structs, 'se', 'RE::BGSImpactManager')
    assert structs['RE::BGSImpactManager']['size'] == 0x58
    with pytest.raises(L.LayoutPatchError, match='was not parsed'):
        _apply({}, 'se', 'RE::BSStream')


# ---------------------------------------------------------------------------
# Hook wiring
# ---------------------------------------------------------------------------

def test_runtime_hook_runs_the_1_7_rewrite_only_for_17104(monkeypatch):
    calls = []
    monkeypatch.setattr(H, 'apply_ae17_layouts',
                        lambda structs, enums: calls.append('ae17') or {})
    monkeypatch.setattr(H, 'apply_header_fixes',
                        lambda structs, enums, runtime: calls.append(runtime) or {})
    for runtime in H.RUNTIMES:
        hook = H.runtime_layout_patch(runtime)
        assert hook.runtime == runtime
        hook({}, {})
    assert calls == ['se', '16640', 'ae', 'ae17', '17104', 'vr']
    with pytest.raises(ValueError):
        H.runtime_layout_patch('svr')


def test_generators_wire_the_hook_per_runtime():
    source = (HERE / 'parse_commonlib_types.py').read_text(encoding='utf-8')
    start = source.index('\nVERSIONS = {')
    versions = source[start:source.index('\n}\n', start)]
    for runtime in ('se', 'ae', '16640', '17104'):
        block = versions[versions.index("'{}': {{".format(runtime)):]
        block = block[:block.index('},')]
        assert "'layout_patch': _runtime_layout_patch('{}')".format(runtime) in block
    # The powerof3 VR approximation parses SE headers: no VR fixes apply.
    svr = versions[versions.index("'svr': {"):]
    assert "'layout_patch'" not in svr
    clvr = (HERE.parent / 'commonlibvr' / 'parse_commonlib_types.py').read_text(
        encoding='utf-8')
    block = clvr[clvr.index("    'svr': {"):]
    block = block[:block.index('},')]
    assert "'layout_patch': runtime_layout_patch('vr')" in block
