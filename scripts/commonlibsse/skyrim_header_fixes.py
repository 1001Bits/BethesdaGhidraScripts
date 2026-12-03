"""Per-runtime corrections of CommonLib record layouts the executables refute.

``core/layout_binary_check.py`` compares every generated record with the size
the game itself frees in the scalar deleting destructor (and allocates at
``MemoryManager::Allocate`` sites).  The records below are the MISMATCHes whose
real layout is clear-cut: the exact size is proven, and the wrong fields are
located by constructor/destructor stores, member accesses or the RTTI class
hierarchy.  Each one is rewritten here for the runtimes the evidence covers,
with the same machinery and fail-closed checks as ``skyrim17_layouts`` (a
record is touched only when its parsed shape is exactly the header shape the
patch was written against; size changes reach every derived/embedding record).

Runtimes: ``se`` (1.5.97), ``16640`` (1.6.640), ``ae`` (1.6.1170), ``17104``
(1.7.104) parse the pinned powerof3 CommonLibSSE; ``vr`` (1.4.15) parses the
pinned alandtse CommonLibVR with ``ENABLE_SKYRIM_VR``.  Addresses are RVAs in
the staged executables (``exes/skyrim/<runtime>/``; 1.7.104: the Steamless
``.unpacked.exe``).  "dtor" is the scalar deleting destructor (vtable slot 0)
and the size it passes to ``operator delete``.

Havok classes are checked against the engine's own Havok reflection: the
static ``hkClass`` constructor call (``objectSize`` in ``r9d``, member table)
and the ``hkClassMember`` records (name, offset) the serializer uses.
"""

from __future__ import annotations

from typing import Callable, Dict, Iterable, Tuple

from skyrim17_layouts import (LayoutPatchError, RecordPatch, Splice, _f, _moved,
                              apply_ae17_layouts, apply_record_patches)

RUNTIMES = ('se', '16640', 'ae', '17104', 'vr')
_ALL = RUNTIMES


def _patch(name, old_size, new_size, splices, anchors=(), absorbers=()):
    return RecordPatch(name, old_size, new_size, splices, anchors=anchors,
                       absorbers=absorbers, source='header')


# ---------------------------------------------------------------------------
# Every runtime
# ---------------------------------------------------------------------------

# unk18 does not exist.  dtor 0x18: SE 0x131520, 1.6.640 0x139E90, 1.6.1170
# 0x178770, 1.7.104 0x17DD70, VR 0x141CB0.  SE 0x10FD95..0x10FDCA allocates
# 0x18 (MemoryManager::Allocate 0xC02260) and stores vtable/next/pack at
# 0x0/0x8/0x10 only; the dtor 0x135830 releases pack and nothing after it.
_EXTRA_TRESPASS_PACKAGE = _patch('RE::ExtraTresPassPackage', 0x20, 0x18, [
    Splice(0x18, 8, 0, expect=['unk18']),
], anchors=[('pack', 0x10)])

# A u32 byte count follows the buffer.  dtor 0x20: SE 0x130300, 1.6.640
# 0x138C50, 1.6.1170 0x177530, 1.7.104 0x17CB30, VR 0x140A90.  The extra-data
# loader (SE 0x1099E2) allocates 0x20, zeroes the u32 at 0x18 and stores there
# the length it reads into the new buffer (0x109A36/0x109A3A/0x109A3E).
_EXTRA_GID_BUFFER = _patch('RE::ExtraGIDBuffer', 0x18, 0x20, [
    Splice(0x18, 0, 8, fields=[
        _f('bufferSize', 'u32', 0x18, 4), _f('pad1C', 'u32', 0x1C, 4)]),
], anchors=[('buffer', 0x10)])

# unk30 does not exist.  dtor 0x30: SE 0x59A510, 1.6.640 0x5CE090, 1.6.1170
# 0x627C00, 1.7.104 0x63A700, VR 0x5A1BD0; the SE ctor 0x59A120 stores up to
# the u32 at 0x28.  (Its RTTI hierarchy is SaveStorageWrapper -> BSStorage:
# the BSMemStorage base the header names is not one; the 0x20/0x28 members
# keep their inherited names.)
_SAVE_STORAGE_WRAPPER = _patch('RE::SaveStorageWrapper', 0x38, 0x30, [
    Splice(0x30, 8, 0, expect=['unk30']),
], anchors=[('file', 0x20)])

# unk630 does not exist.  dtor 0x630: SE 0x14D680, 1.6.640 0x157F80, 1.6.1170
# 0x196860, 1.7.104 0x19BE10, VR 0x15E0B0 (NiStream: 0x620, SE 0xC5EC20).
# The dtor 0x14CC20 releases 0x620/0x628 only; a stack BSStream (SE 0x4A0C6F)
# initialises exactly 0x620 and 0x628 after the NiStream ctor.
_BS_STREAM = _patch('RE::BSStream', 0x638, 0x630, [
    Splice(0x630, 8, 0, expect=['unk630']),
], anchors=[('nodeReferences', 0x628)])

# The header declares no members.  dtor 0x58: SE 0x5BBB60, 1.6.640 0x5F5440,
# 1.6.1170 0x64F1E0, 1.7.104 0x661BD0, VR 0x5C3F80.  SE ctor 0x5B9A40: qword 0
# at 0x20 (a heap block the dtor 0x5BA7C0 frees through 0x5BA360), a BSTArray
# at 0x28 (allocator ctor 0xC04CA0 at 0x28, size ctor 0xC04970 at 0x38; the
# dtor frees its buffer without per-element destructors), 0 at 0x40, 0/1 at
# 0x48/0x4C, a u16 0 at 0x50.
_BGS_IMPACT_MANAGER = _patch('RE::BGSImpactManager', 0x20, 0x58, [
    Splice(0x20, 0, 0x38, fields=[
        _f('unk20', 'ptr:void', 0x20, 8),
        _f('unk28', 'struct:RE::BSTArray<void *>', 0x28, 0x18),
        _f('unk40', 'u64', 0x40, 8), _f('unk48', 'u32', 0x48, 4),
        _f('unk4C', 'u32', 0x4C, 4), _f('unk50', 'u16', 0x50, 2),
        _f('pad52', 'u16', 0x52, 2), _f('pad54', 'u32', 0x54, 4)]),
])


def _cube_map_camera(base: int, lod_adjust: int) -> RecordPatch:
    """Members appended after NiCamera (``base`` = sizeof(NiCamera); its last
    member ``lodAdjust`` is at ``lod_adjust``).

    dtor 0x1C8 (SE 0x1302780, 1.6.640 0x1427BF0, 1.6.1170 0x14EDD40,
    1.7.104 0x155A2C0) / 0x248 (VR 0x13450A0).  SE ctor 0x1301C50 after the
    NiCamera ctor: a BSTArray at 0x188 whose dtor 0x1A5900 releases 8-byte
    NiPointer elements, two NiPointers at 0x1A0/0x1A8 to new 0x180-byte
    BSShaderAccumulators (ctor 0x12C9C90), a NiPointer at 0x1B0 to a new
    0x188-byte NiCamera (ctor 0xC65090), qwords 0 at 0x1B8/0x1C0; the dtor
    0x1301ED0 releases 0x1B0/0x1A8/0x1A0 and the array.  VR ctor 0x1344550 /
    dtor 0x13447D0: the same members from 0x208 (array 0x208, 0x1B0-byte VR
    BSShaderAccumulators at 0x220/0x228, NiCamera 0x230, qwords 0x238/0x240).
    """
    def at(rel):
        return base + rel

    return _patch('RE::BSCubeMapCamera', base, base + 0x40, [
        Splice(base, 0, 0x40, fields=[
            _f('unk{:X}'.format(at(0)), 'struct:RE::BSTArray<void *>', at(0), 0x18),
            _f('unk{:X}'.format(at(0x18)),
               'struct:RE::NiPointer<RE::BSShaderAccumulator>', at(0x18), 8),
            _f('unk{:X}'.format(at(0x20)),
               'struct:RE::NiPointer<RE::BSShaderAccumulator>', at(0x20), 8),
            _f('unk{:X}'.format(at(0x28)), 'struct:RE::NiPointer<RE::NiCamera>',
               at(0x28), 8),
            _f('unk{:X}'.format(at(0x30)), 'u64', at(0x30), 8),
            _f('unk{:X}'.format(at(0x38)), 'u64', at(0x38), 8)]),
    ], anchors=[('lodAdjust', lod_adjust)])


# The header's own members belong to bhkCharRigidBodyController: the class is
# just its bhkSerializable base.  dtor 0x20: SE 0xDF3910, 1.6.640 0xE48EF0,
# 1.6.1170 0xED57C0, 1.7.104 0x109C320, VR 0xE48910; both allocators (SE
# 0xE34530, 0xE34670) allocate 0x20.  The controller (0x5B0, VERIFIED) builds it at
# 0x340 (SE ctor 0xDF1460: vtable store 0xDF14C5), stores 0 at 0x360 and
# constructs a bhkCharacterPointCollector at 0x370 (0xE32B10, vtable store
# 0xE32B56) -- the header's rigidBody/unk28/collector at 0x20/0x28/0x30 of the
# 0x340 member.  The controller keeps its size; those fields move into it.
_BHK_CHARACTER_RIGID_BODY = _patch('RE::bhkCharacterRigidBody', 0x270, 0x20, [
    Splice(0x20, 0x250, 0, expect=['rigidBody', 'unk28',
                                   'ignoredCollisionStartCollector']),
], anchors=[('serializable', 0x18)], absorbers=[
    ('RE::bhkCharRigidBodyController', Splice(0x340, 0x270, 0x270, expect=[
        'charRigidBody'], fields=[
        _f('charRigidBody', 'struct:RE::bhkCharacterRigidBody', 0x340, 0x20),
        _f('rigidBody', 'ptr:struct:RE::bhkRigidBody', 0x360, 8),
        _f('unk368', 'ptr:struct:RE::NiAVObject', 0x368, 8),
        _f('ignoredCollisionStartCollector',
           'struct:RE::bhkCharacterPointCollector', 0x370, 0x240)])),
])

# unscaledAnimationSkeleton and criticalSection do not exist.  Havok
# reflection (SE hkClass ctor 0xC2AA0: objectSize 0x58, members 0x16FD410):
# mirroredSkeleton 0x48, characterPropertyIdMap 0x50.  dtor 0x58: SE
# 0xA24130, 1.6.640 0xA5B5A0, 1.6.1170 0xAE5D00, 1.7.104 0xB000D0, VR
# 0xA5EAE0; the dtor 0xA23DA0 releases the refptrs at 0x50..0x20.
_HKB_CHARACTER_SETUP = _patch('RE::hkbCharacterSetup', 0x68, 0x58, [
    Splice(0x48, 0x20, 0x10, expect=[
        'unscaledAnimationSkeleton', 'mirroredSkeleton', 'characterPropertyIdMap',
        'criticalSection'], fields=[
        _moved('mirroredSkeleton', 0x48), _moved('characterPropertyIdMap', 0x50)]),
], anchors=[('data', 0x40)])

# hkVector4 members are 16-aligned (0x30, not 0x28), there is no
# aiControlDriverInfo, and mirroredSkeletonInfo/scale/numHands/numFloatSlots
# follow stringData.  Havok reflection (SE hkClass ctor 0xC29D0: objectSize
# 0xB0, members 0x1707770): characterControllerInfo 0x10, modelUpMS 0x30,
# modelForwardMS 0x40, modelRightMS 0x50, characterPropertyInfos 0x60,
# numBonesPerLod 0x70, characterPropertyValues 0x80, footIkDriverInfo 0x88,
# handIkDriverInfo 0x90, stringData 0x98, mirroredSkeletonInfo 0xA0, scale
# 0xA8, numHands 0xAC, numFloatSlots 0xAE.  dtor 0xB0: SE 0xA24EC0, 1.6.640
# 0xA5C330, 1.6.1170 0xAE6A90, 1.7.104 0xB00E60, VR 0xA5F870.
_HKB_CHARACTER_DATA = _patch('RE::hkbCharacterData', 0xA0, 0xB0, [
    Splice(0x28, 0x78, 0x88, expect=[
        'modelUpMS', 'modelForwardMS', 'modelRightMS', 'characterPropertyInfos',
        'numBonesPerLod', 'characterPropertyValues', 'footIkDriverInfo',
        'handIkDriverInfo', 'aiControlDriverInfo', 'stringData'], fields=[
        _f('pad28', 'u64', 0x28, 8),
        _moved('modelUpMS', 0x30), _moved('modelForwardMS', 0x40),
        _moved('modelRightMS', 0x50), _moved('characterPropertyInfos', 0x60),
        _moved('numBonesPerLod', 0x70), _moved('characterPropertyValues', 0x80),
        _moved('footIkDriverInfo', 0x88), _moved('handIkDriverInfo', 0x90),
        _moved('stringData', 0x98),
        _moved('aiControlDriverInfo', 0xA0, 'mirroredSkeletonInfo'),
        _f('scale', 'f32', 0xA8, 4), _f('numHands', 'i16', 0xAC, 2),
        _f('numFloatSlots', 'i16', 0xAE, 2)]),
], anchors=[('characterControllerSetup', 0x10)])

# assetBundles does not exist.  SE 0x9FBDD7 allocates 0x20 and initialises
# only the hkArray at 0x10 (0x10/0x18/0x1C); the dtor 0xA1DA90 frees that
# array of 8-byte elements and nothing else.  dtor 0x20: SE 0x9FC1E0, 1.6.640
# 0xA33650, 1.6.1170 0xABDDB0, 1.7.104 0xAD8180, VR 0xA36D30.
_HKB_ANIMATION_BINDING_SET = _patch('RE::hkbAnimationBindingSet', 0x30, 0x20, [
    Splice(0x20, 0x10, 0, expect=['assetBundles']),
], anchors=[('bindings', 0x10)])

# scriptsPath does not exist.  Havok reflection (SE hkClass ctor 0xC7490:
# objectSize 0x78, members 0x16FC2C0): characterPath 0x60, fullPathToSource
# 0x68, rootPath 0x70.  dtor 0x78: SE 0xA08C80, 1.6.640 0xA400F0, 1.6.1170
# 0xACA850, 1.7.104 0xAE4C20, VR 0xA437D0.
_HKB_PROJECT_STRING_DATA = _patch('RE::hkbProjectStringData', 0x80, 0x78, [
    Splice(0x68, 0x18, 0x10, expect=['scriptsPath', 'fullPathToSource', 'rootPath'],
           fields=[_moved('fullPathToSource', 0x68), _moved('rootPath', 0x70)]),
], anchors=[('characterPath', 0x60)])

# hkVector4 scaling appended.  Havok reflection (SE hkClass ctor 0xE2AC0:
# objectSize 0x130, 23 members at 0x1E09780, the last scaling at 0x120).
# dtor 0x130: SE 0xE3C010, 1.6.640 0xE94860, 1.6.1170 0xF21130, 1.7.104
# 0x10E6EB0, VR 0xE98260.
_HKP_COMPRESSED_MESH_SHAPE = _patch('RE::hkpCompressedMeshShape', 0x120, 0x130, [
    Splice(0x120, 0, 0x10, fields=[_f('scaling', 'struct:RE::hkVector4', 0x120, 0x10)]),
], anchors=[('namedMaterials', 0x108), ('pad118', 0x118)])

_COMMON = (
    _EXTRA_TRESPASS_PACKAGE, _EXTRA_GID_BUFFER, _SAVE_STORAGE_WRAPPER, _BS_STREAM,
    _BGS_IMPACT_MANAGER, _BHK_CHARACTER_RIGID_BODY, _HKB_CHARACTER_SETUP,
    _HKB_CHARACTER_DATA, _HKB_ANIMATION_BINDING_SET, _HKB_PROJECT_STRING_DATA,
    _HKP_COMPRESSED_MESH_SHAPE,
)


# ---------------------------------------------------------------------------
# Pre-1.6.1130 runtimes (the headers model the 1.6.1130+ layouts only)
# ---------------------------------------------------------------------------

_WIN32_SYSTEM_UTILITY_1130 = [
    'steamcallback_FloatingGamepadTextInputDismissed',
    'steamcallback_GamepadTextInputDismissed',
    'steamcallresult_EncryptedAppTicketResponse', 'virtualKeyboardDone',
    'virtualKeyboardCancel', 'virtualKeyboardUserParam', 'steamAPIInitialized',
    'pad1E9', 'pad1EA', 'pad1EC', 'steamClient', 'steamPipe', 'pad1FC',
    'steamUtils', 'isRunningOnSteamDeck']

# SE/VR order: callback, steamAPIInitialized, call result.  SE ctor 0x13427F0:
# CCallback<GameOverlayActivated_t> vtable at 0x118, byte 0 at 0x140,
# CCallResult<EncryptedAppTicketResponse_t> vtable at 0x148 (0x30 bytes);
# DoInitialize (slot 04, 0x13429A0) stores SteamAPI_Init() at 0x140.  dtor
# 0x178 (0x1342B70).  Offsets here are before the BSSystemUtility fix below
# (-0x10), which this record inherits; the pad names are the final offsets.
_WIN32_SYSTEM_UTILITY_SE = _patch('RE::BSWin32SystemUtility', 0x210, 0x188, [
    Splice(0x150, 0xC0, 0x38, expect=_WIN32_SYSTEM_UTILITY_1130, fields=[
        _moved('steamAPIInitialized', 0x150), _moved('pad1E9', 0x151, 'pad141'),
        _moved('pad1EA', 0x152, 'pad142'), _moved('pad1EC', 0x154, 'pad144'),
        _moved('steamcallresult_EncryptedAppTicketResponse', 0x158)]),
], anchors=[('steamcallback_GameOverlayActivated', 0x128)])

# 1.6.640 order: callback, call result, steamAPIInitialized.  Ctor 0x146B5D0:
# CCallback vtable at 0x128, CCallResult vtable at 0x150, byte 0 at 0x180;
# DoInitialize (slot 04, 0x146B960) stores SteamAPI_Init() at 0x180.  dtor
# 0x188 (0x146BBA0); BSSystemUtility stays 0x128 (VERIFIED, dtor 0x1466E60).
_WIN32_SYSTEM_UTILITY_16640 = _patch('RE::BSWin32SystemUtility', 0x210, 0x188, [
    Splice(0x150, 0xC0, 0x38, expect=_WIN32_SYSTEM_UTILITY_1130, fields=[
        _moved('steamcallresult_EncryptedAppTicketResponse', 0x150),
        _moved('steamAPIInitialized', 0x180), _moved('pad1E9', 0x181, 'pad181'),
        _moved('pad1EA', 0x182, 'pad182'), _moved('pad1EC', 0x184, 'pad184')]),
], anchors=[('steamcallback_GameOverlayActivated', 0x128)])

# VR: the SE members, then a BSWin32SystemUtility::BSDAUUpdateThread (0x60).
# Ctor 0x137FAF0: CCallback vtable at 0x118, byte 0 at 0x140, CCallResult
# vtable at 0x148, BSDAUUpdateThread ctor 0x137FE50 (vtable 0x190F080) on
# 0x178; the dtor 0x1380180 destroys 0x178 first.  dtor 0x1D8 (0x1380240).
# Offsets before the BSSystemUtility fix (-0x10).
_WIN32_SYSTEM_UTILITY_VR = _patch('RE::BSWin32SystemUtility', 0x210, 0x1E8, [
    Splice(0x150, 0xC0, 0x98, expect=_WIN32_SYSTEM_UTILITY_1130, fields=[
        _moved('steamAPIInitialized', 0x150), _moved('pad1E9', 0x151, 'pad141'),
        _moved('pad1EA', 0x152, 'pad142'), _moved('pad1EC', 0x154, 'pad144'),
        _moved('steamcallresult_EncryptedAppTicketResponse', 0x158),
        _f('dauUpdateThread', 'arr:u8:96', 0x188, 0x60)]),
], anchors=[('steamcallback_GameOverlayActivated', 0x128)])

# SE/VR: 0xB8 bytes after the event source, not 0xC8.  dtor 0x118: SE
# 0x133E8D0, VR 0x137BCB0.  The ctors (SE 0x133E6B0, VR 0x137BA90) clear
# 0x80 bytes at 0x60, qwords 0xE0..0xF8 and 0x108/0x10C/0x110/0x114
# (dword/byte/dword/word); the 1.7.104 ctor 0x1599550 has two more qwords
# (0xE0..0x108) and its scalars at 0x110..0x121, which is the 1.6.1130 shape
# the header gives.  The opaque unk060 block loses the 8 bytes and the tail
# bytes do not exist.
_SYSTEM_UTILITY_PRE_AE = _patch('RE::BSSystemUtility', 0x128, 0x118, [
    Splice(0x60, 0xC8, 0xB8, expect=['unk060', 'unk120', 'unk121', 'pad122', 'pad124'],
           fields=[_f('unk060', 'arr:u64:23', 0x60, 0xB8)]),
], anchors=[('notifying', 0x58)])

# 1.6.640: StreamBase is {totalSize 0x08, flags 0x0C} (0x10) as in SE; the u32
# at 0x0C is 1.6.1130+.  The ArchiveStream copy ctor 0xC76A40 copies the
# StreamBase dword at 8 and flags & 1 at 0xC (1.6.1170 0xD01FD0: qword at 8,
# flags at 0x10); every derived member moves -8 (ArchiveStream's refcounted
# pointer 0x10 vs 0x18).
# dtor: StreamBase 0x10 (0xC7A910), Stream 0x10 (0xC7A8E0), AsyncStream 0x18
# (0xC7A7F0), ArchiveStream 0x28 (0xC7A700), CompressedArchiveStream 0x38
# (0xC7A870).
_STREAM_BASE_16640 = _patch('RE::BSResource::StreamBase', 0x18, 0x10, [
    Splice(0xC, 0xC, 4, expect=['unk0C', 'flags'], fields=[_moved('flags', 0xC)]),
], anchors=[('totalSize', 8)])

# 1.6.640: the SE qword at 0x30 is still there; the 1.6.1130 members follow
# at +8.  Ctor 0x899260: qword at 0x30, BSTArray at 0x38 (dtor 0x8993A0:
# data 0x38, size 0x48), u32 at 0x50, u16 0x100 at 0x54, the
# showAchievementWarning byte read/cleared at 0x55; 1.6.1170 (ctor 0x8F3190)
# has the BSTArray at 0x30, u32 0x48, u16 0x100 at 0x4C, byte 0x4D.  dtor 0x58
# (0x89B420).
_CONSOLE_16640 = _patch('RE::Console', 0x50, 0x58, [
    Splice(0x30, 0x20, 0x28, expect=[
        'opcode', 'unk38', 'unk40', 'unk48', 'unk4c', 'showAchievementWarning',
        'ctrlKeyHeld', 'pad4f'], fields=[
        _f('opcode', 'ptr:void', 0x30, 8),
        _moved('opcode', 0x38, 'unk38'), _moved('unk38', 0x40, 'unk40'),
        _moved('unk40', 0x48, 'unk48'), _moved('unk48', 0x50, 'unk50'),
        _moved('unk4c', 0x54, 'unk54'), _moved('showAchievementWarning', 0x55),
        _moved('ctrlKeyHeld', 0x56), _moved('pad4f', 0x57, 'pad57')]),
], anchors=[('fxDelegate', 0x28)])

# 1.6.640: the SE shape.  Ctor 0x15B100 stores qword/word/byte at
# 0x128/0x130/0x132 like SE (0x150DB5..0x150DC9), not 1.6.1170's byte/qword at
# 0x128/0x12C (0x199B5B/0x199B62); worldSpace and everything after are 8 lower
# (0x140..0x170 vs 0x140..0x178, tail stores 0x27C..0x2B0 vs 0x284..0x2B8).
# dtor 0x2B8 (0x1707A0).
_TES_16640 = _patch('RE::TES', 0x2C0, 0x2B8, [
    Splice(0x128, 0x20, 0x18, expect=[
        'unk128', 'landBorderMode', 'borderColorAGBR', 'unk134', 'unk135',
        'unk136', 'runningCellTests', 'runningCellTests2', 'unk139', 'unk13A',
        'unk13B', 'allowUnusedPurge', 'pad13D', 'unk140'], fields=[
        _f('unk128', 'u8', 0x128, 1), _f('showLANDborders', 'bool', 0x129, 1)] + [
        _f('unk{:X}'.format(o), 'u8', o, 1) for o in range(0x12A, 0x130)] + [
        _f('unk130', 'u16', 0x130, 2), _f('unk132', 'u8', 0x132, 1),
        _f('unk133', 'u8', 0x133, 1),
        _moved('unk134', 0x134), _moved('unk135', 0x135), _moved('unk136', 0x136),
        _moved('runningCellTests', 0x137), _moved('runningCellTests2', 0x138),
        _moved('unk139', 0x139), _moved('unk13A', 0x13A), _moved('unk13B', 0x13B),
        _moved('allowUnusedPurge', 0x13C), _moved('pad13D', 0x13D)]),
], anchors=[('unk120', 0x120), ('worldSpace', 0x148)])

# 1.6.640: no 1.6.1130 block before the save thread.  Ctor 0x5B9790 stores
# 0x290..0x2A8 and constructs the Thread at 0x2B0 (vtable store 0x5B9994);
# 1.6.1170 (0x60F140) stores the byte at 0x2F0 and the Thread at 0x2F8.  dtor
# 0x3D0 (0x5C22A0).
_SAVE_LOAD_MANAGER_16640 = _patch('RE::BGSSaveLoadManager', 0x418, 0x3D0, [
    Splice(0x2B0, 0x48, 0, expect=['unk2B0', 'unk2B2', 'unk2B8', 'unk2C0',
                                   'unk2D8', 'unk2F0']),
], anchors=[('unk2A8', 0x2A8)])


# ---------------------------------------------------------------------------
# Skyrim VR (CommonLibVR, ENABLE_SKYRIM_VR)
# ---------------------------------------------------------------------------

# VR inserts a qword before ``initialized``.  Ctor 0xC42BE0 zeroes qwords
# 0x30/0x38/0x40/0x48 and the byte at 0x50 (SE 0xC07D60: 0x30/0x38/0x40 and
# the byte at 0x48); the shutdown clears ``initialized`` at 0x50 (VR 0xC42D60,
# SE 0xC07ED0 at 0x48).  dtor 0x58 (0xC42E70; SE 0x50 at 0xC07FE0).  Every
# derived class is 8 larger: BGSSaveLoadManager::Thread 0xC8 (0x595FC0),
# BSAudioManagerThread 0x70 (0xC31770), BSJobs::JobThread 0xA80 (0xC78CB0),
# JobListManager::ServingThread 0x80 (0x57D200).
_BS_THREAD_VR = _patch('RE::BSThread', 0x50, 0x58, [
    Splice(0x48, 8, 0x10, expect=['initialized', 'pad49', 'pad4A', 'pad4C'], fields=[
        _f('unk48', 'u64', 0x48, 8), _moved('initialized', 0x50),
        _moved('pad49', 0x51, 'pad51'), _moved('pad4A', 0x52, 'pad52'),
        _moved('pad4C', 0x54, 'pad54')]),
], anchors=[('ownerThreadID', 0x44)])

# CommonLibVR's unk3D0 is the save Thread's VR qword (above), not a member of
# its own.  Ctor 0x58D9F0 builds the Thread at 0x2B0 with its members 8 higher
# than SE (0x58DBAF/0x58DBB5; xchg at 0x30C, SE 0x304 at 0x586731) and the
# message queue at 0x378 (0x58DBF2..0x58DC00; SE 0x370 at 0x5866C2); dtor
# 0x3D8 (0x595E10) ends with that queue.  Applied before _BS_THREAD_VR, whose
# Thread growth then restores 0x3D8 (0x128 for the RUNTIME_DATA view at 0x2B0).
_SAVE_LOAD_MANAGER_VR = _patch('RE::BGSSaveLoadManager', 0x3D8, 0x3D0, [
    Splice(0x3D0, 8, 0, expect=['unk3D0']),
], anchors=[('unk370', 0x370)])
# The 1.6.1130 EXTENDED_CONSOLE_DATA block does not exist in VR: the SE
# members follow the VR IMenu (0x40) at +0x10.  Ctor 0x884740: opcode at 0x40,
# BSTArray at 0x48 (dtor 0x884860: data 0x48, size 0x58), u32 0 at 0x60, byte
# 0 at 0x64 -- SE ctor 0x85A010 at 0x30/0x38/0x50/0x54.  dtor 0x68 (0x886AB0).
_CONSOLE_VR = _patch('RE::Console', 0x70, 0x68, [
    Splice(0x58, 8, 0, expect=['pad48', 'pad4c', 'showAchievementWarning',
                               'ctrlKeyHeld', 'pad4f']),
], anchors=[('unk40', 0x50), ('unk48', 0x60)])

_SAVE_LOAD_MANAGER_RUNTIME_DATA_VR = _patch(
    'RE::BGSSaveLoadManager::RUNTIME_DATA', 0x128, 0x120, [
        Splice(0x120, 8, 0, expect=['unk3D0']),
    ], anchors=[('unk370', 0xC0)])


# ---------------------------------------------------------------------------
# Patch sets (applied in order: a derived class's own patch is written in
# header offsets, so it precedes the patch of its base)
# ---------------------------------------------------------------------------

FIXES: Tuple[Tuple[Tuple[str, ...], RecordPatch], ...] = tuple(
    [(_ALL, p) for p in _COMMON] + [
        (('se', '16640', 'ae', '17104'), _cube_map_camera(0x188, 0x184)),
        (('vr',), _cube_map_camera(0x208, 0x200)),
        (('se',), _WIN32_SYSTEM_UTILITY_SE),
        (('vr',), _WIN32_SYSTEM_UTILITY_VR),
        (('se', 'vr'), _SYSTEM_UTILITY_PRE_AE),
        (('vr',), _SAVE_LOAD_MANAGER_VR),
        (('vr',), _SAVE_LOAD_MANAGER_RUNTIME_DATA_VR),
        (('vr',), _BS_THREAD_VR),
        (('vr',), _CONSOLE_VR),
        (('16640',), _WIN32_SYSTEM_UTILITY_16640),
        (('16640',), _STREAM_BASE_16640),
        (('16640',), _CONSOLE_16640),
        (('16640',), _TES_16640),
        (('16640',), _SAVE_LOAD_MANAGER_16640),
    ])


def patches_for(runtime: str) -> Tuple[RecordPatch, ...]:
    if runtime not in RUNTIMES:
        raise ValueError('unknown Skyrim runtime {!r} (known: {})'.format(
            runtime, ', '.join(RUNTIMES)))
    return tuple(patch for runtimes, patch in FIXES if runtime in runtimes)


def apply_header_fixes(structs: dict, enums: dict, runtime: str,
                       record_patches: Iterable[RecordPatch] = None,
                       verbose: bool = True) -> dict:
    """Rewrite the records ``runtime``'s executable proves the headers wrong on.

    Runs where ``layout_patch`` runs (after the record merge, before vtables
    and flattening).  Raises :class:`LayoutPatchError` when a parsed record is
    not the header shape a patch was written against.
    """
    del enums  # records only
    patches = patches_for(runtime) if record_patches is None else tuple(record_patches)
    summary = {'records': [], 'propagated': []}
    apply_record_patches(structs, patches, summary, target='header-fix',
                         require_types=True)
    if verbose:
        print('Header layout fixes [{}]: {} records rewritten, {} dependents'.format(
            runtime, len(summary['records']), len(summary['propagated'])))
        for line in summary['records'] + summary['propagated']:
            print('  ' + line)
    return summary


def runtime_layout_patch(runtime: str) -> Callable[[dict, dict], Dict[str, dict]]:
    """The generator's ``layout_patch`` hook for one runtime.

    1.7.104 first gets the 1.6 -> 1.7 rewrite (``skyrim17_layouts``), then
    every runtime its header fixes.
    """
    patches_for(runtime)            # validate the key now, not mid-generation

    def layout_patch(structs: dict, enums: dict) -> Dict[str, dict]:
        summary = {}
        if runtime == '17104':
            summary['ae17'] = apply_ae17_layouts(structs, enums)
        summary['header'] = apply_header_fixes(structs, enums, runtime)
        return summary

    layout_patch.runtime = runtime
    return layout_patch


__all__ = ['RUNTIMES', 'FIXES', 'LayoutPatchError', 'patches_for',
           'apply_header_fixes', 'runtime_layout_patch']
