"""Per-runtime Fallout 4 record layouts the pinned CommonLib headers get wrong.

The pinned libxse/commonlibf4 (and ArthurHub/CommonLibF4VR) headers model one
layout per class.  core/layout_binary_check.py compared every generated record
with the size the executable itself uses and found classes whose header shape
is not the game's: some changed in a later build (1.11.240's 64-bit
BSResource stream sizes and 1024-archive index), some differ in an earlier one
(NG's 0x40-byte BSTimer, Fallout 4 VR's pre-NG shader and sky classes), and
some headers simply miss members.  :func:`apply_f4_layouts` rewrites the
parsed records and enums of ONE runtime to the layouts measured in that
runtime's executable.

Evidence.  Every change was measured in the staged executables
(``exes/f4/{ng,240,vr}``, pure-Python PE/x64 analysis, capstone): object sizes
from the sized ``operator delete`` of the scalar deleting destructor and the
immediate passed to ``MemoryManager::Allocate`` (Fallout 4 VR destructors free
without a size, so VR sizes come from allocation sites whose constructor was
checked to stay inside the allocation); member moves from constructor and
destructor stores, virtual-function member accesses and RTTI base offsets.
Each patch cites its addresses as RVAs of that runtime (NG 1.10.984, 1.11.240,
VR 1.2.72).  Where the header and the binary disagree the binary wins.

Fail closed: a record or enum is rewritten only when its parsed shape is
exactly the header shape the patch was written against.  Size changes reach
every parsed record that derives from or embeds a patched class.

The splice/propagation helpers follow scripts/commonlibsse/skyrim17_layouts.py
(copied, not imported: that module is generalised independently).
"""

from __future__ import annotations

import re
from typing import Dict, Optional

_ARR_RE = re.compile(r'^arr:(.+):(\d+)$')


class LayoutPatchError(RuntimeError):
    """The parsed header shape is not the one a runtime patch was written against."""


def _f(name: str, type_: str, offset: int, size: int) -> dict:
    return {'name': name, 'type': type_, 'offset': offset, 'size': size}


def _moved(name: str, offset: int, rename: Optional[str] = None) -> tuple:
    """A replaced field that survives at ``offset`` (type/size copied from the header)."""
    return ('moved', name, offset, rename)


def _resized(name: str, offset: int, count: int) -> tuple:
    """A replaced ``arr:<element>:<n>`` field that now holds ``count`` elements."""
    return ('resized', name, offset, count)


class Splice:
    """Replace ``[at, at + old_len)`` with ``new_len`` bytes of new fields.

    Everything at or after ``at + old_len`` (fields and nested base offsets)
    moves by ``new_len - old_len``.  ``expect`` lists the header field names in
    the replaced range, in offset order; ``fields`` are absolute offsets in the
    patched layout: :func:`_f` dicts, or :func:`_moved` / :func:`_resized`
    references to replaced fields.  The splices of one patch apply in order,
    each in the layout left by the previous one.
    """

    def __init__(self, at, old_len, new_len, expect=(), fields=()):
        self.at, self.old_len, self.new_len = at, old_len, new_len
        self.expect = tuple(expect)
        self.fields = tuple(fields)

    @property
    def delta(self) -> int:
        return self.new_len - self.old_len


class RecordPatch:
    """Header -> runtime rewrite of one record.

    ``anchors`` are ``(field name, header offset)`` pairs that must exist
    before patching.
    """

    def __init__(self, name, old_size, new_size, splices, anchors=()):
        self.name, self.old_size, self.new_size = name, old_size, new_size
        self.splices = tuple(splices)
        self.anchors = tuple(anchors)


class EnumPatch:
    def __init__(self, name, rewrite):
        self.name, self.rewrite = name, rewrite


class RuntimeLayouts:
    """Ordered record patches (bases before the classes derived from them,
    whose offsets are then in the patched-base layout) and enum patches."""

    def __init__(self, label, records=(), enums=()):
        self.label = label
        self.records = tuple(records)
        self.enums = tuple(enums)


_UNIQUE_FX = 'struct:std::unique_ptr<RE::BSGFxShaderFXTarget>'


def _fx(name: str, offset: int) -> dict:
    return _f(name, _UNIQUE_FX, offset, 8)


# ---------------------------------------------------------------------------
# NG 1.10.984 and 1.11.240 (CommonLibF4)
# ---------------------------------------------------------------------------

def _default_object_manager() -> RecordPatch:
    # DEFAULT_OBJECT has 396 entries (see _patch_default_object).  The ctor
    # (NG 0x52FBD0, 240 0x583E80) memsets 0xDEC = 396 * 9 bytes from +0x20;
    # deleting dtor (NG 0x530060, 240 0x584310) 0xE00 -> 0xE10.
    return RecordPatch('RE::BGSDefaultObjectManager', 0xE00, 0xE10, [
        Splice(0x20, 0xDE0, 0xDF0, expect=['objectArray', 'objectInitArray'], fields=[
            _resized('objectArray', 0x20, 396),
            _resized('objectInitArray', 0xC80, 396)]),
    ])


def _mem_storage() -> RecordPatch:
    # GetSize/GetPosition return the qwords at +0x20/+0x28 and Read copies from
    # [+0x30] + position (NG 0x1573990/0x15739A0/0x1573A30, 240
    # 0x168E0C0/0x168E0D0/0x168E160); the header's Win32FileType* at +0x20 is
    # the size.  Deleting dtor (NG 0x2C0890, 240 0x314FC0) 0x30 -> 0x38.
    return RecordPatch('RE::BSMemStorage', 0x30, 0x38, [
        Splice(0x20, 0x10, 0x18, expect=['file', 'unk28'], fields=[
            _f('size', 'u64', 0x20, 8), _f('position', 'u64', 0x28, 8),
            _f('buffer', 'ptr:u8', 0x30, 8)]),
    ], anchors=[('usingStreambuffer', 0x18)])


def _scaleform_manager() -> RecordPatch:
    # The ctor (NG 0x19FF4E0, 240 0x1B1A9C0) allocates a 0x50-byte
    # BSScaleformTranslator (NG vtable 0x2513118), hands it to the loader and
    # stores it at +0x40 (NG 0x19FFA30, 240 0x1B1AFEE).  Deleting dtor (NG
    # 0x1A01250, 240 0x1B1C870) 0x40 -> 0x48.
    return RecordPatch('RE::BSScaleformManager', 0x40, 0x48, [
        Splice(0x40, 0, 8, fields=[
            _f('translator', 'ptr:struct:RE::BSScaleformTranslator', 0x40, 8)]),
    ], anchors=[('validNameChars', 0x30)])


def _shader() -> RecordPatch:
    # The ctor (NG 0x20D2D60, 240 0x222FF00) calls InitializeCriticalSection on
    # +0x20/+0x48/+0x70 (the dtor deletes them), builds the five technique maps
    # at +0x98 (sentinels at +0xB0, +0xE0, ...) and stores the file name at
    # +0x188.  Deleting dtor (NG 0x20D5650, 240 0x22327F0) 0x118 -> 0x190;
    # BSUtilityShader follows (0x120 -> 0x198).
    return RecordPatch('RE::BSShader', 0x118, 0x190, [
        Splice(0x20, 0, 0x78, fields=[
            _f('unk20', 'struct:RE::BSCriticalSection', 0x20, 0x28),
            _f('unk48', 'struct:RE::BSCriticalSection', 0x48, 0x28),
            _f('unk70', 'struct:RE::BSCriticalSection', 0x70, 0x28)]),
    ], anchors=[('shaderType', 0x18), ('vertexShaders', 0x20), ('fxpFilename', 0x110)])


def _cone_projectile() -> RecordPatch:
    # Both ctors (NG 0xD9B440/0xD9B4F0, 240 0xE21490/0xE21540) zero the qwords
    # at +0x270 (the two floats), +0x278 and +0x290, construct +0x298/+0x2A8,
    # and the second copies a NiPoint3 argument to +0x280.  The dtor releases
    # the intrusive pointer at +0x290.  Allocation and deleting dtor (NG
    # 0xD9D690, 240 0xE236E0) 0x280 -> 0x2B0.
    return RecordPatch('RE::ConeProjectile', 0x280, 0x2B0, [
        Splice(0x278, 8, 0x38, fields=[
            _f('unk278', 'u64', 0x278, 8), _f('unk280', 'struct:RE::NiPoint3', 0x280, 0xC),
            _f('pad28C', 'u32', 0x28C, 4), _f('unk290', 'ptr:void', 0x290, 8),
            _f('unk298', 'arr:u8:24', 0x298, 0x18)]),
    ], anchors=[('expirationTimer', 0x270), ('coneAngle', 0x274)])


def _game_ui_model() -> RecordPatch:
    # The header declares no members.  The ctor (NG 0x98AD40, 240 0x9DE810)
    # sets the singleton from this+0x28, builds a
    # BSTValueEventSource<SaveLoadMessageStringEvent> at +0x30 and a
    # BSTValueEventSink<FaderMenuDisplayState> at +0x58 and stores up to +0xA0.
    # Deleting dtor (NG 0x98F670, 240 0x9E3190) 0x30 -> 0xA8.
    return RecordPatch('RE::GameUIModel', 0x30, 0xA8, [
        Splice(0x30, 0, 0x78, fields=[_f('unk30', 'arr:u8:120', 0x30, 0x78)]),
    ])


def _start_menu_base(upsell: bool) -> RecordPatch:
    # The element setup (NG 0xA90DC0, 240 0xB028CA) binds
    # "BackgroundAndBracketsInstalledContentTopic_mc..." to +0x190 and
    # "InstalledContentPanel_mc.background_mc" to +0x198 (after the help panel
    # pair at +0x180/+0x188); every later element is +0x10 ("LoginHolder_mc"
    # +0x1F8, "MessageOfTheDay_mc" +0x200).  1.11.240 binds "Upsell_mc" and
    # "Upsell_mc.MainPanelBackground_mc" to +0x208/+0x210 after the message of
    # the day.  The ctor (NG 0xA8EE90, 240 0xB00860) zeroes the pointers, then
    # stores the bools at +0x230 (+0x240) and 1 to the byte after them.
    # Deleting dtor (NG 0xA928A0, 240 0xB045C0) 0x228 -> 0x238 / 0x248.
    splices = [Splice(0x190, 0, 0x10, fields=[
        _fx('installedContentPanelBackground', 0x190),
        _fx('installedContentListBackground', 0x198)])]
    end = 0x238
    if upsell:
        splices.append(Splice(0x208, 0, 0x10, fields=[
            _fx('upsell', 0x208), _fx('upsellBackground', 0x210)]))
        end = 0x248
    flag = end - 6
    splices.append(Splice(flag, 6, 6, fields=[
        _f('unk{:X}'.format(flag), 'bool', flag, 1)]))
    return RecordPatch('RE::StartMenuBase', 0x228, end, splices, anchors=[
        ('helpListBackground', 0x188), ('gamerTagPanel', 0x190), ('motD', 0x1F0),
        ('currentDisplayDifficultyLevel', 0x1F8), ('controlsChanged', 0x221)])


def _pause_menu(base_size: int) -> RecordPatch:
    # The ctor (NG 0xA5F5D0, 240 0xAD0ABE) binds the seven
    # "...InstalledContent..." elements (list, panel brackets, list brackets,
    # text, title text, scroll up, scroll down) right after the seven help
    # elements; the bools follow at +0x2A9 (+0x2B9).  Deleting dtor (NG
    # 0xA63690, 240 0xAD4D60) 0x2B0 / 0x2C0 (base 0x238 / 0x248).
    at = base_size + 0x38
    names = ('installedContentList', 'installedContentPanelBrackets',
             'installedContentListBrackets', 'installedContentText',
             'installedContentTitleText', 'installedContentScrollUp',
             'installedContentScrollDown')
    return RecordPatch('RE::PauseMenu', base_size + 0x40, base_size + 0x78, [
        Splice(at, 0, 0x38, fields=[_fx(n, at + 8 * i) for i, n in enumerate(names)]),
    ], anchors=[('helpScrollDown', base_size + 0x30)])


def _main_menu_240() -> RecordPatch:
    # A bool is inserted before allowSkip: the 1.11.240 ctor (0x106E608) stores
    # 1 to +0x29A and the computed allowSkip to +0x29B (NG 0xFE8408: +0x28A);
    # the virtuals read +0x299/+0x29A/+0x29B/+0x29D/+0x29E where NG reads
    # +0x289/-/+0x28A/+0x28C/+0x28D.  dlcImageTextures holds 16 entries (ctor
    # loop count 0x10 from +0x2B8; NG 0xE from +0x2A8).  Deleting dtor
    # (0x1073FF0) 0x438.
    return RecordPatch('RE::MainMenu', 0x408, 0x438, [
        Splice(0x29A, 6, 6, expect=[
            'allowSkip', 'debounceMainListPress', 'nativeConsolePanelIsOpen',
            'shouldDebounceMainListPress'], fields=[
            _f('unk29A', 'bool', 0x29A, 1), _moved('allowSkip', 0x29B),
            _moved('debounceMainListPress', 0x29C),
            _moved('nativeConsolePanelIsOpen', 0x29D),
            _moved('shouldDebounceMainListPress', 0x29E)]),
        Splice(0x2B8, 0x150, 0x180, expect=['dlcImageTextures'], fields=[
            _resized('dlcImageTextures', 0x2B8, 16)]),
    ], anchors=[('mainBinkShown', 0x299), ('gamerIconTexture', 0x2A0)])


def _bstimer_ng() -> RecordPatch:
    # NG's BSTimer has no unk20[0x10]: its ctor (0x1547130) zeroes +0x08..+0x1F
    # and stores firstTime/disableCounter/flag at +0x20/+0x38/+0x3C, where
    # 1.11.240's (0x1661370) zeroes +0x08..+0x27 and stores at +0x30/+0x48/+0x4C.
    # Embedders follow: GameScript::Profiler 0x110 -> 0x100, GameVM 0x87B8 ->
    # 0x87A8 (ctor 0x10628F0: savePatcher at +0x5F0, 240 +0x600; deleting dtor
    # 0x106DCB0), UI 0x260 -> 0x250 (ctor 0x1964910 stores the tail bools at
    # +0x248; deleting dtor, slot 1, 0x19692C0 frees 0x250).
    return RecordPatch('RE::BSTimer', 0x50, 0x40, [
        Splice(0x20, 0x10, 0, expect=['unk20']),
    ], anchors=[('lastTime', 0x18), ('firstTime', 0x30)])


def _stream_base_240() -> RecordPatch:
    # totalSize is 64-bit and the flags (with the reference count) move to
    # +0x10: the ReaderStream copy ctor (0x169CD30) copies a qword at +0x08 and
    # the dword at +0x10, and every release does lock cmpxchg on +0x10 (NG
    # 0x1581EB0: dwords at +0x08/+0x0C).  Derived members move +8
    # (ReaderStream source/name/sizes at +0x18/+0x30/+0x3C..+0x44,
    # AsyncReaderStream ctor 0x169FD00: +0x18..+0x38).  Deleting dtors:
    # StreamBase 0x16A0F80 0x18, Stream 0x16A0F50 0x18, AsyncStream 0x16A0E10
    # 0x20, ReaderStream 0x16A0EC0 0x48, AsyncReaderStream 0x16A0D80 0x40.
    return RecordPatch('RE::BSResource::StreamBase', 0x10, 0x18, [
        Splice(0x8, 8, 0x10, expect=['totalSize', 'flags'], fields=[
            _f('totalSize', 'u64', 0x8, 8), _moved('flags', 0x10),
            _f('pad14', 'u32', 0x14, 4)]),
    ])


def _archive2_index_240() -> RecordPatch:
    # 1024 data files: the ctor (0x16A0200) clears 0x80 * 8 qwords from +0x30
    # and from +0x2030, 0x400 IDs of 0xC bytes from +0x4030, then dataFileCount
    # +0x7030, the B+ tree +0x7038 and the lock +0x7058.  Deleting dtor
    # (0x16A0E40) 0x1C60 -> 0x7060.
    return RecordPatch('RE::BSResource::Archive2::Index', 0x1C60, 0x7060, [
        Splice(0x30, 0x1C00, 0x7000, expect=[
            'dataFiles', 'asyncDataFiles', 'dataFileNameIDs'], fields=[
            _resized('dataFiles', 0x30, 1024),
            _resized('asyncDataFiles', 0x2030, 1024),
            _resized('dataFileNameIDs', 0x4030, 1024)]),
    ], anchors=[('nameTable', 0x10), ('dataFileCount', 0x1C30)])


def _message_box_data_240() -> RecordPatch:
    # The ctor (0x107A9A0) stores an int argument to +0x68 and (value != -1)
    # to +0x6C after the header members.  Deleting dtor (0x107AC40) 0x70.
    return RecordPatch('RE::MessageBoxData', 0x68, 0x70, [
        Splice(0x68, 0, 8, fields=[
            _f('unk68', 'i32', 0x68, 4), _f('unk6C', 'bool', 0x6C, 1)]),
    ], anchors=[('modal', 0x64), ('ensureUnique', 0x65)])


def _message_box_menu_240() -> RecordPatch:
    # The ctor (0x1079710) stores a byte at +0xE8, currentMessage at +0xF0 and
    # -1 at +0xF8 (NG 0xFF25E0: currentMessage at +0xE8); ProcessScaleformEvent
    # (0x1079960) tests the message at +0xF0.  Deleting dtor (0x107AD40) 0x100.
    return RecordPatch('RE::MessageBoxMenu', 0xF0, 0x100, [
        Splice(0xE8, 8, 0x18, expect=['currentMessage'], fields=[
            _f('unkE8', 'bool', 0xE8, 1), _moved('currentMessage', 0xF0),
            _f('unkF8', 'i32', 0xF8, 4)]),
    ])


def _save_load_manager_240() -> RecordPatch:
    # 0x80 bytes follow saveLoadTasksThread: the ctor (0xBF86D0; same stores as
    # NG 0xB76DD0 up to +0x980) stores -1 to +0x980, a word to +0x984, a byte
    # to +0x986, an owned pointer to +0x988 (freed with a sized delete by the
    # dtor 0xBF8A10), BSTArrays at +0x990/+0x9A8 and a byte at +0x9C0.
    # Allocation and deleting dtor (0xC05B40) 0x980 -> 0xA00.
    return RecordPatch('RE::BGSSaveLoadManager', 0x980, 0xA00, [
        Splice(0x980, 0, 0x80, fields=[
            _f('unk980', 'i32', 0x980, 4), _f('unk984', 'u16', 0x984, 2),
            _f('unk986', 'u8', 0x986, 1), _f('pad987', 'u8', 0x987, 1),
            _f('unk988', 'ptr:void', 0x988, 8), _f('unk990', 'arr:u8:24', 0x990, 0x18),
            _f('unk9A8', 'arr:u8:24', 0x9A8, 0x18), _f('unk9C0', 'bool', 0x9C0, 1),
            _f('pad9C1', 'arr:u8:63', 0x9C1, 0x3F)]),
    ], anchors=[('saveLoadTasksThread', 0x200)])


# ---------------------------------------------------------------------------
# Fallout 4 VR 1.2.72 (CommonLibF4VR, parsed with ENABLE_FALLOUT_VR)
# ---------------------------------------------------------------------------

def _shader_material_vr() -> RecordPatch:
    # One texture-coordinate offset/scale pair: BSShaderMaterial::Create
    # (0x282E1E0) allocates 0x28 and stores 0 to +0x0C..+0x13, 1.0 to
    # +0x14/+0x18, -1 to hashKey +0x1C and 0 to uniqueCode +0x20 (1.11.240
    # 0x21DE340: two pairs, hashKey +0x2C).  BSLightingShaderMaterialBase
    # follows: its ctor (0x280B8B0) stores specularColor at +0x28 .. the lock at
    # +0xAC, and BSLightingShaderMaterial is allocated as 0xB0 (0x280D1A0).
    return RecordPatch('RE::BSShaderMaterial', 0x38, 0x28, [
        Splice(0xC, 0x28, 0x18, expect=[
            'texCoordOffset', 'texCoordScale', 'hashKey', 'uniqueCode'], fields=[
            _resized('texCoordOffset', 0xC, 1), _resized('texCoordScale', 0x14, 1),
            _moved('hashKey', 0x1C), _moved('uniqueCode', 0x20)]),
    ])


def _utility_shader_vr() -> RecordPatch:
    # No members of its own: the only allocation (0x27F4B47) is 0x118 and the
    # ctor (0x28F4480) is BSShader's ctor (0x28133D0, which ends at the file
    # name +0x110) plus shaderType = 1.
    return RecordPatch('RE::BSUtilityShader', 0x120, 0x118, [
        Splice(0x118, 8, 0, expect=['currentTechniqueID', 'currentDecl']),
    ], anchors=[('fxpFilename', 0x110)])


def _pipboy_screen_vr() -> RecordPatch:
    # No members of its own: allocated as 0xB0 (0x27B1F93) and constructed by
    # 0x28A4550 = ImageSpaceEffect ctor + vtable store.
    return RecordPatch('RE::ImageSpaceEffectPipboyScreen', 0xC0, 0xB0, [
        Splice(0xB0, 0x10, 0, expect=['scanlineTexture', 'vScanTexture']),
    ])


def _actor_value_info_vr() -> RecordPatch:
    # std::function is 0x20 bytes in this build: the ctors (0x68D410/0x68D580)
    # clear the callable pointers at +0x60 and +0x108 (each function + 0x18),
    # formEditorID at +0x68, 15 dependentActorValues from +0x78 (rep stosq),
    # enumNames +0x110..+0x158, abbreviation +0x160 and sortIndex +0x188.
    # Allocated as 0x190 (0x68D294, two sites agree).
    return RecordPatch('RE::ActorValueInfo', 0x1D0, 0x190, [
        Splice(0x48, 0x40, 0x20, expect=['modifiedCallback'], fields=[
            _f('modifiedCallback', 'arr:u8:32', 0x48, 0x20)]),
        Splice(0xF0, 0x40, 0x20, expect=['derivationFunction'], fields=[
            _f('derivationFunction', 'arr:u8:32', 0xF0, 0x20)]),
    ], anchors=[('formEditorID', 0x88), ('enumNames', 0x150), ('sortIndex', 0x1C8)])


def _shader_data_vr() -> RecordPatch:
    # No displacement/tessellation block: the ctor (0x2791C20, run by the
    # BGSTextureSet ctor 0x4ABDE0 on +0x170) stores the parallax floats up to
    # +0x160, then the three environment-mapping bools at +0x164..+0x166, the
    # mask scale 1.0 at +0x168, skyType +0x16C, the nine reflection/falloff
    # bools from +0x170, falloffData +0x17C, softDepth 100.0 +0x190 and uvScale
    # +0x19C.  BGSTextureSet follows (0x350 -> 0x338, allocated as 0x338 at
    # 0x38DA0E, three sites agree).
    return RecordPatch('RE::BSShaderData', 0x1E0, 0x1C8, [
        Splice(0x164, 0x20, 0x8, expect=[
            'displacementTextureBias', 'displacementTextureScale',
            'tessellationPNScale', 'tessellationFadeDistance',
            'tessellationBaseFactor', 'tessellationNeedsDominantUVs',
            'tessellationNeedsCrackFreeNormals', 'environmentMapping',
            'environmentMappingEye', 'environmentMappingWindow',
            'environmentMappingMaskScale'], fields=[
            _moved('environmentMapping', 0x164), _moved('environmentMappingEye', 0x165),
            _moved('environmentMappingWindow', 0x166),
            _moved('environmentMappingMaskScale', 0x168)]),
    ], anchors=[('parallaxInnerLayerVScale', 0x160), ('skyTYpe', 0x184)])


def _sky_vr() -> RecordPatch:
    # No ambient specular tint/fresnel.  Saving the previous state (0x639B80)
    # stores prevImageSpace at +0x2B8 and copies 0x20 bytes of fogDistances
    # (+0x318) to prevFogDistancesA (+0x2C0) -- NG 0x667450 also writes
    # prevSpecTintFres (movups +0x2B8) and prevImageSpace +0x2C8.  The ctor
    # (0x6393A0) stores sunSpecularColor at +0x300, flags +0x384, the
    # directional ambient colors +0x3A8..+0x3EF, the aurora floats +0x3F0..
    # +0x3FC and the effect controller vtable at +0x410.  Allocated as 0x460
    # (0x12FBBF).
    return RecordPatch('RE::Sky', 0x480, 0x460, [
        Splice(0x2B8, 0x10, 0, expect=['prevSpecTintFres']),
        Splice(0x3F0, 0x10, 0, expect=['ambientSpecularTint', 'ambientSpecularFresnel']),
    ], anchors=[('prevImageSpace', 0x2C8), ('auroraInStart', 0x410)])


_SUSPEND_QUEUE = 'RE::(anonymous namespace)::BSTCommonStaticMessageQueue_SuspendedStack_128'


def _suspend_queue_vr() -> RecordPatch:
    # The VirtualMachine ctor (0x26FF240) builds the queues at +0x8300 and
    # +0x9E00 and stores each locklessQueue (= &queueBuffer) at queue+0x1A80;
    # overflowSuspendArray1/2 follow at +0xB900/+0xB918 and stacksToResume ..
    # stacksToSuspendOverflow at +0xB938..+0xB950.  The VirtualMachine is
    # allocated as 0xBC80 (0x26CB771), not the header's 0xC080.
    return RecordPatch(_SUSPEND_QUEUE, 0x1D00, 0x1B00, [
        Splice(0x80, 0x1C00, 0x1A00, expect=['queueBuffer'], fields=[
            _resized('queueBuffer', 0x80, 0x1A00)]),
    ], anchors=[('locklessQueue', 0x1C80)])


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

def _patch_default_object(values):
    """DEFAULT_OBJECT: kInstalledContent at 230 and one keyword appended.

    The engine's DEFAULT_OBJECT_DATA table (ID 838886: NG 0x2C73CB0, 1.11.240
    0x2EE4F90) has 396 entries in both builds: "Installed Content" at 230
    between "Help Manual XBox" (229) and "Keyword - Type Ammo" (231), and
    "Keyword - Bypass Destroyed Explosion Test" at 395.
    """
    old = dict(values)
    expected = {'kHelpManualXBox': 229, 'kKeywordTypeAmmo': 230,
                'kClothesitemkeyword': 393, 'kTotal': 394}
    if (any(old.get(k) != v for k, v in expected.items()) or len(old) != len(values)
            or len(values) != 390 or list(values)[-1] != ('kTotal', 394)):
        raise LayoutPatchError('DEFAULT_OBJECT is not the pinned header enum')
    out = []
    for name, value in values:
        if name == 'kTotal':
            out.append(('kKeywordBypassDestroyedExplosionTest', 395))
            out.append(('kTotal', 396))
            continue
        if value >= 230:
            value += 1
        out.append((name, value))
        if name == 'kHelpManualXBox':
            out.append(('kInstalledContent', 230))
    return out


# ---------------------------------------------------------------------------
# Runtime tables
# ---------------------------------------------------------------------------

def _flat_common():
    return [_default_object_manager(), _mem_storage(), _scaleform_manager(),
            _shader(), _cone_projectile(), _game_ui_model()]


RUNTIMES: Dict[str, RuntimeLayouts] = {
    'ng': RuntimeLayouts('Fallout 4 NG 1.10.984', records=_flat_common() + [
        _bstimer_ng(), _start_menu_base(upsell=False), _pause_menu(0x238),
    ], enums=[EnumPatch('RE::DEFAULT_OBJECT', _patch_default_object)]),
    '240': RuntimeLayouts('Fallout 4 1.11.240', records=_flat_common() + [
        _stream_base_240(), _archive2_index_240(), _message_box_data_240(),
        _message_box_menu_240(), _save_load_manager_240(),
        _start_menu_base(upsell=True), _pause_menu(0x248), _main_menu_240(),
    ], enums=[EnumPatch('RE::DEFAULT_OBJECT', _patch_default_object)]),
    'clf4vr': RuntimeLayouts('Fallout 4 VR 1.2.72 (CommonLibF4VR)', records=[
        _shader_material_vr(), _utility_shader_vr(), _pipboy_screen_vr(),
        _actor_value_info_vr(), _shader_data_vr(), _sky_vr(), _suspend_queue_vr(),
    ]),
}

# Final sizes of the classes the patches reach through derivation/embedding,
# as the executables give them; apply_f4_layouts verifies each.
EXPECTED_DEPENDENT_SIZES: Dict[str, Dict[str, int]] = {
    'ng': {'RE::BSUtilityShader': 0x198, 'RE::GameScript::Profiler': 0x100,
           'RE::GameVM': 0x87A8, 'RE::UI': 0x250, 'RE::MainMenu': 0x3F8,
           'RE::PauseMenu': 0x2B0},
    '240': {'RE::BSUtilityShader': 0x198, 'RE::BSResource::Stream': 0x18,
            'RE::BSResource::AsyncStream': 0x20,
            'RE::BSResource::Archive2::ReaderStream': 0x48,
            'RE::BSResource::Archive2::AsyncReaderStream': 0x40,
            'RE::MainMenu': 0x438, 'RE::PauseMenu': 0x2C0},
    'clf4vr': {'RE::BSLightingShaderMaterialBase': 0xB0,
               'RE::BSLightingShaderMaterial': 0xB0, 'RE::BGSTextureSet': 0x338,
               'RE::BSScript::Internal::VirtualMachine': 0xBC80},
}


# ---------------------------------------------------------------------------
# Record rewriting
# ---------------------------------------------------------------------------

def _shift_bases(st: dict, start: int, delta: int) -> None:
    st['pdb_bases'] = [(n, o + delta if o >= start else o)
                       for n, o in st.get('pdb_bases', [])]


def _resize_field(field: dict, offset: int, count: int, owner: str) -> dict:
    m = _ARR_RE.match(field['type'])
    if not m or int(m.group(2)) <= 0 or field['size'] % int(m.group(2)):
        raise LayoutPatchError('{}: {} is not an array ({})'.format(
            owner, field['name'], field['type']))
    element = field['size'] // int(m.group(2))
    return dict(field, type='arr:{}:{}'.format(m.group(1), count),
                offset=offset, size=element * count)


def _splice_record(st: dict, splice: Splice, base_off: int = 0,
                   validate: bool = False) -> None:
    """Apply ``splice`` to ``st``, where the patched class sits at ``base_off``."""
    lo = base_off + splice.at
    hi = lo + splice.old_len
    delta = splice.delta
    kept, removed = [], []
    for f in st['fields']:
        start, end = f['offset'], f['offset'] + f['size']
        if splice.old_len and lo <= start and end <= hi:
            removed.append(f)
        elif start >= hi:
            kept.append(dict(f, offset=start + delta))
        elif end <= lo:
            kept.append(f)
        else:
            raise LayoutPatchError('{}: field {} at {:#x} straddles the splice '
                                   'at {:#x}'.format(st['full_name'], f['name'], start, lo))
    if validate and [f['name'] for f in removed] != list(splice.expect):
        raise LayoutPatchError('{}: header fields {} in [{:#x}, {:#x}) are not {}'.format(
            st['full_name'], [f['name'] for f in removed], lo, hi, list(splice.expect)))
    by_name = {f['name']: f for f in removed}
    for spec in splice.fields:
        if isinstance(spec, tuple):
            kind, name, offset, extra = spec
            if name not in by_name:
                raise LayoutPatchError('{}: no header field {} to {}'.format(
                    st['full_name'], name, kind))
            if kind == 'resized':
                field = _resize_field(by_name[name], base_off + offset, extra,
                                      st['full_name'])
            else:
                field = dict(by_name[name], offset=base_off + offset)
                if extra:
                    field['name'] = extra
        else:
            field = dict(spec, offset=base_off + spec['offset'])
        kept.append(field)
    # Stable on offset: union members sharing an offset keep their header order.
    kept.sort(key=lambda f: f['offset'])
    st['fields'] = kept
    _shift_bases(st, hi, delta)
    st['size'] = st['size'] + delta


def _grow_member(st: dict, field_name: str, offset: int, delta: int) -> None:
    """Embedded member at ``offset`` changed size by ``delta``; move what follows it."""
    member = next((f for f in st['fields']
                   if f['offset'] == offset and f['name'] == field_name), None)
    if member is None:
        raise LayoutPatchError('{}: no member {} at {:#x}'.format(
            st['full_name'], field_name, offset))
    end = offset + member['size']
    fields = []
    for f in st['fields']:
        if f is member:
            fields.append(dict(f, size=f['size'] + delta))
        elif f['offset'] >= end:
            fields.append(dict(f, offset=f['offset'] + delta))
        elif f['offset'] + f['size'] > offset:
            raise LayoutPatchError('{}: field {} overlaps resized member {}'.format(
                st['full_name'], f['name'], field_name))
        else:
            fields.append(f)
    st['fields'] = fields
    _shift_bases(st, end, delta)
    st['size'] += delta


def _embedding_count(type_: str, target: str) -> int:
    """Element count when ``type_`` embeds ``target`` by value, else 0."""
    if target not in type_:
        return 0
    count = 1
    while True:
        if type_ == 'struct:' + target:
            return count
        m = _ARR_RE.match(type_)
        if not m:
            return 0
        type_, count = m.group(1), count * int(m.group(2))


def _dependents(structs: dict, name: str):
    """(record, base offset) deriving from ``name``; (record, field) embedding it."""
    derived, embedders = [], []
    for st in structs.values():
        if st['full_name'] == name:
            continue
        for base, offset in st.get('pdb_bases', []):
            if base == name:
                derived.append((st, offset))
                break
        for f in st.get('fields', []):
            n = _embedding_count(f['type'], name)
            if n:
                embedders.append((st, f, n))
    # Highest member first: resizing it leaves the lower members' offsets valid.
    embedders.sort(key=lambda e: -e[1]['offset'])
    return derived, embedders


def _propagate(structs: dict, name: str, op, delta: int, log: list,
               seen: Optional[set] = None, depth: int = 0):
    """Carry a record change to everything deriving from or embedding it.

    ``op(record, base_offset)`` applies the change to a record holding the
    changed class at ``base_offset``.  Clang lists every nested base, so a
    record can be reached twice; ``seen`` applies the change once.
    """
    if depth > 16:
        raise LayoutPatchError('layout propagation does not terminate at ' + name)
    seen = set() if seen is None else seen
    derived, embedders = _dependents(structs, name)
    for st, offset in derived:
        if id(st) in seen:
            continue
        if st.get('record_kind') == 'union':
            raise LayoutPatchError('{} derives from {} as a union'.format(
                st['full_name'], name))
        seen.add(id(st))
        op(st, offset)
        log.append('{} (derives {} at {:#x})'.format(st['full_name'], name, offset))
        _propagate(structs, st['full_name'],
                   lambda s, o, _op=op, _b=offset: _op(s, o + _b),
                   delta, log, seen, depth + 1)
    for st, field, count in embedders:
        if st.get('record_kind') == 'union':
            raise LayoutPatchError('{} embeds {} in a union'.format(
                st['full_name'], name))
        start, grow = field['offset'], delta * count
        _grow_member(st, field['name'], start, grow)
        log.append('{} (embeds {} as {})'.format(st['full_name'], name, field['name']))
        _propagate(structs, st['full_name'],
                   lambda s, o, _n=field['name'], _s=start, _g=grow:
                   _grow_member(s, _n, o + _s, _g),
                   grow, log, seen, depth + 1)


def _check_anchors(st: dict, patch: RecordPatch) -> None:
    if st.get('size') != patch.old_size:
        raise LayoutPatchError('{} is {:#x} bytes, not the header {:#x}'.format(
            patch.name, st.get('size', 0), patch.old_size))
    fields = {(f['name'], f['offset']) for f in st['fields']}
    missing = [a for a in patch.anchors if a not in fields]
    if missing:
        raise LayoutPatchError('{} lacks its header anchors {}'.format(patch.name, missing))


def apply_f4_layouts(structs: dict, enums: dict, runtime: str,
                     verbose: bool = True) -> dict:
    """Rewrite the parsed records/enums to the layouts of one runtime.

    ``runtime`` is a key of :data:`RUNTIMES`.  Must run right after the clang
    parse, before vtable building and flattening.  Raises
    :class:`LayoutPatchError` when a parsed shape is not the header shape the
    patch tables were measured against.
    """
    table = RUNTIMES[runtime]
    summary = {'records': [], 'propagated': [], 'enums': []}
    for patch in table.records:
        st = structs.get(patch.name)
        if st is None:
            raise LayoutPatchError('layout target {} was not parsed'.format(patch.name))
        _check_anchors(st, patch)
        for splice in patch.splices:
            _splice_record(st, splice, validate=True)
            # Size-neutral splices still add members the derived records lack.
            _propagate(structs, patch.name,
                       lambda s, o, _sp=splice: _splice_record(s, _sp, o),
                       splice.delta, summary['propagated'])
        if st['size'] != patch.new_size:
            raise LayoutPatchError('{} patched to {:#x}, expected {:#x}'.format(
                patch.name, st['size'], patch.new_size))
        summary['records'].append('{} {:#x}->{:#x}'.format(
            patch.name, patch.old_size, patch.new_size))
    for name, size in EXPECTED_DEPENDENT_SIZES.get(runtime, {}).items():
        st = structs.get(name)
        if st is not None and st.get('size') != size:
            raise LayoutPatchError('{} is {:#x} after patching, the executable '
                                   'uses {:#x}'.format(name, st.get('size', 0), size))
    for patch in table.enums:
        en = enums.get(patch.name)
        if en is None:
            raise LayoutPatchError('enum target {} was not parsed'.format(patch.name))
        en['values'] = patch.rewrite(en['values'])
        summary['enums'].append(patch.name)
    if verbose:
        print('  {} layouts: {} records rewritten, {} dependents, {} enums'.format(
            table.label, len(summary['records']), len(summary['propagated']),
            len(summary['enums'])))
        for line in summary['records'] + summary['propagated']:
            print('    ' + line)
    return summary


def layout_patcher(runtime: str):
    """``(structs, enums) -> summary`` for a generator's per-runtime hook."""
    if runtime not in RUNTIMES:
        raise KeyError('no Fallout 4 layout table for runtime {!r}'.format(runtime))

    def _apply(structs: dict, enums: dict) -> dict:
        return apply_f4_layouts(structs, enums, runtime)
    _apply.runtime = runtime
    return _apply
