"""Starfield's own reflection layouts in the CommonLibSF importer (1.16.236).

``sf_reflection_harvest.py`` reads every ``BSReflection`` registration of the
executable: 669 classes (``sizeof``, ``alignof``, bases, members with names,
offsets and types) and 155 enums, all compiler-emitted for this build.  This
generation pass, bound to a validated executable (``sf_runtimes``: 1.16.244,
the default, or 1.16.236) and to
the harvested layout file (read through ``evidence_identity.read_binding`` with
``require_content=True``), puts them into the importer:

* **New types** for every reflected class and enum CommonLibSF lacks (by full
  name ``RE::<name>``, after the reviewed ``ALIASES``), under
  ``/CommonLibSF/Reflection/<enclosing scopes>``: bases as ``pdb_bases`` (flattened
  like every SF record), a vtable pointer for classes with an RTTI vtable,
  members typed from the reflected type (``float`` -> ``f32``, a reflected class
  -> its record, ``TESFormPointer<X*>`` -> ``X*``, ``BSTArray<T>`` -> the
  CommonLibSF instantiation of the same size ...) or, when no same-size type
  exists, an exact-size byte array under the member's own name; the bytes no
  base or member covers become ``unkXX``/``padXX``.  A record is skipped (and
  reported) when a check fails: a base that is missing or of another size, a
  member outside the record, overlapping members, a name that collides with an
  existing type.  The fourteen ``StdMapType::Pair`` registrations (one per map
  type) are named after their key and value types.
* **Named unknown slots**: a reflected member that lies entirely inside a
  CommonLibSF ``unkXX``/``padXX`` field of the same record replaces those
  bytes (CommonLibSF member spelling: ``pParent`` -> ``parent``).
* **Reviewed fixes** (``RECORD_FIXES``, ``ENUM_FIXES``): CommonLibSF layouts the
  game refutes, each with its evidence (deleting-destructor size, copy size,
  constructor stores, the registration itself) and applied only when the
  bound layout file still states it -- the same ``RecordPatch`` machinery and
  fail-closed shape checks as ``commonlibsse/skyrim_header_fixes``.  A fix
  whose evidence or header shape does not match is rolled back and reported.

Any other executable skips the pass with a message.  Runs after
``sf_layout_sizes`` and before vtable pointer injection and flattening.
"""
from __future__ import annotations

import csv
import importlib.util
import json
import os
import re
import sys
from collections import Counter, OrderedDict, namedtuple
from typing import Dict, List, Optional, Sequence, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_CORE_DIR = os.path.join(os.path.dirname(_HERE), 'core')
if _CORE_DIR not in sys.path:
    sys.path.append(_CORE_DIR)
if _HERE not in sys.path:
    sys.path.append(_HERE)

import sf_runtimes  # noqa: E402


def _load_by_path(name: str, path: str):
    # commonlibsse/ has modules named like ours (address_library, ...): load
    # the shared record-patch machinery by path, never through sys.path.
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_PATCHES = _load_by_path('_bgs_sf_record_patches', os.path.join(
    os.path.dirname(_HERE), 'commonlibsse', 'skyrim17_layouts.py'))
LayoutPatchError = _PATCHES.LayoutPatchError
RecordPatch = _PATCHES.RecordPatch
Splice = _PATCHES.Splice
_f = _PATCHES._f
_moved = _PATCHES._moved
apply_record_patches = _PATCHES.apply_record_patches

REPO_DIR = os.path.dirname(os.path.dirname(_HERE))
LAYOUT_KIND = 'sf_reflection_layouts'
LAYOUT_SCHEMA = 'bgs-sf-reflection/1'
CATEGORY_ROOT = '/CommonLibSF/Reflection'
DESCRIPTION = 'BGS reflection'
FIX_DESCRIPTION = 'BGS reflection fix'
BSFIXEDSTRING = 'RE::detail::BSFixedString<char, false>'
_POINTER = 8


def layout_path(repo_dir: str = REPO_DIR, sha256: Optional[str] = None) -> str:
    sha256 = sha256 or sf_runtimes.get(sf_runtimes.DEFAULT_KEY).sha256
    return os.path.join(repo_dir, 'build', 'reflection', sha256[:12],
                        'sf_reflection_layouts.json')


class ReflectionLayoutError(RuntimeError):
    """The bound layout file is missing, stale or for another executable."""


# ---------------------------------------------------------------------------
# Reviewed tables
# ---------------------------------------------------------------------------

# Reflected names that ARE CommonLibSF types under another spelling: same
# size, every reflected member at a CommonLibSF field of the same offset and
# size (XMFLOAT4X4: the same 64 bytes as rows; ImageSpaceSettings: CommonLibSF
# nests the family in TESImageSpace) or the same enum values.  Checked again
# at generation: an alias whose target is missing or of another size is not
# used, and the reflected type is then handled like any other.
ALIASES = {
    'XMFLOAT3': 'REX::W32::XMFLOAT3',
    'XMFLOAT4': 'REX::W32::XMFLOAT4',
    'XMFLOAT4X4': 'REX::W32::XMFLOAT4X4',
    'XMCOLOR': 'REX::W32::XMCOLOR',
    'SEX': 'RE::SEXES::SEX',
    'BGSBodyPartDefs::LIMB_ENUM': 'RE::BGSBodyPartDefs::LIMB_ENUMS::LIMB_ENUM',
    'BGSBodyPartDefs::LIMB_CATEGORY': 'RE::BGSBodyPartDefs::LIMB_CATEGORIES::LIMB_CATEGORY',
    'ImageSpaceSettings': 'RE::TESImageSpace::ImageSpaceSettings',
}
ALIASES.update({'ImageSpaceSettings::' + leaf:
                'RE::TESImageSpace::ImageSpaceSettings::' + leaf for leaf in (
                    'ExposureSettings', 'ExposureSettings::LuminanceHistogramSettings',
                    'ExposureSettings::AutoExposureSettings',
                    'ExposureSettings::CameraExposureSettings', 'SunAndSkySettings',
                    'BloomSettings', 'ToneMappingSettings', 'DepthOfFieldSettings',
                    'BlurSettings', 'RadialBlurSettings', 'AmbientOcclusionSettings',
                    'FogSettings', 'VolumetricLightingSettings',
                    'IndirectLightingSettings')})

BASIC_TYPES = {'float': 'f32', 'double': 'f64', 'bool': 'bool', 'char': 'i8',
               'int8_t': 'i8', 'uint8_t': 'u8', 'int16_t': 'i16', 'uint16_t': 'u16',
               'int32_t': 'i32', 'uint32_t': 'u32', 'int64_t': 'i64', 'uint64_t': 'u64'}
_INTEGERS = {1: 'u8', 2: 'u16', 4: 'u32', 8: 'u64'}
_ELEMENT_TYPES = {'float': 'f32', 'double': 'f64', 'bool': 'bool', 'char': 'i8',
                  'signed char': 'i8', 'unsigned char': 'u8', 'short': 'i16',
                  'unsigned short': 'u16', 'int': 'i32', 'unsigned int': 'u32',
                  '__int64': 'i64', 'unsigned __int64': 'u64'}
_SCALAR_SIZES = {'f32': 4, 'f64': 8, 'bool': 1, 'i8': 1, 'u8': 1, 'i16': 2, 'u16': 2,
                 'i32': 4, 'u32': 4, 'i64': 8, 'u64': 8}

# Evidence a fix rests on, checked against the bound layout file at
# generation: ('size', type, n), ('game_size', type, n) -- the deleting
# destructor / allocations agree on n --, ('member', type, member, offset,
# size), ('enum_size', type, n).
Requirement = tuple
ReflectionFix = namedtuple('ReflectionFix', 'patch requires evidence')
EnumFix = namedtuple('EnumFix', 'name reflected old_size new_size requires evidence')


def _horizon_fog(structs) -> RecordPatch:
    return RecordPatch('RE::BGSVolumetricLightingSettings::HorizonFogSettings', 0x10, 0x10, [
        Splice(4, 0xC, 0xC, expect=['thicknessNoiseBias', 'minFogThickness',
                                    'maxFogThickness'], fields=[
            _moved('thicknessNoiseBias', 4, 'fogDensity'),
            _moved('minFogThickness', 8, 'densityStartDistance'),
            _moved('maxFogThickness', 0xC, 'densityFullDistance')]),
    ], anchors=[('fogThickness', 0)], source='CommonLibSF')


def _exterior_settings(structs) -> RecordPatch:
    fog_map = 'RE::BGSVolumetricLightingSettings::FogMapSettings'
    return RecordPatch('RE::BGSVolumetricLightingSettings::ExteriorSettings', 0x64, 0x68, [
        Splice(0x2C, 0x38, 0x3C, expect=['unk{:X}'.format(o) for o in range(0x2C, 0x64, 4)],
               fields=[
                   _f('horizonFog', 'struct:RE::BGSVolumetricLightingSettings::'
                      'HorizonFogSettings', 0x2C, 0x10),
                   _f('fogMap', _struct_or_bytes(structs, fog_map, 0x2C), 0x3C, 0x2C)]),
    ], anchors=[('fogDensity', 0x10)], source='CommonLibSF', absorbers=[
        # The form keeps its proven 0xB8: the settings grow into its tail padding.
        ('RE::BGSVolumetricLighting', Splice(0x38, 0x80, 0x80, expect=['settings'], fields=[
            _f('settings', 'struct:RE::BGSVolumetricLightingSettings', 0x38, 0x80)])),
    ])


def _sun_preset(structs) -> RecordPatch:
    return RecordPatch('RE::BSGalaxy::BGSSunPresetForm', 0xA8, 0xB8, [
        Splice(0x64, 0x44, 0x54, expect=['dawnDuskPreset', 'nightPreset', 'unk98'], fields=[
            _f('pad64', 'u32', 0x64, 4),
            _f('sunDiskTexture', _struct_or_bytes(structs, BSFIXEDSTRING, 8), 0x68, 8),
            _f('sunDiskScreenSizeMin', 'f32', 0x70, 4),
            _f('sunDiskScreenSizeMax', 'f32', 0x74, 4),
            _moved('dawnDuskPreset', 0x78), _moved('nightPreset', 0x90),
            _f('padB4', 'u32', 0xB4, 4)]),
    ], anchors=[('sunGlareColor', 0x54)], source='CommonLibSF')


def _image_space(structs) -> RecordPatch:
    return RecordPatch('RE::TESImageSpace', 0x518, 0x558, [
        Splice(0x518, 0, 0x40, fields=[
            _f('controllers', _struct_or_bytes(structs, 'RE::BSBind::Controllers', 0x20),
               0x518, 0x20),
            _f('unk538', 'arr:u8:32', 0x538, 0x20)]),
    ], anchors=[('settings', 0x150)], source='CommonLibSF')


def _spell_settings(structs) -> RecordPatch:
    return RecordPatch('RE::BGSWeatherSettingsForm::SpellSettings', 0x20, 0x20, [
        Splice(4, 0x1C, 0x1C, expect=['spellItems'], fields=[
            _f('pad04', 'u32', 4, 4), _moved('spellItems', 8)]),
    ], anchors=[('transitionThreshold', 0)], source='CommonLibSF')


def _weather_sound(structs) -> RecordPatch:
    return RecordPatch('RE::BGSWeatherSettingsForm::WeatherSound', 0x40, 0x40, [
        Splice(0x30, 4, 4, expect=['type'], fields=[
            _f('type', 'enum:RE::BGSWeatherSettingsForm::WeatherSound::SoundType:1', 0x30, 1),
            _f('pad31', 'arr:u8:3', 0x31, 3)]),
    ], anchors=[('minDelay', 0x34)], source='CommonLibSF')


class EvidenceView:
    """RVAs of the TARGET build's own evidence, read from its bound layout
    file: a fix's description never cites another build's addresses."""

    def __init__(self, ctx):
        self.ctx = ctx

    def _type(self, name: str) -> dict:
        entries = self.ctx.by_name.get(name) or [{}]
        return entries[0]

    def reg(self, name: str) -> str:
        return (self._type(name).get('registration') or {}).get('site_rva') or '?'

    def dtor(self, name: str) -> str:
        match = re.search(r'at (0x[0-9A-Fa-f]+)', self._type(name).get('game_size_evidence') or '')
        return match.group(1) if match else '?'

    def thunk(self, name: str, slot: str) -> str:
        return (self._type(name).get('lifecycle') or {}).get(slot) or '?'

    def target(self, name: str, slot: str) -> str:
        return (self._type(name).get('lifecycle_targets') or {}).get(slot) or '?'


def evidence_text(fix, ctx) -> str:
    return fix.evidence(EvidenceView(ctx)) if callable(fix.evidence) else str(fix.evidence)


_SUN = 'BSGalaxy::BGSSunPresetForm'
_EXTERIOR = 'BGSVolumetricLightingSettings::ExteriorSettings'
_HORIZON = 'BGSVolumetricLightingSettings::HorizonFogSettings'
_SPELLS = 'BGSWeatherSettingsForm::SpellSettings'
_SOUND = 'BGSWeatherSettingsForm::WeatherSound'

# "reflection" = the type's BSReflection registration (call site of the
# ClassType/EnumerationType constructor).  Each fix's description takes its
# RVAs from the target build's bound layout (EvidenceView); the RVAs in these
# comments are 1.16.236 [1.16.244].  The code facts were read in both builds.
RECORD_FIXES = (
    # dtor 0x477F30 [0x477750] frees 0xB8 (CommonLibSF 0xA8).  Reflection:
    # after SunGlareColor (0x54) come SunDiskTexture 0x68 (BSFixedString),
    # SunDiskScreenSizeMin/Max 0x70/0x74, DuskDawnPreset 0x78, NightPreset 0x90.
    ReflectionFix(_sun_preset, (
        ('game_size', _SUN, 0xB8),
        ('member', _SUN, 'SunDiskTexture', 0x68, 8),
        ('member', _SUN, 'DuskDawnPreset', 0x78, 0x18),
        ('member', _SUN, 'NightPreset', 0x90, 0x24)),
        lambda e: 'dtor {} frees 0xB8; reflection {} adds SunDiskTexture/'
                  'SunDiskScreenSizeMin/Max at 0x68..0x77'.format(e.dtor(_SUN), e.reg(_SUN))),
    # dtor 0xAE1820 [0xAE1320] frees 0x558 (CommonLibSF 0x518).  Reflection:
    # Controllers (BSBind::Controllers, 0x20) at 0x518.
    ReflectionFix(_image_space, (
        ('game_size', 'TESImageSpace', 0x558),
        ('member', 'TESImageSpace', 'Controllers', 0x518, 0x20)),
        lambda e: 'dtor {} frees 0x558; reflection {}: Controllers at 0x518'.format(
            e.dtor('TESImageSpace'), e.reg('TESImageSpace'))),
    # Copy 0x8F7960 [0x8F70D0] copies 0x68 bytes; the default ctor 0x8F78C0
    # [0x8F7030] stores through 0x64..0x67.  Reflection: HorizonFog (0x10) at
    # 0x2C, FogMap (0x2C, its Albedo XMFLOAT4 included) at 0x3C.
    # BGSVolumetricLightingSettings grows 0x7C -> 0x80 with it;
    # BGSVolumetricLighting keeps its dtor size 0xB8 (0xA41D40 [0xA41650]).
    ReflectionFix(_exterior_settings, (
        ('size', _EXTERIOR, 0x68),
        ('member', _EXTERIOR, 'HorizonFog', 0x2C, 0x10),
        ('member', _EXTERIOR, 'FogMap', 0x3C, 0x2C),
        ('size', 'BGSVolumetricLightingSettings', 0x80),
        ('member', 'BGSVolumetricLightingSettings', 'DistantLighting', 0x78, 8),
        ('game_size', 'BGSVolumetricLighting', 0xB8)),
        lambda e: 'copy {} copies 0x68 bytes, ctor {} stores 0x64; reflection {}: '
                  'HorizonFog 0x2C, FogMap 0x3C'.format(
                      e.thunk(_EXTERIOR, 'copy'), e.thunk(_EXTERIOR, 'construct'),
                      e.reg(_EXTERIOR))),
    # Reflection: FogThickness, FogDensity, DensityStartDistance,
    # DensityFullDistance (CommonLibSF copied FogThicknessSettings' names).
    ReflectionFix(_horizon_fog, (
        ('member', _HORIZON, 'FogDensity', 4, 4),
        ('member', _HORIZON, 'DensityStartDistance', 8, 4),
        ('member', _HORIZON, 'DensityFullDistance', 0xC, 4)),
        lambda e: 'reflection {}: member names FogDensity/DensityStartDistance/'
                  'DensityFullDistance'.format(e.reg(_HORIZON))),
    # The std::vector is 8-aligned at 0x8: copy thunk 0x8F8020 [0x8F7790]
    # copies the dword at 0 and copy-constructs the vector at +8 (0x8E6C70
    # [0x8E63E0]); the move thunk 0x8F7FF0 [0x8F7760] takes 0x8/0x10/0x18 from
    # the source.  Reflection: SpellItems 0x8.
    ReflectionFix(_spell_settings, (
        ('member', _SPELLS, 'SpellItems', 8, 0x18),),
        lambda e: 'copy thunk {} copies the vector at +8 ({}); reflection {}: '
                  'SpellItems 0x8'.format(e.thunk(_SPELLS, 'copy'), e.target(_SPELLS, 'copy'),
                                          e.reg(_SPELLS))),
    # Reflection: Type is the 1-byte SoundType at 0x30, MinDelay at 0x34; the
    # default ctor 0x8F7F70 [0x8F76E0] zeroes the byte and its padding with one
    # dword store.
    ReflectionFix(_weather_sound, (
        ('member', _SOUND, 'Type', 0x30, 1),
        ('member', _SOUND, 'MinDelay', 0x34, 4),
        ('enum_size', _SOUND + '::SoundType', 1)),
        lambda e: 'reflection {}: Type is the 1-byte SoundType at 0x30, MinDelay at '
                  '0x34'.format(e.reg(_SOUND))),
)

# EnumerationType sizes (sizeof the enum), registered at 0x6BAE4 [0x6BA74],
# 0x6B4F2 [0x6B482] and 0x20D90D [0x20D76D].
ENUM_FIXES = (
    EnumFix('RE::TESObjectCELL::CELL_STATE', 'TESObjectCELL::CELL_STATE', 4, 1,
            (('enum_size', 'TESObjectCELL::CELL_STATE', 1),),
            lambda e: 'EnumerationType {}: sizeof 1'.format(e.reg('TESObjectCELL::CELL_STATE'))),
    EnumFix('RE::BGSWeatherSettingsForm::WeatherSound::SoundType', _SOUND + '::SoundType', 4, 1,
            (('enum_size', _SOUND + '::SoundType', 1),),
            lambda e: 'EnumerationType {}: sizeof 1'.format(e.reg(_SOUND + '::SoundType'))),
    EnumFix('RE::BSFloatCurve::CurveType', 'BSFloatCurve::CurveType', 4, 1,
            (('enum_size', 'BSFloatCurve::CurveType', 1),),
            lambda e: 'EnumerationType {}: sizeof 1'.format(e.reg('BSFloatCurve::CurveType'))),
)


def _struct_or_bytes(structs, name: str, size: int) -> str:
    st = structs.get(name)
    if st is not None and st.get('size') == size:
        return 'struct:' + name
    return 'arr:u8:{}'.format(size) if size > 1 else 'u8'


# ---------------------------------------------------------------------------
# The bound layout file
# ---------------------------------------------------------------------------

def load_layouts(path: str, sha256: str) -> dict:
    """The harvested layouts, only when the sidecar binds this exact file to
    the executable ``sha256``."""
    from evidence_identity import EvidenceIdentityError, read_binding

    if not os.path.isfile(path):
        raise ReflectionLayoutError(
            'no reflection layouts at {}; run scripts/commonlibsf/'
            'sf_reflection_harvest.py on the target first'.format(path))
    try:
        binding = read_binding(path, kind=LAYOUT_KIND, require_content=True)
    except EvidenceIdentityError as error:
        raise ReflectionLayoutError('{}: {}'.format(path, error)) from error
    if binding['target_sha256'].lower() != sha256.lower():
        raise ReflectionLayoutError('{} is bound to {}, not {}'.format(
            path, binding['target_sha256'][:12], sha256[:12]))
    with open(path, encoding='utf-8') as handle:
        layout = json.load(handle)
    if layout.get('schema') != LAYOUT_SCHEMA or \
            layout.get('executable', {}).get('sha256', '').lower() != sha256.lower():
        raise ReflectionLayoutError('{} is not a {} layout of {}'.format(
            path, LAYOUT_SCHEMA, sha256[:12]))
    return layout


# ---------------------------------------------------------------------------
# Naming and typing
# ---------------------------------------------------------------------------

_IDENTIFIER = re.compile(r'[^A-Za-z0-9_]+')
_FILLER = re.compile(r'(unk|pad)[0-9A-Fa-f_]*\Z')


def commonlib_member_name(name: str) -> str:
    """CommonLibSF spelling of a reflected member: ``pParent`` -> ``parent``,
    ``SunDiskTexture`` -> ``sunDiskTexture``, ``HDREnabled`` -> ``hdrEnabled``."""
    if len(name) > 1 and name[0] == 'p' and name[1].isupper():
        name = name[1:]
    run = len(name) - len(name.lstrip('ABCDEFGHIJKLMNOPQRSTUVWXYZ'))
    if run == 0:
        return name
    if run == len(name):
        return name.lower()
    if run == 1:
        return name[0].lower() + name[1:]
    return name[:run - 1].lower() + name[run - 1:]


def _identifier(text: str) -> str:
    return _IDENTIFIER.sub('_', text.replace('*', 'Ptr')).strip('_')


def _norm_template(text: str) -> str:
    """Spelling-independent key of a template instantiation."""
    text = text.replace(' ', '')
    text = text.replace('RE::', '').replace('REX::W32::', '')
    text = text.replace('detail::BSFixedString<char,false>', 'BSFixedString')
    for default in (',BSTArrayHeapAllocator', ',BSTSmartPointerIntrusiveRefCount'):
        text = text.replace(default, '')
    return text


class Context:
    """Name resolution shared by the passes: reflected type -> record/enum."""

    def __init__(self, layout: dict, enums: dict, structs: dict, vtable_structs: dict):
        self.layout = layout
        self.enums = enums
        self.structs = structs
        self.vtable_structs = vtable_structs or {}
        self.types = [t for t in layout['types']]
        self.by_object = {t['object_rva']: t for t in self.types}
        self.by_name: Dict[str, List[dict]] = {}
        for t in self.types:
            self.by_name.setdefault(t['name'], []).append(t)
        self.reflected_names = set(self.by_name)
        self.aliases = {}
        self.alias_problems = []
        for name, target in ALIASES.items():
            entries = self.by_name.get(name, ())
            table = enums if entries and entries[0]['kind'] == 'enum' else structs
            if len(entries) != 1 or target not in table or \
                    table[target].get('size') != entries[0]['size']:
                self.alias_problems.append('{} -> {}'.format(name, target))
                continue
            self.aliases[name] = target
        self.full_names = {}          # object RVA -> full name the importer uses
        self._templates = None

    # -- names ------------------------------------------------------------
    def assign_names(self) -> None:
        pair_counts = Counter()
        for t in self.types:
            name = t['name']
            if len(self.by_name[name]) > 1:
                name = self._pair_name(t)
                pair_counts[name] += 1
            self.full_names[t['object_rva']] = self.aliases.get(t['name'], 'RE::' + name)
        for t in self.types:
            full = self.full_names[t['object_rva']]
            if pair_counts.get(full[len('RE::'):], 0) > 1:
                self.full_names[t['object_rva']] = '{}_{}'.format(full, t['object_rva'][2:])

    def _pair_name(self, t: dict) -> str:
        """``StdMapType::Pair`` of key K and value V -> ``StdMapType::Pair_K_V``."""
        parts = [_identifier(re.sub(r',stl::detail::AlignedDelete<[^<>]*>', '', m['type']))
                 for m in t.get('members', ())]
        return '{}_{}'.format(t['name'], '_'.join(parts)) if parts else t['name']

    def full_name(self, object_rva: str) -> Optional[str]:
        return self.full_names.get(object_rva)

    def existing(self, full_name: str) -> bool:
        return full_name in self.structs or full_name in self.enums

    def record_for(self, reflected: str) -> Optional[str]:
        """The record of a reflected class spelled in a type text."""
        entries = self.by_name.get(reflected)
        if entries and len(entries) == 1:
            full = self.full_names.get(entries[0]['object_rva'])
            if full in self.structs:
                return full
        full = 'RE::' + reflected
        return full if full in self.structs else None

    def category(self, name: str) -> str:
        """``/CommonLibSF/Reflection/<every enclosing scope>``: namespaces and
        enclosing classes alike, so two new types never share (category, name)."""
        return '/'.join([CATEGORY_ROOT] + name.split('::')[:-1])

    # -- types ------------------------------------------------------------
    def templates(self) -> Dict[str, str]:
        if self._templates is None:
            self._templates = {}
            for name, st in self.structs.items():
                if name.startswith(('RE::BSTArray<', 'RE::BSTSmartPointer<')):
                    self._templates.setdefault(_norm_template(name), name)
        return self._templates

    def struct_type(self, full: Optional[str], size: int) -> Optional[str]:
        if full and full in self.structs and self.structs[full].get('size') == size:
            return 'struct:' + full
        return None

    def pointer_to(self, text: str) -> str:
        pointee = text.strip()
        if pointee.endswith('*'):
            pointee = pointee[:-1].strip()
        record = self.record_for(pointee)
        return 'ptr:struct:' + record if record else 'ptr'

    def element_type(self, text: str) -> Optional[Tuple[str, int]]:
        text = text.strip()
        if text in _ELEMENT_TYPES:
            pipe = _ELEMENT_TYPES[text]
            return pipe, _SCALAR_SIZES[pipe]
        record = self.record_for(text)
        if record:
            return 'struct:' + record, self.structs[record]['size']
        return None

    def member_type(self, member: dict) -> str:
        """The importer type of a reflected member (exact size always)."""
        kind, text, size = member['type_kind'], member['type'], member['size']
        fallback = 'arr:u8:{}'.format(size) if size and size > 1 else 'u8'
        if not size:
            return fallback
        resolved = None
        if kind == 'BasicType':
            resolved = BASIC_TYPES.get(text) or _INTEGERS.get(size)
            if resolved and _SCALAR_SIZES.get(resolved) != size:
                resolved = None
        elif kind == 'class':
            resolved = self.struct_type(self.full_names.get(member['type_rva']), size)
        elif kind == 'enum':
            full = self.full_names.get(member['type_rva'])
            if full in self.enums:
                resolved = 'enum:{}:{}'.format(full, size)
            else:
                resolved = _INTEGERS.get(size)
        elif kind in ('TESFormPointer', 'StdUniquePtrType') and size == _POINTER:
            inner = text
            if kind == 'StdUniquePtrType':
                match = re.match(r'std::unique_ptr<(.+?),stl::detail::AlignedDelete<', text)
                inner = match.group(1) if match else ''
            resolved = self.pointer_to(inner)
        elif kind == 'BSFixedStringType':
            resolved = self.struct_type(BSFIXEDSTRING, size)
        elif kind == 'ConstCStringType' and size == _POINTER:
            resolved = 'ptr:i8'
        elif kind in ('BSArrayType', 'BSSmartPointerType'):
            resolved = self.struct_type(self.templates().get(_norm_template(text)), size)
            if resolved is None and kind == 'BSSmartPointerType' and size == _POINTER:
                match = re.match(r'BSTSmartPointer<(.+?)(,[A-Za-z_]+)?>$', text)
                resolved = self.pointer_to(match.group(1)) if match else 'ptr'
        elif kind == 'StdArrayType':
            match = re.match(r'std::array<(.+),(\d+)>$', text)
            if match:
                element = self.element_type(match.group(1))
                count = int(match.group(2))
                if element and element[1] * count == size:
                    resolved = 'arr:{}:{}'.format(element[0], count)
        return resolved or fallback

    def vtable_field(self, record: dict) -> dict:
        """``__vftable`` typed like the vtable of the first base at 0 that has one."""
        vtype = 'ptr'
        for base, offset in record.get('pdb_bases', ()):
            vt = self.vtable_structs.get(base)
            if offset == 0 and vt:
                vtype = 'vtblptr:' + vt['name']
                break
        return _f('__vftable', vtype, 0, _POINTER)


# ---------------------------------------------------------------------------
# New records and enums
# ---------------------------------------------------------------------------

Outcome = namedtuple('Outcome', 'action name detail')


def _new_enum(ctx: Context, t: dict, full: str) -> dict:
    return {'name': full.split('::')[-1], 'full_name': full, 'size': t['size'],
            'category': ctx.category(full[len('RE::'):]),
            'values': [(c['name'], c['value']) for c in t['constants']]}


def _gap_fields(spans: Sequence[Tuple[int, int]], size: int) -> List[dict]:
    """``unkXX``/``padXX`` byte runs for every byte no span covers."""
    fields = []
    position = 0
    for start, end in sorted(spans) + [(size, size)]:
        if start > position:
            length = start - position
            prefix = 'pad' if length < 8 else 'unk'
            fields.append(_f('{}{:X}'.format(prefix, position),
                             'arr:u8:{}'.format(length) if length > 1 else 'u8',
                             position, length))
        position = max(position, end)
    return fields


def build_record(ctx: Context, t: dict, full: str) -> Tuple[Optional[dict], str]:
    """``(record, '')`` for reflected class ``t``, or ``(None, reason)``."""
    size = t['size']
    spans, bases, pdb_bases = [], [], []
    for base in t['bases']:
        target = ctx.full_names.get(base['type_rva'])
        st = ctx.structs.get(target) if target else None
        if st is None:
            return None, 'base {} has no record'.format(base['type'])
        if st.get('size') != base['size']:
            return None, 'base {} is 0x{:X} bytes, the game uses 0x{:X}'.format(
                target, st.get('size', 0), base['size'])
        offset = base['offset']
        spans.append((offset, offset + base['size']))
        bases.append(target)
        pdb_bases.append((target, offset))
        for nested, nested_offset in st.get('pdb_bases', ()):
            if (nested, offset + nested_offset) not in pdb_bases:
                pdb_bases.append((nested, offset + nested_offset))
                bases.append(nested)
    record = {'name': full.split('::')[-1], 'full_name': full,
              'record_kind': 'class' if (t['bases'] or t.get('vtable_rva')) else 'struct',
              'size': size, 'category': ctx.category(full[len('RE::'):]),
              'fields': [], 'bases': list(OrderedDict.fromkeys(bases)),
              'pdb_bases': pdb_bases, 'has_vtable': bool(t.get('vtable_rva')),
              'vmethods': {}, 'methods': {}, '_overload_aliases': {}, '_vm_decl_order': [],
              '_vm_raw_sigs': {}, '_vm_overrides': [], 'pointer_size': _POINTER}
    if record['has_vtable']:
        # Typed like the base's own pointer: injection would add a bare ptr
        # that overrides the base's typed one when the bases are flattened.
        record['fields'].append(ctx.vtable_field(record))
        if not any(o == 0 for o, _e in spans):
            spans.append((0, _POINTER))
    names = set()
    for member in t['members']:
        offset, msize = member['offset'], member['size']
        if not msize or offset + msize > size:
            return None, 'member {} does not fit'.format(member['name'])
        if member['name'] in names:
            return None, 'member name {} repeats'.format(member['name'])
        names.add(member['name'])
        record['fields'].append(_f(member['name'], ctx.member_type(member), offset, msize))
        spans.append((offset, offset + msize))
    ordered = sorted(spans)
    for (s1, e1), (s2, _e2) in zip(ordered, ordered[1:]):
        if s2 < e1:
            return None, 'overlap at 0x{:X}'.format(s2)
    record['fields'] += _gap_fields(spans, size)
    record['fields'].sort(key=lambda f: (f['offset'], f['type']))
    return record, ''


def _class_dependencies(ctx: Context, t: dict) -> List[str]:
    """Object RVAs of the classes ``t`` holds by value (bases, members)."""
    out = [b['type_rva'] for b in t['bases']]
    out += [m['type_rva'] for m in t['members'] if m['type_kind'] == 'class']
    return [rva for rva in out if rva in ctx.by_object]


def add_new_types(ctx: Context, outcomes: List[Outcome], descriptions: Dict[str, str],
                  version: str) -> Counter:
    counts = Counter()
    for t in ctx.types:
        full = ctx.full_names[t['object_rva']]
        if t['kind'] != 'enum' or full in ctx.enums or t['name'] in ctx.aliases:
            continue
        if full in ctx.structs:
            outcomes.append(Outcome('skipped', full, 'enum name collides with a record'))
            counts['enums_skipped'] += 1
            continue
        ctx.enums[full] = _new_enum(ctx, t, full)
        counts['enums_added'] += 1
        counts['enum_constants_added'] += len(t['constants'])
        descriptions[full] = _description(t, version)
        outcomes.append(Outcome('enum_added', full, '{} constants'.format(len(t['constants']))))

    state: Dict[str, str] = {}

    def visit(rva: str, depth: int = 0) -> None:
        if rva in state or depth > 64:
            return
        state[rva] = 'visiting'
        t = ctx.by_object[rva]
        full = ctx.full_names[rva]
        if t['name'] in ctx.aliases or full in ctx.structs:
            state[rva] = 'existing'
            return
        if full in ctx.enums:
            state[rva] = 'skipped'
            outcomes.append(Outcome('skipped', full, 'class name collides with an enum'))
            counts['classes_skipped'] += 1
            return
        for dependency in _class_dependencies(ctx, t):
            visit(dependency, depth + 1)
        record, reason = build_record(ctx, t, full)
        if record is None:
            state[rva] = 'skipped'
            outcomes.append(Outcome('skipped', full, reason))
            counts['classes_skipped'] += 1
            return
        ctx.structs[full] = record
        added.add(rva)
        state[rva] = 'added'
        counts['classes_added'] += 1
        counts['members_added'] += len(t['members'])
        counts['polymorphic_added'] += int(record['has_vtable'])
        bytes_typed = sum(m['size'] for m in t['members']
                          if not record_field(record, m['name'])['type'].startswith('arr:u8'))
        counts['member_bytes_typed'] += bytes_typed
        counts['member_bytes'] += sum(m['size'] for m in t['members'])
        descriptions[full] = _description(t, version)
        outcomes.append(Outcome('class_added', full, '0x{:X} bytes, {} members, {} bases'.format(
            t['size'], len(t['members']), len(t['bases']))))

    added: set = set()
    for t in ctx.types:
        if t['kind'] == 'class':
            visit(t['object_rva'])
    return counts


def record_field(record: dict, name: str) -> dict:
    return next(f for f in record['fields'] if f['name'] == name)


def _description(t: dict, version: str) -> str:
    return '{}: Starfield {} BSReflection {} {}, sizeof 0x{:X}, registered at {}'.format(
        DESCRIPTION, version, 'ClassType' if t['kind'] == 'class' else 'EnumerationType',
        t['name'], t['size'], t['registration']['site_rva'])


# ---------------------------------------------------------------------------
# Reviewed fixes
# ---------------------------------------------------------------------------

def _requirement_problem(ctx: Context, requirement: Requirement) -> Optional[str]:
    kind, name = requirement[0], requirement[1]
    entries = ctx.by_name.get(name, ())
    if len(entries) != 1:
        return '{} is not one reflected type'.format(name)
    t = entries[0]
    if kind == 'size' and t['size'] != requirement[2]:
        return '{} is 0x{:X} in the layout file'.format(name, t['size'])
    if kind == 'enum_size' and (t['kind'] != 'enum' or t['size'] != requirement[2]):
        return '{} is not a {}-byte enum'.format(name, requirement[2])
    if kind == 'game_size' and (t.get('game_size') != requirement[2] or
                                t['size'] != requirement[2]):
        return '{}: game size {} not 0x{:X}'.format(name, t.get('game_size'), requirement[2])
    if kind == 'member':
        _kind, _name, member, offset, size = requirement
        if not any(m['name'] == member and m['offset'] == offset and m['size'] == size
                   for m in t.get('members', ())):
            return '{}::{} is not 0x{:X} bytes at 0x{:X}'.format(name, member, size, offset)
    return None


def _snapshot(structs: dict) -> dict:
    """Shallow state of every record; the patch machinery replaces lists, so
    restoring these references undoes a failed fix."""
    return {name: (st, st.get('fields'), st.get('size'), st.get('pdb_bases'), st.get('bases'))
            for name, st in structs.items()}


def _restore(structs: dict, snapshot: dict) -> None:
    for name in list(structs):
        if name not in snapshot:
            del structs[name]
    for name, (st, fields, size, pdb_bases, bases) in snapshot.items():
        structs[name] = st
        st['fields'], st['size'] = fields, size
        if pdb_bases is not None:
            st['pdb_bases'] = pdb_bases
        if bases is not None:
            st['bases'] = bases


def apply_fixes(ctx: Context, outcomes: List[Outcome], descriptions: Dict[str, str],
                record_fixes=RECORD_FIXES, enum_fixes=ENUM_FIXES) -> Counter:
    counts = Counter()
    for fix in record_fixes:
        patch = fix.patch(ctx.structs)
        problems = [p for p in (_requirement_problem(ctx, r) for r in fix.requires) if p]
        if problems:
            outcomes.append(Outcome('fix_skipped', patch.name, '; '.join(problems)))
            counts['fixes_skipped'] += 1
            continue
        snapshot = _snapshot(ctx.structs)
        summary = {'records': [], 'propagated': []}
        try:
            apply_record_patches(ctx.structs, [patch], summary, target='reflection',
                                 require_types=True)
            sizes = [(r[1], r[2]) for r in fix.requires if r[0] in ('size', 'game_size')]
            for name, size in sizes:
                full = ctx.full_names.get(ctx.by_name[name][0]['object_rva'])
                if full in ctx.structs and ctx.structs[full]['size'] != size:
                    raise LayoutPatchError('{} ends at 0x{:X}, the game uses 0x{:X}'.format(
                        full, ctx.structs[full]['size'], size))
        except LayoutPatchError as error:
            _restore(ctx.structs, snapshot)
            outcomes.append(Outcome('fix_skipped', patch.name, str(error)))
            counts['fixes_skipped'] += 1
            continue
        counts['fixes_applied'] += 1
        detail = '; '.join(summary['records'] + summary['propagated'])
        text = evidence_text(fix, ctx)
        outcomes.append(Outcome('fix_applied', patch.name, '{} ({})'.format(text, detail)))
        descriptions[patch.name] = '{}: {}'.format(FIX_DESCRIPTION, text)
        for line in summary['propagated']:
            descriptions.setdefault(line.split(' ', 1)[0], '{}: grows with {}'.format(
                FIX_DESCRIPTION, patch.name))
    for fix in enum_fixes:
        enum = ctx.enums.get(fix.name)
        problems = [p for p in (_requirement_problem(ctx, r) for r in fix.requires) if p]
        if enum is None:
            problems.append('{} was not parsed'.format(fix.name))
        elif enum.get('size') != fix.old_size:
            problems.append('{} is {} bytes, not {}'.format(fix.name, enum.get('size'),
                                                             fix.old_size))
        else:
            reflected = {c['value'] for c in ctx.by_name[fix.reflected][0]['constants']}
            values = [v - (1 << 32) if v >> 31 and fix.old_size == 4 else v
                      for _n, v in enum['values']]
            missing = [v for v in values if v not in reflected]
            if missing:
                problems.append('values {} are not reflected'.format(missing))
        if problems:
            outcomes.append(Outcome('fix_skipped', fix.name, '; '.join(problems)))
            counts['fixes_skipped'] += 1
            continue
        enum['size'] = fix.new_size
        counts['fixes_applied'] += 1
        outcomes.append(Outcome('fix_applied', fix.name, '{}: enum {} -> {} bytes'.format(
            evidence_text(fix, ctx), fix.old_size, fix.new_size)))
        descriptions[fix.name] = '{}: {}'.format(FIX_DESCRIPTION, evidence_text(fix, ctx))
    return counts


# ---------------------------------------------------------------------------
# Named unknown slots in existing records
# ---------------------------------------------------------------------------

def _is_blob(field: dict) -> bool:
    return field['type'] == 'u8' or bool(re.match(r'arr:(u8|i8):\d+\Z', field['type']))


def _piece(prefix: str, start: int, end: int) -> dict:
    length = end - start
    return _f('{}{:X}'.format(prefix, start),
              'arr:u8:{}'.format(length) if length > 1 else 'u8', start, length)


def fill_member(record: dict, name: str, type_: str, offset: int, size: int) -> bool:
    """Put member ``name`` over filler bytes ``[offset, offset + size)`` of
    ``record``; False (record unchanged) when anything else is there."""
    end = offset + size
    covering = [f for f in record['fields']
                if f['offset'] < end and f['offset'] + f['size'] > offset]
    if not covering or not all(_FILLER.match(f['name']) for f in covering):
        return False
    if any(f['name'] == name for f in record['fields']):
        return False
    pieces = []
    for f in covering:
        start, stop = f['offset'], f['offset'] + f['size']
        if (start < offset or stop > end) and not _is_blob(f):
            return False
        prefix = 'pad' if f['name'].startswith('pad') else 'unk'
        if start < offset:
            # The piece that starts where the filler did keeps its name.
            pieces.append(dict(_piece(prefix, start, offset), name=f['name']))
        if stop > end:
            pieces.append(_piece(prefix, end, stop))
    kept = [f for f in record['fields'] if f not in covering]
    record['fields'] = sorted(kept + pieces + [_f(name, type_, offset, size)],
                              key=lambda f: (f['offset'], f['type']))
    return True


def fill_unknown_slots(ctx: Context, outcomes: List[Outcome],
                       descriptions: Dict[str, str]) -> Counter:
    counts = Counter()
    for t in ctx.types:
        if t['kind'] != 'class' or len(ctx.by_name[t['name']]) != 1:
            continue
        full = ctx.full_names[t['object_rva']]
        record = ctx.structs.get(full)
        if record is None or record.get('category', '').startswith(CATEGORY_ROOT) or \
                record.get('size') != t['size'] or record.get('record_kind') == 'union':
            continue
        named = []
        for member in t['members']:
            name = commonlib_member_name(member['name'])
            if fill_member(record, name, ctx.member_type(member), member['offset'],
                           member['size']):
                named.append('{}@0x{:X}'.format(name, member['offset']))
        if named:
            counts['records_filled'] += 1
            counts['slots_named'] += len(named)
            outcomes.append(Outcome('slots_named', full, ', '.join(named)))
            descriptions.setdefault(full, '{}: named {} from the game\'s reflection'.format(
                DESCRIPTION, ', '.join(named)))
    return counts


# ---------------------------------------------------------------------------
# The pass and the generator hook
# ---------------------------------------------------------------------------

def apply_reflection_layouts(enums: dict, structs: dict, vtable_structs: dict,
                             layout: dict, version: str = '1.16.244') -> dict:
    """Run every pass on the parsed records; returns the summary."""
    ctx = Context(layout, enums, structs, vtable_structs)
    ctx.assign_names()
    outcomes: List[Outcome] = []
    descriptions: Dict[str, str] = {}
    counts = Counter()
    counts.update(add_new_types(ctx, outcomes, descriptions, version))
    counts.update(apply_fixes(ctx, outcomes, descriptions))
    counts.update(fill_unknown_slots(ctx, outcomes, descriptions))
    for problem in ctx.alias_problems:
        outcomes.append(Outcome('alias_unused', problem, 'target missing or of another size'))
    counts['aliases_used'] = len(ctx.aliases)
    return {'counts': dict(counts), 'outcomes': outcomes, 'descriptions': descriptions}


def write_report(path: str, summary: dict) -> None:
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(('action', 'name', 'detail'))
        for outcome in summary['outcomes']:
            writer.writerow(outcome)


class ReflectionLayoutHook:
    """The generator's hook: ``hook(enums, structs, vtable_structs)``.

    Only for a validated executable (``sf_runtimes``), with that build's own
    bound harvest; ``summary`` holds the last result
    (``descriptions`` feeds ``generate_script(struct_descriptions=...)``).
    """

    def __init__(self, sha256: str, repo_dir: str = REPO_DIR,
                 report_path: Optional[str] = None, path: Optional[str] = None,
                 exe_path: Optional[str] = None, log=print):
        self.sha256 = (sha256 or '').lower()
        self.repo_dir = repo_dir
        self.exe_path = exe_path
        self.report_path = report_path
        self.runtime = sf_runtimes.for_sha(self.sha256)
        self.path = path or layout_path(repo_dir, self.sha256 or None)
        self.log = log
        self.summary: Optional[dict] = None

    def __call__(self, enums: dict, structs: dict, vtable_structs: dict) -> Optional[dict]:
        if self.runtime is None:
            self.log('SF reflection layouts: skipped -- target {} is not a validated '
                     'Starfield build ({})'.format(self.sha256[:12] or 'unknown', ', '.join(
                         '{} {}...'.format(sf_runtimes.version_text(r), r.sha256[:12])
                         for r in sf_runtimes.RUNTIMES)))
            return None
        if not os.path.isfile(self.path) and self.exe_path:
            # Derived evidence of the analyzed executable: harvest it now.  An
            # existing file is never rewritten here (a changed one stops).
            self.log('SF reflection layouts: harvesting {}'.format(self.exe_path))
            import sf_reflection_harvest
            sf_reflection_harvest.harvest(self.exe_path, commonlib=None,
                                          out_dir=os.path.dirname(os.path.dirname(self.path)),
                                          log=self.log)
        layout = load_layouts(self.path, self.sha256)
        self.summary = apply_reflection_layouts(
            enums, structs, vtable_structs, layout, sf_runtimes.version_text(self.runtime))
        counts = self.summary['counts']
        self.log('SF reflection layouts: {} classes / {} enums added ({} skipped), '
                 '{} fixes applied ({} skipped), {} unknown slots named'.format(
                     counts.get('classes_added', 0), counts.get('enums_added', 0),
                     counts.get('classes_skipped', 0), counts.get('fixes_applied', 0),
                     counts.get('fixes_skipped', 0), counts.get('slots_named', 0)))
        for outcome in self.summary['outcomes']:
            if outcome.action in ('skipped', 'fix_skipped', 'alias_unused'):
                self.log('  {} {}: {}'.format(outcome.action, outcome.name, outcome.detail))
        if self.report_path:
            write_report(self.report_path, self.summary)
            self.log('  report: {}'.format(self.report_path))
        return self.summary


__all__ = ['ALIASES', 'ENUM_FIXES', 'RECORD_FIXES', 'ReflectionLayoutError',
           'ReflectionLayoutHook', 'apply_reflection_layouts', 'commonlib_member_name',
           'fill_member', 'load_layouts']
