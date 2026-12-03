"""Starfield reflection layouts in the importer (sf_reflection_layouts)."""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / 'core'
for path in (str(CORE), str(HERE)):
    if path not in sys.path:
        sys.path.append(path)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = _load('_sf_reflection_layouts_under_test', HERE / 'sf_reflection_layouts.py')
SHA = R.sf_runtimes.get(R.sf_runtimes.DEFAULT_KEY).sha256


def _f(name, type_, offset, size):
    return {'name': name, 'type': type_, 'offset': offset, 'size': size}


def _rec(full, size, fields=(), pdb_bases=(), polymorphic=False, kind='struct'):
    return {'name': full.split('::')[-1], 'full_name': full, 'record_kind': kind,
            'size': size, 'category': '/CommonLibSF/RE', 'fields': [_f(*f) for f in fields],
            'bases': [b for b, _o in pdb_bases], 'pdb_bases': list(pdb_bases),
            'has_vtable': polymorphic, 'vmethods': {}, 'methods': {}, 'pointer_size': 8}


def _member(name, offset, size, type_, kind, type_rva='0x9000'):
    return {'name': name, 'offset': offset, 'size': size, 'type': type_,
            'type_kind': kind, 'type_rva': type_rva, 'flags': 0}


def _type(name, size, rva, members=(), bases=(), kind='class', vtable=None, game=None,
          constants=None):
    entry = {'kind': kind, 'name': name, 'object_rva': rva, 'size': size, 'align': 8,
             'registration': {'site_rva': '0x100', 'function_rva': '0x80'}}
    if kind == 'enum':
        entry['constants'] = [{'name': n, 'value': v} for n, v in (constants or ())]
    else:
        entry.update(members=list(members), bases=list(bases), vtable_rva=vtable,
                     game_size=game)
    return entry


def _layout(*types):
    return {'schema': R.LAYOUT_SCHEMA, 'executable': {'sha256': SHA}, 'types': list(types)}


def _structs(*records):
    return {r['full_name']: r for r in records}


def _base(structs):
    return {'RE::Base': _rec('RE::Base', 0x10, [('__vftable', 'ptr', 0, 8), ('x', 'u32', 8, 4)],
                             polymorphic=True, kind='class'),
            'RE::BSTArray<RE::TESForm *>': _rec('RE::BSTArray<RE::TESForm *>', 0x10),
            'RE::TESForm': _rec('RE::TESForm', 0x38, kind='class'),
            R.BSFIXEDSTRING: _rec(R.BSFIXEDSTRING, 8), **structs}


def test_new_record_bases_members_gaps_and_vtable():
    structs = _base({})
    vtables = {'RE::Base': {'name': 'Base_vtbl'}}
    layout = _layout(
        _type('Base', 0x10, '0x1'),                     # CommonLibSF has RE::Base
        _type('Mode', 1, '0x2', kind='enum', constants=[('Off', 0), ('On', 1)]),
        _type('Widget', 0x48, '0x3', vtable='0x4000', bases=[
            {'type': 'Base', 'type_kind': 'class', 'type_rva': '0x1', 'offset': 0, 'size': 0x10}],
            members=[_member('Scale', 0x10, 4, 'float', 'BasicType'),
                     _member('Mode', 0x14, 1, 'Mode', 'enum', '0x2'),
                     _member('pForm', 0x18, 8, 'TESForm*', 'TESFormPointer'),
                     _member('Forms', 0x20, 0x10, 'BSTArray<TESForm*,BSTArrayHeapAllocator>',
                             'BSArrayType'),
                     _member('Name', 0x30, 8, 'BSFixedString', 'BSFixedStringType'),
                     _member('Blob', 0x38, 0x0C, 'stl::scatter_table<...>', 'StdMapType')]))
    enums = {}
    summary = R.apply_reflection_layouts(enums, structs, vtables, layout)
    assert summary['counts']['classes_added'] == 1 and summary['counts']['enums_added'] == 1
    assert enums['RE::Mode']['values'] == [('Off', 0), ('On', 1)]
    widget = structs['RE::Widget']
    assert widget['category'] == '/CommonLibSF/Reflection'
    assert widget['pdb_bases'] == [('RE::Base', 0)] and widget['has_vtable']
    fields = [(f['name'], f['type'], f['offset'], f['size']) for f in widget['fields']]
    assert fields == [
        ('__vftable', 'vtblptr:Base_vtbl', 0, 8),
        ('Scale', 'f32', 0x10, 4),
        ('Mode', 'enum:RE::Mode:1', 0x14, 1),
        ('pad15', 'arr:u8:3', 0x15, 3),
        ('pForm', 'ptr:struct:RE::TESForm', 0x18, 8),
        ('Forms', 'struct:RE::BSTArray<RE::TESForm *>', 0x20, 0x10),
        ('Name', 'struct:' + R.BSFIXEDSTRING, 0x30, 8),
        ('Blob', 'arr:u8:12', 0x38, 0x0C),
        ('pad44', 'arr:u8:4', 0x44, 4)]
    assert summary['descriptions']['RE::Widget'].startswith('BGS reflection: Starfield')


def test_skips_a_record_whose_base_has_another_size():
    structs = _base({})
    layout = _layout(_type('Base', 0x18, '0x1'), _type('Widget', 0x20, '0x3', bases=[
        {'type': 'Base', 'type_kind': 'class', 'type_rva': '0x1', 'offset': 0, 'size': 0x18}]))
    summary = R.apply_reflection_layouts({}, structs, {}, layout)
    assert 'RE::Widget' not in structs
    assert summary['counts']['classes_skipped'] == 1
    assert any(o.action == 'skipped' and 'game uses 0x18' in o.detail
               for o in summary['outcomes'])


def test_member_of_a_skipped_class_becomes_bytes_and_order_is_dependency_first():
    structs = _base({})
    layout = _layout(
        _type('Outer', 0x20, '0x5', members=[_member('Inner', 0, 0x10, 'Inner', 'class', '0x6'),
                                             _member('Bad', 0x10, 0x10, 'Bad', 'class', '0x7')]),
        _type('Inner', 0x10, '0x6', members=[_member('a', 0, 4, 'uint32_t', 'BasicType')]),
        _type('Bad', 0x10, '0x7', members=[_member('a', 0x0C, 8, 'double', 'BasicType')]))
    R.apply_reflection_layouts({}, structs, {}, layout)
    outer = {f['name']: f['type'] for f in structs['RE::Outer']['fields']}
    assert outer['Inner'] == 'struct:RE::Inner' and outer['Bad'] == 'arr:u8:16'
    assert 'RE::Bad' not in structs


def test_aliases_and_pair_names():
    structs = _base({'REX::W32::XMFLOAT4': _rec('REX::W32::XMFLOAT4', 0x10)})
    pair = [_member('Key', 0, 8, 'BSFixedString', 'BSFixedStringType'),
            _member('Value', 8, 8, 'std::unique_ptr<BSBind::INode,stl::detail::AlignedDelete<'
                    'BSBind::INode>>', 'StdUniquePtrType')]
    layout = _layout(
        _type('XMFLOAT4', 0x10, '0x1'),
        _type('XMFLOAT3', 0x0C, '0x2'),                    # alias target missing
        _type('StdMapType::Pair', 0x10, '0x3', members=pair),
        _type('StdMapType::Pair', 0x8, '0x4', members=[pair[0]]),
        _type('Holder', 0x10, '0x5', members=[_member('Color', 0, 0x10, 'XMFLOAT4', 'class',
                                                      '0x1')]))
    summary = R.apply_reflection_layouts({}, structs, {}, layout)
    assert 'RE::XMFLOAT4' not in structs and 'RE::XMFLOAT3' in structs
    assert structs['RE::Holder']['fields'][0]['type'] == 'struct:REX::W32::XMFLOAT4'
    assert 'RE::StdMapType::Pair_BSFixedString_std_unique_ptr_BSBind_INode' in structs
    assert 'RE::StdMapType::Pair_BSFixedString' in structs
    assert structs['RE::StdMapType::Pair_BSFixedString']['category'] == \
        '/CommonLibSF/Reflection/StdMapType'
    assert any(o.action == 'alias_unused' and o.name.startswith('XMFLOAT3')
               for o in summary['outcomes'])


def test_enum_name_colliding_with_a_record_is_skipped():
    structs = _base({'RE::Mode': _rec('RE::Mode', 4)})
    enums = {}
    summary = R.apply_reflection_layouts(enums, structs, {}, _layout(
        _type('Mode', 1, '0x2', kind='enum', constants=[('A', 0)])))
    assert 'RE::Mode' not in enums and summary['counts']['enums_skipped'] == 1


@pytest.mark.parametrize('name,expected', [
    ('pParent', 'parent'), ('SunDiskTexture', 'sunDiskTexture'), ('HDREnabled', 'hdrEnabled'),
    ('PlayerHUDEffect', 'playerHUDEffect'), ('UID', 'uid'), ('x', 'x'), ('p', 'p'),
    ('pad', 'pad')])
def test_commonlib_member_name(name, expected):
    assert R.commonlib_member_name(name) == expected


def test_fill_member_splits_blobs_and_refuses_named_or_partial_scalars():
    record = _rec('RE::X', 0x40, [('__vftable', 'ptr', 0, 8), ('unk08', 'arr:u8:56', 8, 56)])
    assert R.fill_member(record, 'settings', 'f32', 0x10, 4)
    assert [(f['name'], f['offset'], f['size']) for f in record['fields']] == [
        ('__vftable', 0, 8), ('unk08', 8, 8), ('settings', 0x10, 4), ('unk14', 0x14, 0x2C)]
    assert not R.fill_member(record, 'other', 'u32', 0x10, 4)       # named field there
    assert not R.fill_member(record, 'settings', 'u32', 0x20, 4)    # name repeats
    scalars = _rec('RE::Y', 0x10, [('unk0', 'u64', 0, 8), ('unk8', 'u64', 8, 8)])
    assert not R.fill_member(scalars, 'a', 'u32', 4, 8)            # cuts a scalar filler
    assert R.fill_member(scalars, 'b', 'u64', 8, 8)


def test_fill_unknown_slots_uses_commonlib_spelling():
    structs = {'RE::Form': _rec('RE::Form', 0x20, [('pad', 'arr:u8:24', 8, 24)])}
    layout = _layout(_type('Form', 0x20, '0x1', members=[
        _member('pParent', 0x10, 8, 'Form*', 'TESFormPointer')]))
    summary = R.apply_reflection_layouts({}, structs, {}, layout)
    fields = [(f['name'], f['type'], f['offset']) for f in structs['RE::Form']['fields']]
    assert fields == [('pad', 'arr:u8:8', 8), ('parent', 'ptr:struct:RE::Form', 0x10),
                      ('pad18', 'arr:u8:8', 0x18)]
    assert summary['counts']['slots_named'] == 1


def _toy_fix(old, new):
    def build(_structs):
        return R.RecordPatch('RE::Toy', old, new, [
            R.Splice(8, 0, new - old, fields=[R._f('tail', 'arr:u8:8', 8, new - old)])],
            anchors=[('head', 0)], source='CommonLibSF')
    return build


def test_fixes_need_their_evidence_and_roll_back_on_shape_mismatch():
    structs = {'RE::Toy': _rec('RE::Toy', 8, [('head', 'u64', 0, 8)]),
               'RE::User': _rec('RE::User', 0x10, [('toy', 'struct:RE::Toy', 0, 8),
                                                    ('after', 'u64', 8, 8)])}
    layout = _layout(_type('Toy', 0x10, '0x1', game=0x10))
    ctx = R.Context(layout, {}, structs, {})
    ctx.assign_names()
    outcomes, descriptions = [], {}
    good = R.ReflectionFix(_toy_fix(8, 0x10), (('game_size', 'Toy', 0x10),), 'dtor 0x10')
    no_evidence = R.ReflectionFix(_toy_fix(8, 0x10), (('game_size', 'Toy', 0x18),), 'x')
    counts = R.apply_fixes(ctx, outcomes, descriptions, record_fixes=(no_evidence,),
                           enum_fixes=())
    assert counts['fixes_skipped'] == 1 and structs['RE::Toy']['size'] == 8
    counts = R.apply_fixes(ctx, outcomes, descriptions, record_fixes=(good,), enum_fixes=())
    assert counts['fixes_applied'] == 1 and structs['RE::Toy']['size'] == 0x10
    assert [(f['name'], f['offset']) for f in structs['RE::User']['fields']] == [
        ('toy', 0), ('after', 0x10)]
    assert descriptions['RE::Toy'] == 'BGS reflection fix: dtor 0x10'
    before = copy.deepcopy(structs)
    counts = R.apply_fixes(ctx, outcomes, descriptions, record_fixes=(good,), enum_fixes=())
    assert counts['fixes_skipped'] == 1 and structs == before      # shape changed: rolled back


def test_enum_fix_requires_every_value_reflected():
    enums = {'RE::E': {'name': 'E', 'full_name': 'RE::E', 'size': 4, 'category': '/x',
                       'values': [('kA', 0), ('kNone', 4294967295)]},
             'RE::F': {'name': 'F', 'full_name': 'RE::F', 'size': 4, 'category': '/x',
                       'values': [('kA', 0), ('kB', 7)]}}
    layout = _layout(_type('E', 1, '0x1', kind='enum', constants=[('A', 0), ('None', -1)]),
                     _type('F', 1, '0x2', kind='enum', constants=[('A', 0)]))
    ctx = R.Context(layout, enums, {}, {})
    ctx.assign_names()
    fixes = (R.EnumFix('RE::E', 'E', 4, 1, (('enum_size', 'E', 1),), 'e'),
             R.EnumFix('RE::F', 'F', 4, 1, (('enum_size', 'F', 1),), 'f'))
    counts = R.apply_fixes(ctx, [], {}, record_fixes=(), enum_fixes=fixes)
    assert counts == {'fixes_applied': 1, 'fixes_skipped': 1}
    assert enums['RE::E']['size'] == 1 and enums['RE::F']['size'] == 4


def _volumetric_records():
    """The parsed CommonLibSF shapes the ExteriorSettings fix was written against."""
    settings = 'RE::BGSVolumetricLightingSettings'
    unknown = [('unk{:X}'.format(o), 'f32', o, 4) for o in range(0x2C, 0x64, 4)]
    return _structs(
        _rec(settings + '::FogThicknessSettings', 0x10),
        _rec(settings + '::FogDensitySettings', 0x1C),
        _rec(settings + '::HorizonFogSettings', 0x10, [
            ('fogThickness', 'f32', 0, 4), ('thicknessNoiseBias', 'f32', 4, 4),
            ('minFogThickness', 'f32', 8, 4), ('maxFogThickness', 'f32', 0xC, 4)]),
        _rec(settings + '::FogMapSettings', 0x2C),
        _rec(settings + '::ExteriorSettings', 0x64, [
            ('fogThickness', 'struct:' + settings + '::FogThicknessSettings', 0, 0x10),
            ('fogDensity', 'struct:' + settings + '::FogDensitySettings', 0x10, 0x1C)] + unknown),
        _rec(settings + '::ExteriorAndInteriorSettings', 0x10),
        _rec(settings + '::DistantLightingSettings', 8),
        _rec(settings, 0x7C, [
            ('exteriorAndInterior', 'struct:' + settings + '::ExteriorAndInteriorSettings', 0, 0x10),
            ('exterior', 'struct:' + settings + '::ExteriorSettings', 0x10, 0x64),
            ('distantLighting', 'struct:' + settings + '::DistantLightingSettings', 0x74, 8)]),
        _rec('RE::BGSVolumetricLighting', 0xB8, [
            ('loadOrderIndex', 'u16', 0x30, 2), ('settings', 'struct:' + settings, 0x38, 0x7C)],
            polymorphic=True, kind='class'))


def test_exterior_settings_fix_grows_the_settings_into_the_forms_padding():
    structs = _volumetric_records()
    name = 'BGSVolumetricLightingSettings'
    layout = _layout(
        _type(name + '::ExteriorSettings', 0x68, '0x1', members=[
            _member('HorizonFog', 0x2C, 0x10, name + '::HorizonFogSettings', 'class', '0x3'),
            _member('FogMap', 0x3C, 0x2C, name + '::FogMapSettings', 'class', '0x4')]),
        _type(name, 0x80, '0x2', members=[
            _member('DistantLighting', 0x78, 8, name + '::DistantLightingSettings', 'class')]),
        _type(name + '::HorizonFogSettings', 0x10, '0x3', members=[
            _member('FogDensity', 4, 4, 'float', 'BasicType'),
            _member('DensityStartDistance', 8, 4, 'float', 'BasicType'),
            _member('DensityFullDistance', 0xC, 4, 'float', 'BasicType')]),
        _type(name + '::FogMapSettings', 0x2C, '0x4'),
        _type('BGSVolumetricLighting', 0xB8, '0x5', game=0xB8))
    ctx = R.Context(layout, {}, structs, {})
    ctx.assign_names()
    fixes = tuple(f for f in R.RECORD_FIXES
                  if f.patch(structs).name.endswith(('ExteriorSettings', 'HorizonFogSettings')))
    outcomes = []
    counts = R.apply_fixes(ctx, outcomes, {}, record_fixes=fixes, enum_fixes=())
    assert counts == {'fixes_applied': 2}, outcomes
    exterior = structs['RE::' + name + '::ExteriorSettings']
    assert exterior['size'] == 0x68
    assert [(f['name'], f['offset'], f['size']) for f in exterior['fields']][2:] == [
        ('horizonFog', 0x2C, 0x10), ('fogMap', 0x3C, 0x2C)]
    settings = structs['RE::' + name]
    assert settings['size'] == 0x80 and settings['fields'][2]['offset'] == 0x78
    form = structs['RE::BGSVolumetricLighting']
    assert form['size'] == 0xB8 and form['fields'][1]['size'] == 0x80
    horizon = structs['RE::' + name + '::HorizonFogSettings']
    assert [f['name'] for f in horizon['fields']] == [
        'fogThickness', 'fogDensity', 'densityStartDistance', 'densityFullDistance']


def test_every_reviewed_fix_names_its_record_and_evidence():
    names = [f.patch({}).name for f in R.RECORD_FIXES]
    assert names == ['RE::BSGalaxy::BGSSunPresetForm', 'RE::TESImageSpace',
                     'RE::BGSVolumetricLightingSettings::ExteriorSettings',
                     'RE::BGSVolumetricLightingSettings::HorizonFogSettings',
                     'RE::BGSWeatherSettingsForm::SpellSettings',
                     'RE::BGSWeatherSettingsForm::WeatherSound']
    assert all(f.evidence and f.requires for f in R.RECORD_FIXES + R.ENUM_FIXES)


def test_load_layouts_requires_the_bound_file(tmp_path):
    from evidence_identity import bind_for_hash

    path = tmp_path / 'sf_reflection_layouts.json'
    with pytest.raises(R.ReflectionLayoutError, match='no reflection layouts'):
        R.load_layouts(str(path), SHA)
    path.write_text(json.dumps(_layout()), encoding='utf-8')
    with pytest.raises(R.ReflectionLayoutError, match='sidecar'):
        R.load_layouts(str(path), SHA)
    bind_for_hash(str(path), R.LAYOUT_KIND, SHA, image_base=0x140000000, pointer_size=8,
                  address_coordinate='RVA')
    assert R.load_layouts(str(path), SHA)['types'] == []
    with pytest.raises(R.ReflectionLayoutError, match='bound to'):
        R.load_layouts(str(path), 'b' * 64)
    path.write_text(json.dumps(_layout(_type('X', 4, '0x1'))), encoding='utf-8')
    with pytest.raises(R.ReflectionLayoutError, match='changed'):
        R.load_layouts(str(path), SHA)


def test_generator_runs_the_reflection_hook_after_layout_sizes():
    source = (HERE / 'parse_commonlib_types.py').read_text(encoding='utf-8')
    body = source[source.index('def _try_clang_types'):source.index('def main')]
    sizes = body.index('layout_patch(structs, vtable_structs)')
    reflection = body.index('reflection_patch(enums, structs, vtable_structs)')
    injected = body.index('inject_vtable_fields(structs, vtable_structs)')
    assert sizes < reflection < injected
    assert 'ReflectionLayoutError):' in body            # a bad layout file stops generation
    main = source[source.index('def main'):]
    assert 'ReflectionLayoutHook(' in main and 'reflection_patch=reflection_patch' in main
    assert "struct_descriptions=(reflection_patch.summary or {}).get('descriptions')" in main


def test_fix_descriptions_cite_the_target_builds_own_addresses():
    layout = _layout(
        dict(_type('BSGalaxy::BGSSunPresetForm', 0xB8, '0x1', game=0xB8),
             game_size_evidence='deleting_dtor 1x at 0x477750',
             registration={'site_rva': '0x7CD6E', 'function_rva': '0x7CD50'}),
        dict(_type('BSFloatCurve::CurveType', 1, '0x2', kind='enum', constants=[('A', 0)]),
             registration={'site_rva': '0x20D76D', 'function_rva': '0x20D700'}))
    ctx = R.Context(layout, {}, {}, {})
    sun = next(f for f in R.RECORD_FIXES if f.patch({}).name.endswith('BGSSunPresetForm'))
    curve = next(f for f in R.ENUM_FIXES if f.name.endswith('CurveType'))
    assert R.evidence_text(sun, ctx).startswith('dtor 0x477750 frees 0xB8; reflection 0x7CD6E')
    assert R.evidence_text(curve, ctx) == 'EnumerationType 0x20D76D: sizeof 1'
    assert R.evidence_text(R.ReflectionFix(None, (), 'plain'), ctx) == 'plain'


@pytest.mark.parametrize('key', ['244', '236'])
def test_hook_accepts_each_validated_build_with_its_own_layout(tmp_path, key):
    from evidence_identity import bind_for_hash

    runtime = R.sf_runtimes.get(key)
    path = tmp_path / runtime.sha256[:12] / 'sf_reflection_layouts.json'
    path.parent.mkdir()
    layout = _layout(_type('Gizmo', 4, '0x1'))
    layout['executable']['sha256'] = runtime.sha256
    path.write_text(json.dumps(layout), encoding='utf-8')
    bind_for_hash(str(path), R.LAYOUT_KIND, runtime.sha256, image_base=0x140000000,
                  pointer_size=8, address_coordinate='RVA')
    assert runtime.sha256[:12] in R.layout_path(str(tmp_path), runtime.sha256)
    structs = {}
    hook = R.ReflectionLayoutHook(runtime.sha256, path=str(path), log=lambda *_a: None)
    summary = hook({}, structs, {})
    assert summary['counts']['classes_added'] == 1
    assert summary['descriptions']['RE::Gizmo'].startswith(
        'BGS reflection: Starfield {} '.format(R.sf_runtimes.version_text(runtime)))


def test_hook_skips_other_executables():
    messages = []
    hook = R.ReflectionLayoutHook('c' * 64, log=messages.append)
    assert hook({}, {}, {}) is None and hook.summary is None
    assert messages[0].startswith('SF reflection layouts: skipped')
