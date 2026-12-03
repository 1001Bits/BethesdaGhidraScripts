import json
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import port_og_names_to_vr as port  # noqa: E402

BASE = port.IMAGE_BASE
SHA = 'ab' * 32


class FakeImage:
    """Code at [0x1000, 0x10000), data at [0x10000, 0x20000)."""

    def __init__(self, starts=(), sizes=None, vtables=None, typedescs=None,
                 sha256=SHA):
        self.starts = set(starts)
        self.sizes = sizes or {}
        self.vtables = vtables or {}
        self.typedescs = typedescs or {}
        self.sha256 = sha256
        self.image_base = BASE
        self.version = None

    def section_name(self, rva):
        if 0x1000 <= rva < 0x10000:
            return '.text'
        if 0x10000 <= rva < 0x20000:
            return '.data'
        return None

    def is_executable(self, rva):
        return self.section_name(rva) == '.text'

    def is_function_start(self, rva):
        return rva in self.starts

    def function_size(self, rva):
        return self.sizes.get(rva)

    def vtable_type_name(self, rva):
        return self.vtables.get(rva)

    def type_descriptor_name(self, rva):
        return self.typedescs.get(rva)


def _row(ident, og, vr, status, name):
    return port.DbRow(0, ident, og, vr, status, name)


def _pairs(tmp_path, pairs):
    path = tmp_path / 'fo4_vr.csv'
    path.write_text('fo4_addr,vr_addr\n' + ''.join(
        '{:X},{:X}\n'.format(og, vr) for og, vr in pairs), encoding='utf-8')
    return str(path)


def _by_rva(result):
    return {row.rva: row for row in result.rows}


def _reasons(result):
    return {(item['source'], item['id'], item['og']): item['reason']
            for item in result.rejects}


# -- name normalisation ------------------------------------------------------

@pytest.mark.parametrize('raw,expected', [
    ('Actor::Update(float)', 'Actor::Update'),
    ('void Actor::SetCurrentScene(BGSScene* a_scene)', 'Actor::SetCurrentScene'),
    ('BSResource::ErrorCode BSResource::Archive2::AsyncReaderStream::DoWait('
     'std::uint64_t& a_transferred, bool a_block)',
     'BSResource::Archive2::AsyncReaderStream::DoWait'),
    ('void* hkLifoAllocator::blockAlloc(std::int32_t a_numBytes)',
     'hkLifoAllocator::blockAlloc'),
    ('RE::Actor::Kill(RE::Actor*)', 'Actor::Kill'),
    ('BSTArray<RE::BSTSmartPointer<T>, Alloc>::Add(T&) const',
     'BSTArray<BSTSmartPointer<T>,Alloc>::Add'),
    ('BSTSmartPointer<A,B>::operator=(A*)', 'BSTSmartPointer<A,B>::operator='),
    ('X::operator()(void)', 'X::operator()'),
    ('X::operator<(X&)', 'X::operator<'),
    ('X::operator<<(int)', 'X::operator<<'),
    ('operator new[](unsigned___int64)', 'operator_new[]'),
    ('operator_new[](unsigned___int64)', 'operator_new[]'),
    ("`anonymous namespace'::Writer::writeString(char*)",
     "`anonymous_namespace'::Writer::writeString"),
    ("Actor::`vector_deleting_destructor'(uint)",
     "Actor::`vector_deleting_destructor'"),
    ('std::function<void_(Actor*,float)>::operator=(std::function<void_(Actor*,'
     'float)>&)', 'std::function<void_(Actor*,float)>::operator='),
    ('Pool&lt;24,Alloc&gt;::Deallocate(void_*)', 'Pool<24,Alloc>::Deallocate'),
    ('hkbInternal::cleanFileName', 'hkbInternal::cleanFileName'),
    ('Foo::~Foo(void)', 'Foo::~Foo'),
    ('hks::operator_outofline<hks::OpcodeUnm>(lua_State*)',
     'hks::operator_outofline<hks::OpcodeUnm>'),
])
def test_normalize_name_keeps_qualified_names(raw, expected):
    assert port.normalize_name(raw) == (expected, None)


@pytest.mark.parametrize('raw,reason', [
    ('FUN_140001000', 'placeholder name'),
    ('sub_14041C2B0', 'placeholder name'),
    ('void BGSObjectInstanceExtra::sub_1400413D0(void* a_functor)',
     'placeholder name'),
    ('Actor::Func12', 'placeholder name'),
    ('Actor::Unk_0A(void)', 'placeholder name'),
    ('Unwind@140001234', 'placeholder name'),
    ('DAT_14371abe0', 'placeholder name'),
    ('PTR_PTR_FUN_14386d190', 'placeholder name'),
    ('s_References_to_variables_142dfead0', 'placeholder name'),
    ('A<B,C<D>::Run(', 'truncated or unbalanced name'),
    ('void TESObjectREFR::UpdateDynamicNavmesh(bool)(longlong *param_1)',
     'malformed name'),
    ("`Foo::Bar(void)'::`2'::`dynamic_atexit_destructor_for_'x''(void)",
     'unsupported backtick-quoted scope'),
    ('Foo::operator bool(void)', 'conversion operator'),
    ('', 'empty name'),
])
def test_normalize_name_rejects_placeholders_and_junk(raw, reason):
    assert port.normalize_name(raw) == (None, reason)


def test_address_suffix_is_retargeted_only_from_its_own_og_address():
    assert port.retarget_address_suffix(
        'IsHostileToActor_141391170', 0x1391170, 0x1415DF0) == (
            'IsHostileToActor_141415df0', None)
    assert port.retarget_address_suffix(
        'Foo_14000ABCD', 0xABCD, 0x1234) == ('Foo_140001234', None)
    assert port.retarget_address_suffix('Foo_141111111', 0x2222222, 0x1)[0] is None
    assert port.retarget_address_suffix('Foo_141111111::Bar', 0x1111111, 1)[0] is None
    lam = 'X::ForEach<_lambda_1460dde6f5dbefdd71e5555a266ad00f_>'
    assert port.retarget_address_suffix(lam, 1, 2) == (lam, None)


def test_id_namespaces_stay_separate():
    assert port.id_namespace(225, 0x1000) == 'legacy'
    assert port.id_namespace(BASE + 0x19C3B0, 0x19C3B0) == 'address'
    assert port.id_namespace(2232275, 0x1000) is None      # NG+ only
    assert port.id_namespace(1700000, 0x1000) is None
    assert port.id_namespace(0, 0x1000) is None


def test_rtti_match_uses_the_leaf_class_token():
    assert port.rtti_matches('.?AVBoneData@BSSkin@@', 'BSSkin__BoneData')
    assert port.rtti_matches('.?AV?$NativeFunction1@VStaticFunctionTag@'
                             'BSScript@@HM@BSScript@@',
                             'BSScript__NativeFunction1_BSScript__x_int_')
    assert port.rtti_matches('.?AV<lambda_c0f9>@@', '_lambda_c0f9_')
    assert not port.rtti_matches('.?AVBSFile@@', 'BSFileX')
    assert not port.rtti_matches('NiObject', 'NiObject')


# -- readers -----------------------------------------------------------------

def test_database_rows_are_vas_and_become_rvas(tmp_path):
    path = tmp_path / 'db.csv'
    path.write_text('id,fo4,vr,status,name\n'
                    '3,0x14100dc80,0x14108f950,4,"A::B(C&,D&)"\n'
                    '4,100dc80,108f950,4,bad\n'
                    '5,0x14100dc80,0x14108f950,x,bad\n', encoding='utf-8')
    rows, malformed = port.read_database(str(path))
    assert rows == [port.DbRow(2, 3, 0x100DC80, 0x108F950, 4, 'A::B(C&,D&)')]
    assert [line for line, _ in malformed] == [3, 4]
    path.write_text('id,og,vr,status,name\n', encoding='utf-8')
    with pytest.raises(ValueError, match='header'):
        port.read_database(str(path))


def test_og_addrlib_keeps_only_wanted_ids(tmp_path):
    path = tmp_path / 'version-1-10-163-0.bin'
    path.write_bytes(struct.pack('<Q6Q', 3, 1, 0x10, 2, 0x20, 3, 0x30))
    assert port.read_og_addrlib(str(path), {2, 3, 9}) == {2: 0x20, 3: 0x30}
    path.write_bytes(struct.pack('<Q2Q', 3, 1, 0x10))
    with pytest.raises(ValueError, match='length'):
        port.read_og_addrlib(str(path))


def test_pair_list_must_be_rvas(tmp_path):
    good = _pairs(tmp_path, [(0x36F00B0, 0x3717340), (0x1000, 0x1100)])
    og_to_vr, vr_to_og, total = port.scan_pairs(good, {0x1000}, {0x3717340})
    assert total == 2
    assert og_to_vr == {0x1000: {0x1100}}
    assert vr_to_og == {0x3717340: {0x36F00B0}}
    bad = tmp_path / 'va.csv'
    bad.write_text('fo4_addr,vr_addr\n0x141992C10,0x141A33D38\n', encoding='utf-8')
    with pytest.raises(ValueError, match='not an RVA pair'):
        port.scan_pairs(str(bad), set(), set())


def test_og_name_list_reader(tmp_path):
    path = tmp_path / 'og.csv'
    path.write_text('# bgs og names\n# exe_sha256=' + 'CD' * 32 + '\n'
                    'rva,name,source\n'
                    '0x00001250,BGSAIWorldLocation::LoadLocation,IMPORTED\n'
                    '0x140003110,operator_delete\n'
                    '3110,NoPrefix\n'
                    '0xZZ,BadHex\n'
                    '0x1234\n', encoding='utf-8')
    rows, malformed, exe = port.read_og_names(str(path))
    assert rows == [(0x1250, 'BGSAIWorldLocation::LoadLocation'),
                    (0x3110, 'operator_delete')]
    assert malformed == 3
    assert exe == 'cd' * 32


# -- porting -----------------------------------------------------------------

def _scenario(tmp_path, og_image=None, og_names=(), vr_sizes=None):
    rows = [
        _row(100, 0x1100, 0x1200, 4, 'void Actor::Update(float a_delta)'),
        _row(101, 0x1300, 0x1400, 2, 'Foo::Bar(void)'),
        _row(102, 0x1500, 0x1600, 3, 'RE::Baz::Qux(int)'),
        _row(2100000, 0x1520, 0x1620, 4, 'Ng::Only(void)'),
        _row(103, 0x1700, 0x1800, 4, 'Leaf::Getter(void)'),
        _row(104, 0x1900, 0x1A00, 4, 'Dup::One(void)'),
        _row(105, 0x1910, 0x1A00, 2, 'DAT_141911910'),
        _row(BASE + 0x1B00, 0x1B00, 0x1C00, 4, 'Keyed::ByAddress(void)'),
        _row(106, 0x1D00, 0x1E00, 4, 'Lib::Mismatch(void)'),
        _row(107, 0x10100, 0x10500, 3, 'BSFile_1'),
        _row(108, 0x10200, 0x10600, 3, 'BSFile'),
        _row(109, 0x10300, 0x10700, 4, 'NiObject'),
        _row(110, 0x1F00, 0x2F00, 3, 'Shared::Name(int)'),
        _row(111, 0x1F00, 0x2F00, 4, 'Shared::Name(float)'),
    ]
    pairs = _pairs(tmp_path, [(0x1100, 0x1200), (0x1500, 0x1610),
                              (0x2000, 0x2400), (0x2100, 0x2500),
                              (0x10100, 0x10500)])
    vr = FakeImage(starts={0x1200, 0x1400, 0x1600, 0x1620, 0x1A00, 0x1C00,
                           0x1E00, 0x2400, 0x2500, 0x2F00},
                   sizes=vr_sizes,
                   vtables={0x10500: '.?AVBSFile@@'},
                   typedescs={0x10600: '.?AVBSFile@@'})
    og_addrlib = {100: 0x1100, 101: 0x1300, 102: 0x1500, 103: 0x1700,
                  104: 0x1900, 105: 0x1910, 106: 0x9999, 107: 0x10100,
                  108: 0x10200, 109: 0x10300, 110: 0x1F00, 111: 0x1F00}
    return port.port_names(rows, pairs, list(og_names), vr, og_image,
                           og_addrlib=og_addrlib, vr_addrlib={100: 0x1200})


def test_database_rows_are_validated_before_they_are_emitted(tmp_path):
    result = _scenario(tmp_path)
    rows = _by_rva(result)
    reasons = _reasons(result)
    assert rows[0x1200].name == 'Actor::Update'
    assert rows[0x1200].kind == 'func'
    assert rows[0x1200].evidence == 'db status=4 id=100 og=0x140001100 pair=agree'
    assert 0x1400 not in rows                                   # status 2
    assert (port.DB, 101, 0x1300) not in reasons
    assert result.stats['excluded'][(port.DB, 2, 'status below 3')] == 2
    assert reasons[(port.DB, 102, 0x1500)] == (
        'database and pair list disagree on the VR address')
    assert reasons[(port.DB, 2100000, 0x1520)] == (
        'NG+ ID (>= 2000000) never resolves in VR')
    assert 0x1620 not in rows
    assert reasons[(port.DB, 103, 0x1700)] == (
        'VR address is not a .pdata function start')
    assert reasons[(port.DB, 104, 0x1900)] == (
        'database maps several OG addresses to the VR address')
    assert rows[0x1C00].evidence.startswith('db status=4 id={} '.format(
        BASE + 0x1B00))
    assert rows[0x1C00].evidence.endswith('pair=absent')
    assert reasons[(port.DB, 106, 0x1D00)] == (
        'OG address library disagrees with the database')
    assert (rows[0x10500].name, rows[0x10500].kind) == ('VTABLE_BSFile_2', 'label')
    assert rows[0x10500].evidence.endswith('pair=agree rtti=vtable')
    assert (rows[0x10600].name, rows[0x10600].kind) == ('RTTI_BSFile', 'label')
    assert reasons[(port.DB, 109, 0x10300)] == (
        'data row is not an RTTI-proven vtable or TypeDescriptor')
    # ICF aliases: the strongest status wins.
    assert rows[0x2F00].name == 'Shared::Name'
    assert rows[0x2F00].evidence.startswith('db status=4 id=111 ')


def test_conflicting_alias_names_at_one_status_are_rejected(tmp_path):
    rows = [_row(1, 0x1100, 0x1200, 4, 'A::One(void)'),
            _row(2, 0x1100, 0x1200, 4, 'A::Two(void)')]
    result = port.port_names(rows, _pairs(tmp_path, []), [],
                             FakeImage(starts={0x1200}))
    assert not result.rows
    assert {item['reason'] for item in result.rejects} == {
        'database has conflicting names for the address'}


def test_shipped_vr_addrlib_disagreement_rejects(tmp_path):
    rows = [_row(1, 0x1100, 0x1200, 4, 'A::One(void)')]
    result = port.port_names(rows, _pairs(tmp_path, []), [],
                             FakeImage(starts={0x1200}), vr_addrlib={1: 0x1210})
    assert not result.rows
    assert result.rejects[0]['reason'] == (
        'shipped VR address library disagrees with the database')


def test_og_names_map_through_the_pair_list(tmp_path):
    og_names = [(0x1100, 'Actor::Update'), (0x2000, 'Thing::Run'),
                (0x2100, 'FUN_140002100'), (0x2200, 'Unmapped::F'),
                (0x1500, 'Baz::Qux')]
    result = _scenario(tmp_path, og_names=og_names)
    rows = _by_rva(result)
    reasons = _reasons(result)
    assert rows[0x1200].evidence == (
        'og-names pair+db status=4 id=100 og=0x140001100')
    assert rows[0x1200].group == 'og-names+db'
    assert rows[0x2400].name == 'Thing::Run'
    assert rows[0x2400].evidence == 'og-names pair og=0x140002000'
    assert reasons[(port.OG_NAMES, None, 0x2100)] == 'placeholder name'
    assert reasons[(port.OG_NAMES, None, 0x2200)] == 'OG address not in the pair list'
    # The database says 0x1600, the pair list 0x1610: neither may win.
    assert reasons[(port.OG_NAMES, None, 0x1500)] == (
        'database and pair list disagree on the VR address')
    assert 0x1610 not in rows and 0x1600 not in rows


def test_og_name_list_with_two_names_for_one_address_is_rejected(tmp_path):
    result = port.port_names([], _pairs(tmp_path, [(0x2000, 0x2400)]),
                             [(0x2000, 'A::One'), (0x2000, 'A::Two')],
                             FakeImage(starts={0x2400}))
    assert not result.rows
    assert result.rejects[0]['reason'] == (
        'OG name list has several names for the address')


def test_og_names_never_label_data(tmp_path):
    result = port.port_names([], _pairs(tmp_path, [(0x10100, 0x10500)]),
                             [(0x10100, 'gGlobal')], FakeImage())
    assert result.rejects[0]['reason'].startswith('VR address is data')


def test_og_exe_enables_pdata_and_size_checks(tmp_path):
    og_image = FakeImage(starts={0x1100, 0x2000, 0x2100},
                         sizes={0x1100: 0x40, 0x2000: 0x100, 0x2100: 0x100})
    og_names = [(0x2000, 'Thing::Run'), (0x2100, 'Other::Run')]
    result = _scenario(tmp_path, og_image=og_image, og_names=og_names,
                       vr_sizes={0x1200: 0x48, 0x2400: 0x110, 0x2500: 0x200})
    rows = _by_rva(result)
    reasons = _reasons(result)
    assert rows[0x1200].evidence.endswith('pair=agree size=0x40/0x48')
    assert rows[0x2400].evidence.endswith('size=0x100/0x110')
    assert reasons[(port.OG_NAMES, None, 0x2100)] == (
        'OG and VR function sizes differ by more than 25%')
    # 0x1C00's OG address is not a .pdata start in the OG exe.
    assert reasons[(port.DB, BASE + 0x1B00, 0x1B00)] == (
        'OG address is not a .pdata function start')


# -- PE views ----------------------------------------------------------------

def _manifest(exception=None):
    def section(name, rva, offset, executable):
        return {'name': name, 'rva': rva, 'virtual_size': 0x1000,
                'raw_size': 0x1000, 'raw_offset': offset,
                'executable': executable}
    manifest = {'image_base': BASE, 'image_size': 0x4000, 'sha256': SHA,
                'sections': [section('.text', 0x1000, 0x400, True),
                             section('.rdata', 0x2000, 0x1400, False),
                             section('.data', 0x3000, 0x2400, False)],
                'data_directories': []}
    if exception:
        manifest['data_directories'].append(
            {'name': 'exception', 'rva': exception[0], 'size': exception[1]})
    return manifest


def _put(blob, manifest, rva, fmt, *values):
    struct.pack_into(fmt, blob, port.rva_to_offset(manifest, rva, 1), *values)


def test_image_view_proves_vtables_and_type_descriptors():
    manifest = _manifest()
    blob = bytearray(0x3400)
    _put(blob, manifest, 0x3000, '<QQ', BASE + 0x2100, 0)       # TypeDescriptor
    _put(blob, manifest, 0x3010, '13s', b'.?AVBSFile@@\0')
    _put(blob, manifest, 0x2200, '<IIIIII', 1, 0, 0, 0x3000, 0, 0x2200)  # COL
    _put(blob, manifest, 0x2300, '<QQ', BASE + 0x2200, BASE + 0x1010)    # vtable
    image = port.ImageView(manifest, blob, set())
    assert image.type_descriptor_name(0x3000) == '.?AVBSFile@@'
    assert image.vtable_type_name(0x2308) == '.?AVBSFile@@'
    assert image.type_descriptor_name(0x2308) is None
    assert image.vtable_type_name(0x3000) is None
    assert port.data_label_name('BSFile_0', 0x2308, image) == (
        'VTABLE_BSFile', 'vtable')
    assert port.data_label_name('BSFile', 0x3000, image) == (
        'RTTI_BSFile', 'typedesc')
    assert port.data_label_name('NiObject', 0x3000, image)[0] is None
    _put(blob, manifest, 0x2214, '<I', 0x2210)                  # broken pSelf
    assert image.vtable_type_name(0x2308) is None


def test_pdata_sizes_include_chained_fragments():
    manifest = _manifest(exception=(0x2800, 36))
    blob = bytearray(0x3400)
    _put(blob, manifest, 0x2800, '<9I',
         0x1000, 0x1040, 0x2900,     # primary
         0x1040, 0x1060, 0x2910,     # chained to 0x1000
         0x1100, 0x1180, 0x2920)
    _put(blob, manifest, 0x2900, '<4B', 0x01, 0, 0, 0)
    _put(blob, manifest, 0x2910, '<4B3I', 0x21, 0, 0, 0, 0x1000, 0x1040, 0x2900)
    _put(blob, manifest, 0x2920, '<4B', 0x01, 0, 0, 0)
    sizes = port.pdata_function_sizes(manifest, blob, {0x1000, 0x1100})
    assert sizes == {0x1000: 0x60, 0x1100: 0x80}


# -- output and audit --------------------------------------------------------

def test_name_table_contract(tmp_path):
    path = tmp_path / 'f4vr_port.csv'
    rows = [port.TableRow(0x2400, 'B<C,D>::Run', 'func', 'og-names pair og=0x1',
                          port.OG_NAMES, 0x2000, None),
            port.TableRow(0xABC123, 'Actor::Update', 'func',
                          'db status=4 og=0x140ABC000', port.DB, 0xABC000, 1)]
    port.write_name_table(str(path), rows, SHA, 'c' * 40)
    data = path.read_bytes()
    assert b'\r' not in data
    assert data.decode('utf-8').splitlines() == [
        '# bgs-name-table v1',
        '# exe_sha256=' + SHA,
        '# source=f4vr_port',
        '# generator=scripts/f4vr_names/port_og_names_to_vr.py '
        'alandtse/fallout_vr_address_library@' + 'c' * 40,
        'rva,name,kind,evidence',
        '0x00002400,"B<C,D>::Run",func,og-names pair og=0x1',
        '0x00ABC123,Actor::Update,func,db status=4 og=0x140ABC000',
    ]


def test_audit_classifies_against_importer_symbols():
    rows = [port.TableRow(0x10, 'A::Run', 'func', 'db status=4 id=1 og=0x1',
                          port.DB, 0x1, 1),
            port.TableRow(0x20, 'B::B', 'func', 'db status=4 id=2 og=0x2',
                          port.DB, 0x2, 2),
            port.TableRow(0x30, 'C::Go', 'func', 'db status=3 id=3 og=0x3',
                          port.DB, 0x3, 3),
            port.TableRow(0x40, 'D::X', 'func', 'db status=3 id=4 og=0x4',
                          port.DB, 0x4, 4)]
    symbols = [
        {'n': 'RE::A::Run', 'id': 2231825, 'og_id': 1, 'og': 0x1, 'v': 0x10,
         'target_sha256': {'v': SHA}},
        {'n': 'B::ctor', 'id': 2, 'og': 0x2, 'v': 0x20},
        {'n': 'Z::Other', 'id': 9, 'og': 0x3, 'v': 0x31},
        {'n': 'D::X', 'id': 4, 'v': 0x40, 'target_sha256': {'v': 'ff' * 32}},
    ]
    audit = port.audit_against_importer(rows, symbols, SHA)
    s4 = audit['counts']['db status=4 func']
    assert s4['agree'] == 1
    assert s4['same scope, different leaf'] == 1
    assert s4['legacy id agrees'] == 2
    s3 = audit['counts']['db status=3 func']
    assert s3['no importer symbol'] == 2
    assert s3['importer maps the OG address elsewhere'] == 1
    assert audit['skipped_other_exe'] == 1
    assert port.audit_verdict('X::Y', ['x::y']) == 'agree ignoring case'
    assert port.audit_verdict('A<T>::Y', ['A::Y']) == 'same leaf, different scope'
    assert port.audit_verdict('P::Q', ['R::S']) == 'conflict'


def test_load_importer_symbols_reads_without_executing(tmp_path):
    path = tmp_path / 'CommonLibImport_X.py'
    path.write_text("raise SystemExit('must not run')\n"
                    "SYMBOLS = _json_sym.loads(%r)\n"
                    "FALLBACK_SYMBOLS = _json.loads(%r)\n" % (
                        json.dumps([{'n': 'A', 'v': 1}]),
                        json.dumps([{'n': 'B', 'v': 2}])), encoding='utf-8')
    assert [symbol['n'] for symbol in port.load_importer_symbols(str(path))] == [
        'A', 'B']


# -- CLI ---------------------------------------------------------------------

def _cli_inputs(tmp_path):
    database = tmp_path / 'fo4_database.csv'
    database.write_text('id,fo4,vr,status,name\n'
                        '225,0x140001100,0x140001200,4,"A::Run(B&,C)"\n',
                        encoding='utf-8')
    return str(database), _pairs(tmp_path, [(0x1100, 0x1200)])


def test_main_writes_the_table_and_reports(tmp_path, monkeypatch):
    database, pairs = _cli_inputs(tmp_path)
    monkeypatch.setattr(port.ImageView, 'open', classmethod(
        lambda cls, path: FakeImage(starts={0x1200})))
    out, reports = tmp_path / 'name_tables', tmp_path / 'reports'
    code = port.main(['--database', database, '--pairs', pairs,
                      '--source-commit', 'a' * 40, '--vr-exe', 'vr.exe',
                      '--og-names-from-db', '--og-addrlib', '',
                      '--vr-addrlib', '', '--importer', '',
                      '--out-root', str(out), '--report-dir', str(reports)])
    assert code == 0
    table = (out / SHA[:12] / 'f4vr_port.csv').read_text(encoding='utf-8')
    assert table.splitlines()[-1] == (
        '0x00001200,A::Run,func,og-names pair+db status=4 id=225 og=0x140001100')
    summary = json.loads((reports / 'f4vr_port.summary.json').read_text(
        encoding='utf-8'))
    assert summary['emitted_total'] == 1
    assert summary['og_names']['mode'] == 'database'
    assert (reports / 'og_names_from_db.csv').read_text(
        encoding='utf-8').splitlines() == ['rva,name',
                                            '0x00001100,"A::Run(B&,C)"']


def test_main_refuses_inputs_that_do_not_match_the_pinned_commit(tmp_path):
    database, pairs = _cli_inputs(tmp_path)
    commit = next(iter(port.PINNED_INPUTS))
    assert port.main(['--database', database, '--pairs', pairs,
                      '--source-commit', commit,
                      '--out-root', str(tmp_path / 'o'),
                      '--report-dir', str(tmp_path / 'r')]) == 1
    assert not (tmp_path / 'o').exists()
