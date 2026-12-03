"""Tests for the binary layout check (``layout_binary_check``).

Synthetic PE images: a few hand-assembled x64 functions in ``.text`` plus
MSVC RTTI (TypeDescriptor, CompleteObjectLocator, vtable) in ``.rdata``.
"""

import csv
import json
import os
import struct
import sys

import pytest

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _CORE_DIR)

import layout_binary_check as L  # noqa: E402

BASE = 0x140000000
TEXT = 0x1000
RDATA = 0x8000

ALLOC = TEXT + 0x1800          # engine allocator stub
DELETE = TEXT + 0x1880         # sized operator delete stub
DTOR = TEXT + 0x1900           # a destructor body stub
MEMORY_MANAGER = RDATA + 0xF00


class Code:
    """Emit a handful of x64 encodings with resolved rel32/rel8 targets."""

    def __init__(self, rva):
        self.rva = rva
        self.buf = bytearray()
        self.labels = {}
        self.patches = []

    def at(self):
        return self.rva + len(self.buf)

    def emit(self, hex_bytes):
        self.buf += bytes.fromhex(hex_bytes.replace(' ', ''))
        return self

    def call(self, target):
        self.buf += b'\xE8' + struct.pack('<i', target - (self.at() + 5))
        return self

    def lea_rip(self, prefix, target):
        """``prefix`` is the 3-byte ``lea reg, [rip+disp32]`` opcode."""
        self.buf += bytes.fromhex(prefix) + struct.pack('<i', target - (self.at() + 7))
        return self

    def je(self, label):
        self.patches.append((len(self.buf) + 1, label))
        self.buf += b'\x74\x00'
        return self

    def label(self, name):
        self.labels[name] = len(self.buf)
        return self

    def build(self):
        for position, name in self.patches:
            self.buf[position] = (self.labels[name] - (position + 1)) & 0xFF
        return self.rva, bytes(self.buf)


LEA_RAX = '488D05'
LEA_RCX = '488D0D'


def deleting_dtor(rva, size):
    return (Code(rva)
            .emit('48895C2408 57 4883EC20')        # mov [rsp+8],rbx; push rdi; sub rsp,20
            .emit('8BDA 488BF9')                   # mov ebx,edx; mov rdi,rcx
            .call(DTOR)
            .emit('F6C301').je('skip')             # test bl,1
            .emit('BA' + struct.pack('<I', size).hex())   # mov edx,size
            .emit('488BCF').call(DELETE)           # mov rcx,rdi
            .label('skip')
            .emit('488BC7 488B5C2430 4883C420 5F C3')
            .build())


def ctor(rva, vtable, base_ctor=None, this='rbx'):
    """``this`` in rbx or rbp; optional out-of-line base constructor."""
    code = Code(rva)
    if this == 'rbp':
        code.emit('55 488BE9')                     # push rbp; mov rbp,rcx
    else:
        code.emit('53 488BD9')                     # push rbx; mov rbx,rcx
    code.emit('4883EC20')
    if base_ctor is not None:
        code.call(base_ctor)                       # rcx is still this
    code.lea_rip(LEA_RAX, vtable)
    code.emit('48894500' if this == 'rbp' else '488903')    # mov [this],rax
    code.emit('488BC5' if this == 'rbp' else '488BC3')      # mov rax,this
    code.emit('4883C420').emit('5D' if this == 'rbp' else '5B').emit('C3')
    return code.build()


def allocation(rva, size, constructor=None, after=None, spill=False):
    """``obj = Allocate(mm, size, 0, false)`` then ``constructor(obj)`` and
    ``after`` (code appended while ``rbx`` holds the object)."""
    code = (Code(rva)
            .emit('53 4883EC40')                   # push rbx; sub rsp,40
            .emit('4533C9 4533C0')                 # xor r9d,r9d; xor r8d,r8d
            .emit('418D51' + struct.pack('<B', size).hex())   # lea edx,[r9+size]
            .lea_rip(LEA_RCX, MEMORY_MANAGER)
            .call(ALLOC)
            .emit('488BD8 4885C0').je('null'))     # mov rbx,rax; test rax,rax
    if spill:
        code.emit('4889442430')                    # mov [rsp+30],rax
        code.emit('33C0 33C9')                     # clobber rax, rcx
        code.emit('488B4C2430')                    # mov rcx,[rsp+30]
    else:
        code.emit('488BC8')                        # mov rcx,rax
    if constructor is not None:
        code.call(constructor)
    if after:
        after(code)
    return code.label('null').emit('4883C440 5B C3').build()


def store_vtable_into(register_store_hex, vtable):
    def emit(code):
        code.lea_rip(LEA_RAX, vtable).emit(register_store_hex)
    return emit


def make_image(functions, classes, sha='ab' * 32):
    """``functions``: [(rva, bytes)]; ``classes``: [(decorated, slots)]."""
    text = bytearray(b'\xCC' * 0x2000)
    for rva, data in functions:
        text[rva - TEXT:rva - TEXT + len(data)] = data
    for stub in (ALLOC, DELETE, DTOR):
        text[stub - TEXT] = 0xC3
    rdata = bytearray(0x1000)
    vtables = {}
    for index, (decorated, slots) in enumerate(classes):
        descriptor = RDATA + 0x10 + index * 0x40
        rdata[descriptor - RDATA + 16:descriptor - RDATA + 16 + len(decorated)] = \
            decorated.encode('latin-1')
        locator = RDATA + 0x400 + index * 0x20
        struct.pack_into('<6I', rdata, locator - RDATA, 1, 0, 0, descriptor,
                         descriptor, locator)
        vtable = RDATA + 0x808 + index * 0x40
        struct.pack_into('<Q', rdata, vtable - 8 - RDATA, BASE + locator)
        for slot, target in enumerate(slots):
            struct.pack_into('<Q', rdata, vtable + slot * 8 - RDATA, BASE + target)
        vtables[decorated] = vtable
    ranges = [(rva, rva + len(data)) for rva, data in functions]
    ranges += [(stub, stub + 1) for stub in (ALLOC, DELETE, DTOR)]
    image = L.CodeImage(BASE, 0x10000, [(TEXT, bytes(text)), (RDATA, bytes(rdata))],
                        [(TEXT, TEXT + len(text))], ranges, sha)
    return image, vtables


def vtable_rva(index):
    return RDATA + 0x808 + index * 0x40


NOT_A_DTOR = (TEXT + 0x1A00, bytes.fromhex('B801000000C3'))   # mov eax,1; ret


# ----------------------------------------------------------------- RTTI


def test_rtti_scan_finds_every_vtable_and_its_class():
    image, vtables = make_image([NOT_A_DTOR], [('.?AVFoo@@', [NOT_A_DTOR[0]]),
                                               ('.?AVBar@NS@@', [NOT_A_DTOR[0]])])
    found = L.scan_rtti_vtables(image)
    assert {v.decorated: rva for rva, v in found.items()} == vtables
    assert all(v.subobject_offset == 0 for v in found.values())


def _record(name, size=0x10, has_vtable=True, kind='class', dtor_slot=None):
    return L.GeneratedRecord(name, size, has_vtable, kind, dtor_slot)


def _vt(rva, decorated, offset=0):
    return L.RttiVtable(rva, decorated, offset)


def test_records_map_to_rtti_names_without_the_re_namespace():
    vtables = {0x100: _vt(0x100, '.?AVFoo@@'), 0x200: _vt(0x200, '.?AVB@A@@'),
               0x300: _vt(0x300, '.?AVFoo@@', 8),                 # secondary
               0x400: _vt(0x400, '.?AV?$BSTEventSink@VMenuEvent@@@@'),
               0x500: _vt(0x500, '.?AVexception@std@@')}
    records = [_record('RE::Foo'), _record('RE::A::B'), _record('RE::Missing'),
               _record('RE::BSTEventSink<RE::MenuEvent>'),
               _record('std::exception')]
    mapping = L.map_records_to_vtables(records, vtables)
    assert {name: vt.rva for name, vt in mapping.items()} == {
        'RE::Foo': 0x100, 'RE::A::B': 0x200,
        'RE::BSTEventSink<RE::MenuEvent>': 0x400, 'std::exception': 0x500}


def test_ambiguous_names_map_to_nothing():
    vtables = {0x100: _vt(0x100, '.?AVFoo@@'),
               0x400: _vt(0x400, '.?AV?$Sink@VEvent@@@@'),
               0x500: _vt(0x500, '.?AV?$Sink@PEAVEvent@@@@')}
    # Two records spell the same game class; ``X<T>`` never pairs with ``X<T*>``.
    records = [_record('RE::Foo'), _record('Foo'), _record('RE::Sink<RE::Event>'),
               _record('RE::Sink<RE::Event *>')]
    mapping = L.map_records_to_vtables(records, vtables)
    assert 'RE::Foo' not in mapping and 'Foo' not in mapping
    assert mapping['RE::Sink<RE::Event>'].rva == 0x400
    assert mapping['RE::Sink<RE::Event *>'].rva == 0x500


# ------------------------------------------------------ deleting destructors


def test_deleting_destructor_states_the_exact_size():
    foo_dd = deleting_dtor(TEXT + 0x100, 0x48)
    bar_dd = deleting_dtor(TEXT + 0x200, 0x30)
    image, vtables = make_image([foo_dd, bar_dd, NOT_A_DTOR], [
        ('.?AVFoo@@', [foo_dd[0]]), ('.?AVBar@@', [bar_dd[0]]),
        ('.?AVBaz@@', [NOT_A_DTOR[0]])])
    found = L.scan_rtti_vtables(image)
    evidence = L.deleting_dtor_evidence(
        image, found, {rva: None for rva in vtables.values()}, {})
    assert evidence == {
        vtables['.?AVFoo@@']: [L.Evidence(L.DELETING_DTOR, 0x48, foo_dd[0])],
        vtables['.?AVBar@@']: [L.Evidence(L.DELETING_DTOR, 0x30, bar_dd[0])]}


def test_a_deallocator_seen_in_one_destructor_only_is_not_trusted():
    foo_dd = deleting_dtor(TEXT + 0x100, 0x48)
    image, vtables = make_image([foo_dd], [('.?AVFoo@@', [foo_dd[0]])])
    found = L.scan_rtti_vtables(image)
    assert L.deleting_dtor_evidence(image, found, {vtables['.?AVFoo@@']: None}, {}) == {}


def test_header_destructor_slot_is_tried_besides_slot_zero():
    foo_dd = deleting_dtor(TEXT + 0x100, 0x48)
    bar_dd = deleting_dtor(TEXT + 0x200, 0x30)
    image, vtables = make_image([foo_dd, bar_dd, NOT_A_DTOR], [
        ('.?AVFoo@@', [NOT_A_DTOR[0], foo_dd[0]]), ('.?AVBar@@', [bar_dd[0]])])
    found = L.scan_rtti_vtables(image)
    slots = {vtables['.?AVFoo@@']: 1, vtables['.?AVBar@@']: None}
    evidence = L.deleting_dtor_evidence(image, found, slots, {})
    assert evidence[vtables['.?AVFoo@@']][0].size == 0x48


# ------------------------------------------------------ allocation evidence


def _allocation_evidence(functions, classes):
    image, vtables = make_image(functions, classes)
    found = L.scan_rtti_vtables(image)
    cache = {}
    ctors = L.CtorAnalyzer(image, found, cache)
    evidence = L.allocation_evidence(image, found, {ALLOC: 'rdx'}, ctors, cache)
    return {name: evidence.get(rva, []) for name, rva in vtables.items()}


BASE_CLASS, DERIVED = '.?AVBase@@', '.?AVDerived@@'
CLASSES = [(BASE_CLASS, [NOT_A_DTOR[0]]), (DERIVED, [NOT_A_DTOR[0]])]


def test_allocation_is_credited_to_the_constructed_class():
    base_ctor = ctor(TEXT + 0x300, vtable_rva(0))
    site = allocation(TEXT + 0x400, 0x40, constructor=base_ctor[0])
    evidence = _allocation_evidence([base_ctor, site, NOT_A_DTOR], CLASSES)
    assert [(e.kind, e.size) for e in evidence[BASE_CLASS]] == [(L.ALLOC_CTOR, 0x40)]
    assert evidence[BASE_CLASS][0].rva == site[0] + site[1].index(b'\xE8')
    assert evidence[DERIVED] == []


def test_a_derived_vtable_stored_after_the_base_constructor_wins():
    base_ctor = ctor(TEXT + 0x300, vtable_rva(0))
    site = allocation(TEXT + 0x400, 0x58, constructor=base_ctor[0],
                      after=store_vtable_into('488903', vtable_rva(1)))  # mov [rbx],rax
    evidence = _allocation_evidence([base_ctor, site, NOT_A_DTOR], CLASSES)
    assert evidence[BASE_CLASS] == []
    assert [e.size for e in evidence[DERIVED]] == [0x58]


def test_a_derived_constructor_with_this_in_rbp_is_followed():
    base_ctor = ctor(TEXT + 0x300, vtable_rva(0))
    derived_ctor = ctor(TEXT + 0x380, vtable_rva(1), base_ctor=base_ctor[0], this='rbp')
    site = allocation(TEXT + 0x400, 0x58, constructor=derived_ctor[0])
    evidence = _allocation_evidence([base_ctor, derived_ctor, site, NOT_A_DTOR], CLASSES)
    assert evidence[BASE_CLASS] == []
    assert [e.size for e in evidence[DERIVED]] == [0x58]


def test_a_vtable_stored_through_an_untracked_pointer_drops_the_site():
    base_ctor = ctor(TEXT + 0x300, vtable_rva(0))

    def lost(code):
        code.emit('488B0F')                        # mov rcx,[rdi]: untracked
        code.lea_rip(LEA_RAX, vtable_rva(1)).emit('488901')    # mov [rcx],rax
    site = allocation(TEXT + 0x400, 0x58, constructor=base_ctor[0], after=lost)
    evidence = _allocation_evidence([base_ctor, site, NOT_A_DTOR], CLASSES)
    assert evidence[BASE_CLASS] == [] and evidence[DERIVED] == []


def test_the_object_survives_a_stack_spill():
    base_ctor = ctor(TEXT + 0x300, vtable_rva(0))
    site = allocation(TEXT + 0x400, 0x40, constructor=base_ctor[0], spill=True)
    evidence = _allocation_evidence([base_ctor, site, NOT_A_DTOR], CLASSES)
    assert [e.size for e in evidence[BASE_CLASS]] == [0x40]


def test_allocation_wrapper_forwards_its_argument_as_the_size():
    wrapper = (Code(TEXT + 0x600)
               .emit('488BD1')                     # mov rdx,rcx
               .lea_rip(LEA_RCX, MEMORY_MANAGER)
               .emit('4533C0 4533C9')
               .emit('E9' + struct.pack('<i', ALLOC - (TEXT + 0x600 + 3 + 7 + 6 + 5)).hex())
               .build())
    base_ctor = ctor(TEXT + 0x300, vtable_rva(0))
    site = (Code(TEXT + 0x400)
            .emit('53 4883EC20')
            .emit('B9' + struct.pack('<I', 0x48).hex())       # mov ecx,0x48
            .call(wrapper[0])
            .emit('488BD8 488BC8').call(base_ctor[0])
            .emit('4883C420 5B C3').build())
    image, vtables = make_image([wrapper, base_ctor, site, NOT_A_DTOR], CLASSES)
    cache = {}
    tail_sites = L._tail_jump_sites(image, ALLOC)
    assert L.find_allocator_wrappers(image, ALLOC, [], tail_sites, cache) == {
        wrapper[0]: 'rcx'}
    found = L.scan_rtti_vtables(image)
    evidence = L.allocation_evidence(image, found, {ALLOC: 'rdx', wrapper[0]: 'rcx'},
                                     L.CtorAnalyzer(image, found, cache), cache)
    assert [e.size for e in evidence[vtables[BASE_CLASS]]] == [0x48]


# ------------------------------------------------------------------ verdicts


def _ev(kind, size, rva=0x10):
    return L.Evidence(kind, size, rva)


@pytest.mark.parametrize('generated, evidence, verdict, size', [
    (0x48, [], L.UNVERIFIED, None),
    (0x48, [_ev(L.DELETING_DTOR, 0x48)], L.VERIFIED, 0x48),
    (0x40, [_ev(L.DELETING_DTOR, 0x48)], L.MISMATCH, 0x48),
    # an embedding object is larger: consistent with the destructor
    (0x48, [_ev(L.DELETING_DTOR, 0x48), _ev(L.ALLOC_CTOR, 0x58)], L.VERIFIED, 0x48),
    # no real object is smaller than the class
    (0x48, [_ev(L.DELETING_DTOR, 0x48), _ev(L.ALLOC_CTOR, 0x40)], L.UNVERIFIED, None),
    (0x48, [_ev(L.DELETING_DTOR, 0x48), _ev(L.DELETING_DTOR, 0x50)], L.UNVERIFIED, None),
    (0x48, [_ev(L.ALLOC_CTOR, 0x48), _ev(L.ALLOC_CTOR, 0x48, 0x20)], L.VERIFIED, 0x48),
    (0x48, [_ev(L.ALLOC_CTOR, 0x40)], L.MISMATCH, 0x40),
    (0x48, [_ev(L.ALLOC_CTOR, 0x58)], L.UNVERIFIED, None),   # upper bound only
    (0x48, [_ev(L.ALLOC_CTOR, 0x48), _ev(L.ALLOC_CTOR, 0x58)], L.UNVERIFIED, None),
    (0, [_ev(L.DELETING_DTOR, 0x48)], L.UNVERIFIED, None),
])
def test_judge(generated, evidence, verdict, size):
    got_verdict, got_size, _deciding, _note = L.judge(generated, evidence)
    assert (got_verdict, got_size) == (verdict, size)


# ------------------------------------------------------- end to end / files


def _end_to_end_image():
    foo_dd = deleting_dtor(TEXT + 0x100, 0x48)
    bar_dd = deleting_dtor(TEXT + 0x200, 0x30)
    base_ctor = ctor(TEXT + 0x300, vtable_rva(2))
    site = allocation(TEXT + 0x400, 0x20, constructor=base_ctor[0])
    return make_image([foo_dd, bar_dd, base_ctor, site, NOT_A_DTOR], [
        ('.?AVFoo@@', [foo_dd[0]]), ('.?AVBar@@', [bar_dd[0]]),
        ('.?AVBaz@@', [NOT_A_DTOR[0]]), ('.?AVQux@@', [NOT_A_DTOR[0]])])


def test_check_image_reports_one_row_per_mapped_class(tmp_path):
    image, vtables = _end_to_end_image()
    records = [_record('RE::Foo', 0x48), _record('RE::Bar', 0x38),
               _record('RE::Baz', 0x20), _record('RE::Qux', 0x10),
               _record('RE::Unseen', 0x10)]
    result = L.check_image(image, records, ALLOC)
    rows = result.by_class()
    assert set(rows) == {'RE::Foo', 'RE::Bar', 'RE::Baz', 'RE::Qux'}
    assert rows['RE::Foo'].verdict == L.VERIFIED
    assert (rows['RE::Bar'].verdict, rows['RE::Bar'].binary_size) == (L.MISMATCH, 0x30)
    assert rows['RE::Bar'].evidence_rva == TEXT + 0x200
    assert (rows['RE::Baz'].verdict, rows['RE::Baz'].evidence_kind) == (
        L.VERIFIED, L.ALLOC_CTOR)
    assert rows['RE::Qux'].verdict == L.UNVERIFIED
    assert result.counts() == {L.VERIFIED: 2, L.MISMATCH: 1, L.UNVERIFIED: 1}
    assert result.unmapped_polymorphic == 1

    report = tmp_path / 'out' / 'CommonLibImport_X.csv'
    L.write_report(str(report), result)
    with open(report, encoding='utf-8', newline='') as handle:
        table = list(csv.DictReader(handle))
    assert list(table[0]) == ['class', 'generated_size', 'binary_size', 'verdict',
                              'evidence_kind', 'evidence_rva', 'evidence_count',
                              'vtable_rva', 'rtti_name', 'note']
    bar = next(row for row in table if row['class'] == 'RE::Bar')
    assert (bar['generated_size'], bar['binary_size'], bar['evidence_rva']) == (
        '0x38', '0x30', '0x1200')

    descriptions = L.struct_descriptions(result)
    assert set(descriptions) == {'RE::Foo', 'RE::Bar', 'RE::Baz'}
    assert descriptions['RE::Foo'].startswith(
        'BGS layout check: VERIFIED size 0x48 against ' + 'ab' * 6)
    assert descriptions['RE::Bar'].startswith(
        'BGS layout check: MISMATCH: game uses 0x30, header gives 0x38')
    assert all('\n' not in text for text in descriptions.values())


def test_read_importer_parses_without_executing(tmp_path):
    import ghidra_import_gen as gen
    from test_import_gen_fixes import _manifest, _struct
    structs = {s['full_name']: s for s in [
        _struct('RE::Foo', '/T/RE', [('x', 'u32', 8, 4)], size=0x10, has_vtable=True),
        _struct('RE::Plain', '/T/RE', [('y', 'u64', 0, 8)], size=8)]}
    vtables = {'Foo_vtbl': {'name': 'Foo_vtbl', 'class_full_name': 'RE::Foo',
                            'size': 0x18, 'category': '/T/RE',
                            'slots': [(0, 'Run', None, None), (8, '~Foo', None, None)]}}
    output = tmp_path / 'CommonLibImport_SE.py'
    gen.generate_script({}, structs, vtables, str(output), 'se', '[]', '[]',
                        project_name='T', target_manifest=_manifest())
    version, records = L.read_importer(str(output))
    assert version == 'se'
    by_name = {r.full_name: r for r in records}
    assert by_name['RE::Foo'] == L.GeneratedRecord('RE::Foo', 0x10, True, 'struct', 1)
    assert by_name['RE::Plain'].has_vtable is False


def test_records_from_generator_structs_skip_namespaces():
    structs = {'RE::Foo': {'full_name': 'RE::Foo', 'size': 0x10, 'has_vtable': True,
                           'record_kind': 'class'},
               'RE': {'full_name': 'RE', 'size': 0, 'record_kind': 'namespace'}}
    vtables = {'v': {'class_full_name': 'RE::Foo', 'slots': [(0, '~Foo', None, None)]}}
    assert L.records_from_structs(structs, vtables) == [
        L.GeneratedRecord('RE::Foo', 0x10, True, 'class', 0)]


def test_staged_executable_prefers_the_unpacked_artifact(tmp_path):
    runtime = L.runtime_for('CommonLibImport_AE_1_7_104')
    directory = tmp_path / 'exes' / 'skyrim' / '17104'
    directory.mkdir(parents=True)
    (directory / 'SkyrimSE.exe').write_bytes(b'MZ')
    assert L.staged_executable(runtime, str(tmp_path)) == str(directory / 'SkyrimSE.exe')
    (directory / 'SkyrimSE.exe.unpacked.exe').write_bytes(b'MZ')
    (directory / 'SkyrimSE.exe.unpacked.exe.identity.json').write_text('{}')
    assert L.staged_executable(runtime, str(tmp_path)) == str(
        directory / 'SkyrimSE.exe.unpacked.exe')


def test_skyrim_runtimes_keep_se_and_ae_id_spaces_apart():
    by_importer = {r.importer: r for r in L.RUNTIMES}
    for name in ('CommonLibImport_SE', 'CommonLibImport_VR', 'CommonLibImport_CLVR_VR'):
        assert (by_importer[name].id_space, by_importer[name].allocator_id) == (
            'skyrim_se', 66859)
    for name in ('CommonLibImport_AE', 'CommonLibImport_AE_1_6_640',
                 'CommonLibImport_AE_1_7_104'):
        assert (by_importer[name].id_space, by_importer[name].allocator_id) == (
            'skyrim_ae', 68115)
    assert L.runtime_for_version('svr').exe_dir == ('skyrim', 'vr')


def test_main_writes_reports_and_a_summary(tmp_path, monkeypatch):
    image, _vtables = _end_to_end_image()
    monkeypatch.setattr(L.CodeImage, 'from_file', classmethod(lambda cls, path: image))
    monkeypatch.setattr(L, 'allocator_rva', lambda runtime, repo_dir=None: ALLOC)
    monkeypatch.setattr(L, 'staged_executable',
                        lambda runtime, repo_dir=None: str(tmp_path / 'game.exe'))
    import ghidra_import_gen as gen
    from test_import_gen_fixes import _manifest, _struct
    structs = {s['full_name']: s for s in [
        _struct('RE::Foo', '/T/RE', size=0x48, has_vtable=True),
        _struct('RE::Bar', '/T/RE', size=0x38, has_vtable=True)]}
    importer = tmp_path / 'CommonLibImport_SE.py'
    gen.generate_script({}, structs, {}, str(importer), 'se', '[]', '[]',
                        project_name='T', target_manifest=_manifest())
    out = tmp_path / 'reports'
    assert L.main([str(importer), '--report-dir', str(out)]) == 0
    summary = json.loads((out / 'summary.json').read_text(encoding='utf-8'))
    assert summary['CommonLibImport_SE'][L.VERIFIED] == 1
    assert summary['CommonLibImport_SE'][L.MISMATCH] == 1
    assert (out / 'CommonLibImport_SE.csv').is_file()
