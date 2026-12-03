"""Tests for the binary-evidenced ctor/dtor name source (``binary_roles``).

Synthetic PE images: hand-assembled x64 functions in ``.text`` (the encoders
of ``test_layout_binary_check``) plus MSVC RTTI with class hierarchies
(TypeDescriptor, CompleteObjectLocator, ClassHierarchyDescriptor,
BaseClassDescriptors, vtable) in ``.rdata``.
"""

import csv
import json
import os
import struct
import sys

import pytest

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _CORE_DIR)

import binary_roles as B  # noqa: E402
import layout_binary_check as L  # noqa: E402
import test_layout_binary_check as T  # noqa: E402
from vtable_label_check import UnsupportedName  # noqa: E402

BASE, TEXT, RDATA = T.BASE, T.TEXT, T.RDATA
SHA = 'ab' * 32
NOT = T.NOT_A_DTOR[0]
ALLOC2 = TEXT + 0x1980          # an allocator the address library does not name
STUBS = (T.ALLOC, T.DELETE, T.DTOR, ALLOC2)


def vt(index):
    """The vtable RVA ``build`` gives the class at ``index``."""
    return RDATA + 0x1008 + index * 0x80


def at(slot):
    """Code address of function slot ``slot`` (0x80 bytes each)."""
    return TEXT + 0x100 + slot * 0x80


def build(functions, classes, sha=SHA):
    """``functions``: [(rva, bytes)]; ``classes``: [(decorated, slots,
    bases)] where ``bases`` are decorated names of other listed classes."""
    text = bytearray(b'\xCC' * 0x2000)
    for rva, data in list(functions) + [T.NOT_A_DTOR]:
        assert len(data) <= 0x80 or rva == T.NOT_A_DTOR[0]
        text[rva - TEXT:rva - TEXT + len(data)] = data
    for stub in STUBS:
        text[stub - TEXT] = 0xC3
    rdata = bytearray(0x2000)
    descriptors, bcds = {}, {}
    for index, (decorated, _slots, _bases) in enumerate(classes):
        descriptor = RDATA + 0x10 + index * 0x80
        rdata[descriptor - RDATA + 16:descriptor - RDATA + 16 + len(decorated)] = \
            decorated.encode('latin-1')
        descriptors[decorated] = descriptor
        bcds[decorated] = RDATA + 0xE00 + index * 0x20
        struct.pack_into('<I', rdata, bcds[decorated] - RDATA, descriptor)
    for index, (decorated, slots, bases) in enumerate(classes):
        array = RDATA + 0xC00 + index * 0x20
        entries = [decorated] + list(bases)
        for position, name in enumerate(entries):
            struct.pack_into('<I', rdata, array - RDATA + 4 * position, bcds[name])
        hierarchy = RDATA + 0xB00 + index * 0x10
        struct.pack_into('<4I', rdata, hierarchy - RDATA, 0, 0, len(entries), array)
        locator = RDATA + 0x900 + index * 0x20
        struct.pack_into('<6I', rdata, locator - RDATA, 1, 0, 0, descriptors[decorated],
                         hierarchy, locator)
        struct.pack_into('<Q', rdata, vt(index) - 8 - RDATA, BASE + locator)
        for slot, target in enumerate(slots):
            struct.pack_into('<Q', rdata, vt(index) + slot * 8 - RDATA, BASE + target)
    ranges = [(rva, rva + len(data)) for rva, data in list(functions) + [T.NOT_A_DTOR]]
    ranges += [(stub, stub + 1) for stub in STUBS]
    return L.CodeImage(BASE, 0x10000, [(TEXT, bytes(text)), (RDATA, bytes(rdata))],
                       [(TEXT, TEXT + len(text))], ranges, sha)


def site_of(function):
    """RVA of the allocator call in a ``T.allocation`` function."""
    rva, data = function
    return rva + data.index(b'\xE8')


def roles(image, allocator=T.ALLOC):
    analysis = B.analyze_image(image, allocator)
    return {role.name: role for role in analysis.roles}, analysis


# ----------------------------------------------------------------- names


@pytest.mark.parametrize('decorated, name', [
    ('.?AVActor@@', 'Actor'),
    ('.?AUREFR_LOCK@@', 'REFR_LOCK'),
    ('.?AVB@A@@', 'A::B'),
    ('.?AV?$BSTEventSink@VMenuOpenCloseEvent@@@@', 'BSTEventSink<MenuOpenCloseEvent>'),
    # const is dropped, references/pointers are attached, back-references resolve
    ('.?AV?$NativeFunction1@VTESObjectREFR@@MAEBVBSFixedString@@@BSScript@@',
     'BSScript::NativeFunction1<TESObjectREFR,float,BSFixedString&>'),
    ('.?AV?$NativeFunction1@VTESObjectREFR@@MPEAV1@@BSScript@@',
     'BSScript::NativeFunction1<TESObjectREFR,float,TESObjectREFR*>'),
    ('.?AV?$NiTMap@PEBDPEAVIDLE_ANIM_ROOT@@@@', 'NiTMap<char*,IDLE_ANIM_ROOT*>'),
    # integers: digit form, hex-letter form, negative; Ghidra primitive names
    ('.?AV?$ConcreteFormFactory@VBGSDualCastData@@$0IF@@@',
     'ConcreteFormFactory<BGSDualCastData,133>'),
    ('.?AV?$BSStringT@D$0?0VDynamicMemoryManagementPol@@@@',
     'BSStringT<char,-1,DynamicMemoryManagementPol>'),
    ('.?AV?$BSPointerHandle@VActor@@V?$BSUntypedPointerHandle@$0BE@$05@@@@',
     'BSPointerHandle<Actor,BSUntypedPointerHandle<20,6>>'),
    ('.?AV?$X@I_KG_N@@', 'X<uint,unsigned___int64,ushort,bool>'),
    ('.?AVFoo@?A0x1a2b3c4d@@', "`anonymous_namespace'::Foo"),
    ('.?AV?$Impl@V<lambda_1f2e3d>@@@@', 'Impl<_lambda_1f2e3d_>'),
    ('.?AV?$Holder@$$YPolicy@@@@', 'Holder<Policy>'),
    ('.?AV?$Vec@$$V@@', 'Vec<>'),
])
def test_rtti_names_render_like_the_ghidra_derived_importer_names(decorated, name):
    assert B.render_class_name(decorated) == name
    assert ' ' not in name


@pytest.mark.parametrize('decorated', [
    '.?AV?$Slot@P6AXH@Z@@',                                    # function pointer
    '.?AV?$Typed@VBase@@$1?kName@@3QBUInfo@@B@@',                # address argument
    '.?AVLocal@?1??Run@Script@@SA_NXZ@',                         # local class
    '.?AW4Kind@@',                                               # an enum
    '.?AVFoo@@trailing',
])
def test_constructs_outside_the_safe_subset_are_not_guessed(decorated):
    with pytest.raises(UnsupportedName):
        B.render_class_name(decorated)


def test_two_vtables_that_print_alike_name_neither():
    vtables = {0x100: L.RttiVtable(0x100, '.?AV?$X@PEAVA@@@@', 0),
               0x200: L.RttiVtable(0x200, '.?AV?$X@PEBVA@@@@', 0),     # X<const A*>
               0x300: L.RttiVtable(0x300, '.?AVFoo@@', 0),
               0x400: L.RttiVtable(0x400, '.?AVFoo@@', 8),             # secondary
               0x500: L.RttiVtable(0x500, '.?AV?$S@P6AXXZ@@', 0)}
    names, skipped = B.class_names(vtables)
    assert names == {0x300: 'Foo'}
    assert skipped == {'class name on several primary vtables': 2,
                       'class name not renderable': 1}


# ------------------------------------------------------ deleting destructors


FOO, BAR, BAZ = '.?AVFoo@@', '.?AVBar@NS@@', '.?AVBaz@@'


def test_slot_zero_deleting_destructors_are_named_dtor():
    foo_dd = T.deleting_dtor(at(0), 0x48)
    bar_dd = T.deleting_dtor(at(1), 0x30)
    image = build([foo_dd, bar_dd], [(FOO, [foo_dd[0], NOT], []), (BAR, [bar_dd[0]], []),
                                     (BAZ, [NOT], [])])
    named, analysis = roles(image, None)
    assert set(named) == {'Foo::dtor', 'NS::Bar::dtor'}
    assert named['Foo::dtor'].rva == foo_dd[0]
    assert named['Foo::dtor'].evidence == 'deleting_dtor vtbl=0x{:X} size=0x48'.format(vt(0))
    assert analysis.skipped['dtor: slot 0 is not a deleting destructor'] == 1
    assert analysis.skipped['no allocator: constructors not searched'] == 1


def test_a_deleting_destructor_shared_by_two_vtables_names_neither():
    shared = T.deleting_dtor(at(0), 0x48)
    baz_dd = T.deleting_dtor(at(1), 0x30)
    image = build([shared, baz_dd], [(FOO, [shared[0]], []), (BAR, [shared[0]], []),
                                     (BAZ, [baz_dd[0]], [])])
    named, analysis = roles(image, None)
    assert set(named) == {'Baz::dtor'}
    assert analysis.skipped['dtor: slot 0 function also in another vtable'] == 2


def test_a_deleting_destructor_found_in_another_slot_is_not_named():
    foo_dd = T.deleting_dtor(at(0), 0x48)
    bar_dd = T.deleting_dtor(at(1), 0x30)
    image = build([foo_dd, bar_dd], [(FOO, [foo_dd[0]], []),
                                     (BAR, [bar_dd[0], NOT, foo_dd[0]], [])])
    named, _analysis = roles(image, None)
    assert set(named) == {'NS::Bar::dtor'}


def unsized_dtor(rva):
    """``~C(this); if (flags & 1) Deallocate(&heap, this, false)``."""
    return (T.Code(rva)
            .emit('48895C2408 57 4883EC20 8BDA 488BF9')     # save flags / this
            .call(T.DTOR)
            .emit('F6C301').je('skip')                      # test bl,1
            .lea_rip(T.LEA_RCX, T.MEMORY_MANAGER)
            .emit('4533C0 488BD7')                          # xor r8d,r8d; mov rdx,rdi
            .call(T.DELETE)
            .label('skip')
            .emit('488BC7 488B5C2430 4883C420 5F C3')
            .build())


def test_deleting_destructors_without_a_size_need_a_shared_deallocator(monkeypatch):
    foo_dd, bar_dd = unsized_dtor(at(0)), unsized_dtor(at(1))
    image = build([foo_dd, bar_dd], [(FOO, [foo_dd[0]], []), (BAR, [bar_dd[0]], [])])
    named, analysis = roles(image, None)
    assert named == {}                       # two users: below _UNSIZED_MIN_USERS
    assert analysis.skipped['dtor: slot 0 is not a deleting destructor'] == 2
    monkeypatch.setattr(B, '_UNSIZED_MIN_USERS', 2)
    named, analysis = roles(image, None)
    assert named['Foo::dtor'].evidence == 'deleting_dtor vtbl=0x{:X} unsized dealloc=0x{:X}'.format(
        vt(0), T.DELETE)
    assert named['Foo::dtor'].size is None and analysis.sizes == {}


def test_a_deleting_destructor_size_is_kept_for_classes_that_share_it():
    shared = T.deleting_dtor(at(0), 0x48)
    baz_dd = T.deleting_dtor(at(1), 0x30)
    image = build([shared, baz_dd], [(FOO, [shared[0]], []), (BAR, [shared[0]], []),
                                     (BAZ, [baz_dd[0]], [])])
    _named, analysis = roles(image, None)
    assert analysis.sizes == {vt(0): 0x48, vt(1): 0x48, vt(2): 0x30}


def test_vtable_slots_stop_at_the_next_locator():
    foo_dd = T.deleting_dtor(at(0), 0x48)
    image = build([foo_dd], [(FOO, [foo_dd[0], NOT, NOT], []), (BAR, [NOT], [])])
    slots = B.vtable_slots(image, L.scan_rtti_vtables(image))
    assert slots == {vt(0): [foo_dd[0], NOT, NOT], vt(1): [NOT]}
    assert B.slot_users(slots)[NOT] == [(vt(0), 1), (vt(0), 2), (vt(1), 0)]


# ------------------------------------------------------------- constructors


BASE_CLASS, DERIVED, OTHER = '.?AVBase@@', '.?AVDerived@@', '.?AVOther@@'


def _three_classes(base_ctor_slots=None, other_bases=()):
    """Base (0x40), Derived : Base (0x58), Other (0x30) with destructors."""
    dds = [T.deleting_dtor(at(0), 0x40), T.deleting_dtor(at(1), 0x58),
           T.deleting_dtor(at(2), 0x30)]
    classes = [(BASE_CLASS, [dds[0][0]] + (base_ctor_slots or []), []),
               (DERIVED, [dds[1][0]], [BASE_CLASS]),
               (OTHER, [dds[2][0]], list(other_bases))]
    return dds, classes


def test_the_constructor_called_on_an_allocation_is_named_ctor():
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    site = T.allocation(at(4), 0x40, constructor=base_ctor[0])
    named, analysis = roles(build(dds + [base_ctor, site], classes))
    ctor = named['Base::ctor']
    assert ctor.rva == base_ctor[0]
    assert ctor.evidence == 'alloc_ctor vtbl=0x{:X} size=0x40 sites=1 alloc=0x{:X}'.format(
        vt(0), site_of(site))
    assert analysis.counts()['ctors named'] == 1


def test_a_derived_constructor_that_calls_the_base_constructor_is_the_derived_ctor():
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    derived_ctor = T.ctor(at(4), vt(1), base_ctor=base_ctor[0], this='rbp')
    site = T.allocation(at(5), 0x58, constructor=derived_ctor[0])
    named, _analysis = roles(build(dds + [base_ctor, derived_ctor, site], classes))
    assert named['Derived::ctor'].rva == derived_ctor[0]
    assert 'Base::ctor' not in named            # never called on an allocation itself


def test_a_larger_allocation_only_embeds_the_class():
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    site = T.allocation(at(4), 0x50, constructor=base_ctor[0])
    named, analysis = roles(build(dds + [base_ctor, site], classes))
    assert 'Base::ctor' not in named
    assert analysis.skipped['ctor: allocation size differs from sizeof(class)'] == 1


def test_a_class_without_a_deleting_destructor_size_gets_no_ctor():
    dds, classes = _three_classes()
    classes[0] = (BASE_CLASS, [NOT], [])
    base_ctor = T.ctor(at(3), vt(0))
    site = T.allocation(at(4), 0x40, constructor=base_ctor[0])
    named, analysis = roles(build(dds + [base_ctor, site], classes))
    assert 'Base::ctor' not in named
    assert analysis.skipped['ctor: no deleting-destructor size to confirm'] == 1


def test_a_base_constructor_an_inlined_derived_constructor_calls_is_kept():
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    own = T.allocation(at(4), 0x40, constructor=base_ctor[0])
    derived = T.allocation(at(5), 0x58, constructor=base_ctor[0],
                           after=T.store_vtable_into('488903', vt(1)))
    named, analysis = roles(build(dds + [base_ctor, own, derived], classes))
    assert named['Base::ctor'].evidence.endswith('sites=1 alloc=0x{:X}'.format(site_of(own)))
    assert analysis.stats['ctors also called as a base constructor'] == 1


def test_a_constructor_that_ends_up_as_an_unrelated_class_is_refused():
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    own = T.allocation(at(4), 0x40, constructor=base_ctor[0])
    other = T.allocation(at(5), 0x30, constructor=base_ctor[0],
                         after=T.store_vtable_into('488903', vt(2)))
    named, analysis = roles(build(dds + [base_ctor, own, other], classes))
    assert 'Base::ctor' not in named
    assert analysis.skipped['ctor: reached by allocations of another class'] == 1


def _alloc2_site(rva, size, constructor):
    """``obj = Alloc2(size)`` (size in ``rcx``) then ``constructor(obj)``."""
    return (T.Code(rva).emit('53 4883EC20')
            .emit('B9' + struct.pack('<I', size).hex())     # mov ecx,size
            .call(ALLOC2)
            .emit('488BD8 488BC8').call(constructor)        # mov rbx,rax; mov rcx,rax
            .emit('4883C420 5B C3').build())


def test_an_allocator_is_learnt_from_the_sizes_it_is_called_with(monkeypatch):
    monkeypatch.setattr(B, '_ALLOCATOR_MIN_SAMPLES', 2)
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    other_ctor = T.ctor(at(4), vt(2))
    sites = [_alloc2_site(at(5), 0x40, base_ctor[0]), _alloc2_site(at(6), 0x30, other_ctor[0])]
    image = build(dds + [base_ctor, other_ctor] + sites, classes)
    named, analysis = roles(image, None)
    assert analysis.stats['allocators found in the binary'] == 1
    assert named['Base::ctor'].evidence.endswith('alloc=0x{:X}'.format(site_of(sites[0])))
    assert named['Other::ctor'].rva == other_ctor[0]
    # One construction is no pattern.
    monkeypatch.setattr(B, '_ALLOCATOR_MIN_SAMPLES', 3)
    named, analysis = roles(image, None)
    assert 'Base::ctor' not in named
    assert analysis.skipped['no allocator: constructors not searched'] == 1


def test_a_call_whose_argument_is_no_class_size_is_no_allocator(monkeypatch):
    monkeypatch.setattr(B, '_ALLOCATOR_MIN_SAMPLES', 2)
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    other_ctor = T.ctor(at(4), vt(2))
    sites = [_alloc2_site(at(5), 0x18, base_ctor[0]), _alloc2_site(at(6), 0x18, other_ctor[0])]
    _named, analysis = roles(build(dds + [base_ctor, other_ctor] + sites, classes), None)
    assert analysis.stats['allocators found in the binary'] == 0


def test_a_function_that_delegates_the_vtable_store_is_not_a_ctor():
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    wrapper = (T.Code(at(4)).emit('53 488BD9 4883EC20').call(base_ctor[0])
               .emit('488BC3 4883C420 5B C3').build())
    site = T.allocation(at(5), 0x40, constructor=wrapper[0])
    named, analysis = roles(build(dds + [base_ctor, wrapper, site], classes))
    assert not [name for name in named if name.endswith('::ctor')]
    assert analysis.skipped['ctor: last [this] store is not its own vtable store'] == 1


def test_a_constructor_found_in_a_vtable_is_refused():
    base_ctor = T.ctor(at(3), vt(0))
    dds, classes = _three_classes(base_ctor_slots=[base_ctor[0]])
    site = T.allocation(at(4), 0x40, constructor=base_ctor[0])
    named, analysis = roles(build(dds + [base_ctor, site], classes))
    assert 'Base::ctor' not in named
    assert analysis.skipped['ctor: function is a vtable slot'] == 1


def test_a_later_write_over_the_vtable_pointer_is_not_an_own_store():
    dds, classes = _three_classes()
    clobber = (T.Code(at(3)).emit('53 488BD9 4883EC20').lea_rip(T.LEA_RAX, vt(0))
               .emit('488903 33C0 488903 488BC3 4883C420 5B C3').build())
    image = build(dds + [clobber], classes)
    vtables = L.scan_rtti_vtables(image)
    cache = {}
    analyzer = L.CtorAnalyzer(image, vtables, cache)
    assert B.own_final_store(image, clobber[0], vtables, analyzer, cache) == 'other'
    own = T.ctor(at(4), vt(0))
    image = build(dds + [own], classes)
    assert B.own_final_store(image, own[0], vtables, analyzer, {}) == 'own'


# --------------------------------------------------------------- CreateClone


NIOBJECT, CLONE_A, CLONE_B, CLONE_C = '.?AVNiObject@@', '.?AVA@@', '.?AVB@@', '.?AVC@@'


def _clone_image(c_slots=None):
    dds = [T.deleting_dtor(at(i), size) for i, size in enumerate((0x10, 0x20, 0x28, 0x30))]
    a_ctor, b_ctor = T.ctor(at(4), vt(1)), T.ctor(at(5), vt(2))
    a_clone = T.allocation(at(6), 0x20, constructor=a_ctor[0])
    b_clone = T.allocation(at(7), 0x28, constructor=b_ctor[0])
    classes = [(NIOBJECT, [dds[0][0], NOT, NOT], []),
               (CLONE_A, [dds[1][0], NOT, a_clone[0]], [NIOBJECT]),
               (CLONE_B, [dds[2][0], NOT, b_clone[0]], [NIOBJECT]),
               (CLONE_C, c_slots(dds[3][0], a_clone[0]) if c_slots else [dds[3][0]],
                [CLONE_A, NIOBJECT])]
    return build(dds + [a_ctor, b_ctor, a_clone, b_clone], classes), a_clone, b_clone


def test_niobject_clone_slot_is_found_from_the_binary(monkeypatch):
    monkeypatch.setattr(B, '_CLONE_MIN_CLASSES', 2)
    image, a_clone, b_clone = _clone_image()
    named, analysis = roles(image)
    assert analysis.clone_slot == 2
    assert named['A::CreateClone'].rva == a_clone[0]
    assert named['B::CreateClone'].evidence == 'clone vtbl=0x{:X} slot=2 size=0x28 alloc=0x{:X}'.format(
        vt(2), site_of(b_clone))
    assert {'A::ctor', 'B::ctor'} <= set(named)


def test_an_inherited_clone_still_belongs_to_its_class(monkeypatch):
    monkeypatch.setattr(B, '_CLONE_MIN_CLASSES', 2)
    image, a_clone, _b = _clone_image(lambda dd, clone: [dd, NOT, clone])
    named, _analysis = roles(image)
    assert named['A::CreateClone'].rva == a_clone[0]
    assert 'C::CreateClone' not in named


def test_a_clone_also_used_in_another_slot_is_refused(monkeypatch):
    monkeypatch.setattr(B, '_CLONE_MIN_CLASSES', 2)
    image, _a, _b = _clone_image(lambda dd, clone: [dd, clone])
    named, analysis = roles(image)
    assert 'A::CreateClone' not in named and 'B::CreateClone' in named
    assert analysis.skipped['clone: function also used by an unrelated vtable'] == 1


def test_no_clone_slot_without_enough_niobject_classes():
    image, _a, _b = _clone_image()
    named, analysis = roles(image)
    assert analysis.clone_slot is None
    assert not [name for name in named if name.endswith('::CreateClone')]


def test_an_address_two_roles_claim_is_dropped():
    analysis = B.RoleAnalysis(None)
    analysis.names = {0x100: 'Foo', 0x200: 'Bar'}
    analysis.dtors = {0x100: (0x5000, 0x40, None), 0x200: (0x5200, 0x40, None)}
    analysis.sizes = {0x100: 0x40, 0x200: 0x40}
    analysis.ctors = {0x5000: (0x200, [B.Use(0x6000, 0x40, 0x200, 0, 1)]),
                      0x5100: (0x200, [B.Use(0x6100, 0x40, 0x200, 0, 1)])}
    analysis._collect()
    assert [(r.rva, r.name) for r in analysis.roles] == [(0x5100, 'Bar::ctor'),
                                                         (0x5200, 'Bar::dtor')]
    assert analysis.skipped['address claimed by two roles'] == 2


# ------------------------------------------------------------------ output


def test_table_follows_the_name_table_contract(tmp_path):
    rows = [B.Role(0x1A2B3C0, 'Actor::dtor', B.DTOR, 0x18E1F00, 0x2B0,
                   'deleting_dtor vtbl=0x18E1F00 size=0x2B0'),
            B.Role(0x120, 'A<B,C>::ctor', B.CTOR, 0x200, 0x10,
                   'alloc_ctor vtbl=0x200 size=0x10 sites=1 alloc=0x300')]
    path = tmp_path / SHA[:12] / 'binary_roles.csv'
    B.write_table(str(path), SHA, rows)
    raw = path.read_bytes()
    assert b'\r' not in raw
    lines = raw.decode('utf-8').split('\n')
    assert lines[:5] == ['# bgs-name-table v1', '# exe_sha256=' + SHA, '# source=binary_roles',
                         '# generator=' + B.GENERATOR, 'rva,name,kind,evidence']
    assert lines[5] == '0x00000120,"A<B,C>::ctor",func,alloc_ctor vtbl=0x200 size=0x10 sites=1 alloc=0x300'
    assert lines[6] == '0x01A2B3C0,Actor::dtor,func,deleting_dtor vtbl=0x18E1F00 size=0x2B0'
    table = list(csv.DictReader(lines[4:]))
    assert [row['kind'] for row in table] == ['func', 'func']
    with pytest.raises(ValueError):
        B.write_table(str(path), 'AB' * 32, rows)


def test_table_reads_back_through_the_applier(tmp_path):
    applier = pytest.importorskip('apply_name_table')
    path = tmp_path / 'binary_roles.csv'
    B.write_table(str(path), SHA, [B.Role(0x10, 'Foo::dtor', B.DTOR, 0x20, 8, 'x')])
    meta, rows = applier.read_table(str(path))
    assert meta['exe_sha256'] == SHA and meta['source'] == 'binary_roles'
    assert rows == [(0x10, 'Foo::dtor', 'func', 'x')]


# ------------------------------------------------------------------- audit


def _role(name, role, rva=0x100, vtable=0x900):
    return B.Role(rva, name, role, vtable, 0x10, '')


@pytest.mark.parametrize('ours, theirs, verdict', [
    (_role('Foo::dtor', B.DTOR), 'Foo::dtor', B.SAME),
    (_role('Foo::dtor', B.DTOR), "Foo::`scalar_deleting_destructor'", B.COMPATIBLE),
    (_role('Foo::dtor', B.DTOR), 'Foo::Dtor', B.COMPATIBLE),
    (_role('TESForm::dtor', B.DTOR), 'TESForm::~BaseFormComponent', B.COMPATIBLE),
    (_role("Q<`anonymous_namespace'::P>::dtor", B.DTOR), 'Q<A0x7edbdb15::P>::dtor',
     B.COMPATIBLE),
    (_role('NiTMap<uint,bool>::dtor', B.DTOR), 'NiTMap_uint32_bool_::dtor', B.COMPATIBLE),
    (_role("NS::`anonymous_namespace'::Foo::dtor", B.DTOR), 'Foo::dtor', B.COMPATIBLE),
    (_role('Foo::ctor', B.CTOR), 'Foo::Foo', B.COMPATIBLE),
    (_role('Foo::ctor', B.CTOR), 'Foo::Ctor', B.COMPATIBLE),
    (_role('Foo::ctor', B.CTOR), 'Foo::Impl_ctor_2', B.COMPATIBLE),
    (_role('Foo::ctor', B.CTOR), 'Foo::Construct', B.COMPATIBLE),
    (_role('Foo::dtor', B.DTOR), 'Foo::Func0', B.PLACEHOLDER),
    (_role('Foo::dtor', B.DTOR), 'Foo::sub', B.PLACEHOLDER),
    (_role('Foo::dtor', B.DTOR), 'Bar::dtor', B.CONFLICT),
    (_role('Foo::ctor', B.CTOR), 'Foo::Create', B.CONFLICT),
    (_role('Foo::CreateClone', B.CLONE), 'Foo::CreateClone', B.SAME),
    (_role('A<' + 'B' * 120 + '>::dtor', B.DTOR), 'A<' + 'B' * 95, B.TRUNCATED),
])
def test_audit_verdicts(ours, theirs, verdict):
    assert B.compare_name(ours, theirs) == verdict


def test_audit_counts_and_refutes_conflicts():
    rows = [_role('Foo::dtor', B.DTOR, 0x100, 0x900), _role('Bar::dtor', B.DTOR, 0x200, 0x980),
            _role('Baz::dtor', B.DTOR, 0x300, 0xA00)]
    names_at = {0x100: {'Foo::dtor'}, 0x200: {'Qux::dtor', 'Bar::Func0'},
                0x400: {'Zed::dtor'}, 0x500: {'Zed::Zed'}, 0x600: {'Plain::Plain'},
                0x700: {'Zed::Update'}}
    classes = {'qux': [(0xB00, 0x700)], 'zed': [(0xC00, 0x400)]}
    result = B.audit(rows, names_at, classes)
    assert result['verdicts'] == {B.SAME: 1, B.CONFLICT: 1, B.UNNAMED: 1}
    (role, theirs, note), = result['conflicts']
    assert role.name == 'Bar::dtor' and theirs == 'Bar::Func0 | Qux::dtor'
    assert note == 'Qux has its own vtable 0xB00 with slot 0 at 0x700'
    # Recall counts role names of RTTI classes only (``Plain`` has no vtable).
    assert result['importer_role_names_not_ours'] == {B.DTOR: 1, B.CTOR: 1}
    assert B.agreement(result['verdicts']) == (1, 2)


def _write_importer(path, symbols, fallback=(), version_keys=None):
    with open(path, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write('VERSION = {!r}\n'.format('se'))
        handle.write('VERSION_KEYS = {!r}\n'.format(version_keys or {'se': ('s', 'si')}))
        handle.write('SYMBOLS = _json_sym.loads({!r})\n'.format(json.dumps(list(symbols))))
        handle.write('FALLBACK_SYMBOLS = _json.loads({!r})\n'.format(json.dumps(list(fallback))))


def test_importer_names_are_read_without_executing_and_bound_to_the_exe(tmp_path):
    path = tmp_path / 'CommonLibImport_SE.py'
    _write_importer(path, [
        {'n': 'Foo::dtor', 't': 'func', 's': 0x100, 'target_sha256': {'s': SHA}},
        {'n': 'Foo::Other', 't': 'func', 's': 0x100, 'target_sha256': {'s': 'cd' * 32}},
        {'n': 'VTABLE_Foo', 't': 'label', 's': 0x900},
        {'n': 'Bar::Bar(int)', 't': 'func', 's': 0x200},
        {'n': 'Baz::dtor', 't': 'func', 'a': 0x300}],
        fallback=[{'n': "Qux::`vector_deleting_destructor'(uint)", 't': 'func', 's': 0x400}])
    assert B.importer_function_names(str(path), 's', SHA) == {
        0x100: {'Foo::dtor'}, 0x200: {'Bar::Bar'},
        0x400: {"Qux::`vector_deleting_destructor'"}}


def test_audit_falls_back_to_an_importer_carrying_this_version(tmp_path):
    keys = {'ae': ('a', 'ai'), '17104': ('17104', 'ai')}
    _write_importer(tmp_path / 'CommonLibImport_AE_1_7_104.py', [], version_keys=keys)
    runtime = L.runtime_for('CommonLibImport_AE')
    assert B.audit_sources(runtime, str(tmp_path)) == [
        (str(tmp_path / 'CommonLibImport_AE_1_7_104.py'), 'a')]
    own = L.runtime_for('CommonLibImport_AE_1_7_104')
    assert B.audit_sources(own, str(tmp_path))[0][1] == '17104'
    assert B.audit_sources(L.runtime_for('CommonLibImport_SF'), str(tmp_path)) == []


# --------------------------------------------------------------- end to end


def test_main_writes_the_table_and_the_audit(tmp_path, monkeypatch):
    dds, classes = _three_classes()
    base_ctor = T.ctor(at(3), vt(0))
    site = T.allocation(at(4), 0x40, constructor=base_ctor[0])
    image = build(dds + [base_ctor, site], classes)
    monkeypatch.setattr(L.CodeImage, 'from_file', classmethod(lambda cls, path: image))
    exe = tmp_path / 'exes' / 'skyrim' / 'se' / 'SkyrimSE.exe'
    importers = tmp_path / 'importers'
    importers.mkdir()
    _write_importer(importers / 'CommonLibImport_SE.py', [
        {'n': 'Base::Ctor', 't': 'func', 's': base_ctor[0]},
        {'n': 'Other::Func0', 't': 'func', 's': dds[2][0]}])
    monkeypatch.setattr(B, 'runtime_for_exe',
                        lambda path, repo_dir=None: L.runtime_for('CommonLibImport_SE'))
    out, evidence = tmp_path / 'tables', tmp_path / 'evidence'
    # Another name source's table for the same exe is audited too; one for
    # another exe is not.
    (out / SHA[:12]).mkdir(parents=True)
    header = '# bgs-name-table v1\n# exe_sha256={}\n# source={}\nrva,name,kind,evidence\n'
    (out / SHA[:12] / 'xse.csv').write_text(
        header.format(SHA, 'xse') + '0x{:08X},Base::Base,func,x\n0x{:08X},Wrong::dtor,func,x\n'
        .format(base_ctor[0], dds[0][0]), encoding='utf-8')
    (out / SHA[:12] / 'stale.csv').write_text(header.format('cd' * 32, 'stale'),
                                               encoding='utf-8')
    assert B.main([str(exe), '--out-dir', str(out), '--evidence-dir', str(evidence),
                   '--importer-dir', str(importers), '--allocator-rva',
                   '{:X}'.format(T.ALLOC)]) == 0
    with open(out / SHA[:12] / 'binary_roles.csv', encoding='utf-8') as handle:
        body = [line for line in handle.read().split('\n') if line and line[0] != '#']
    names = {row['name']: row for row in csv.DictReader(body)}
    assert set(names) == {'Base::dtor', 'Derived::dtor', 'Other::dtor', 'Base::ctor'}
    summary = json.loads((evidence / 'summary.json').read_text(encoding='utf-8'))
    assert summary[0]['ctors named'] == 1 and summary[0]['dtors named'] == 3
    assert set(summary[0]['table_audits']) == {'xse'}
    assert summary[0]['table_audits']['xse']['verdicts'] == {
        B.COMPATIBLE: 1, B.CONFLICT: 1, B.UNNAMED: 2}
    assert summary[0]['audit']['verdicts'] == {B.COMPATIBLE: 1, B.PLACEHOLDER: 1,
                                               B.UNNAMED: 2}
    audit = list(csv.DictReader(open(evidence / (SHA[:12] + '.audit.csv'), encoding='utf-8')))
    assert {row['name']: row['verdict'] for row in audit}['Base::ctor'] == B.COMPATIBLE


def test_runtime_for_exe_maps_staged_directories(tmp_path):
    exe = tmp_path / 'exes' / 'skyrim' / '17104' / 'SkyrimSE.exe.unpacked.exe'
    assert B.runtime_for_exe(str(exe), str(tmp_path)).importer == 'CommonLibImport_AE_1_7_104'
    assert B.runtime_for_exe(str(tmp_path / 'game.exe'), str(tmp_path)) is None
