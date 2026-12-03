"""Starfield BSReflection harvester (sf_reflection_harvest) on synthetic code."""
from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / 'core'
if str(CORE) not in sys.path:
    sys.path.append(str(CORE))

pytest.importorskip('capstone')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


H = _load('_sf_reflection_harvest_under_test', HERE / 'sf_reflection_harvest.py')

BASE = 0x140000000
TEXT, RDATA, DATA = 0x1000, 0x2000, 0x3000
DATA_RAW = 0x400          # .data file bytes; the rest of its 0x1000 is .bss
STRINGS = {'Widget': 0x2000, 'count': 0x2010, 'scale': 0x2020, 'Widget::Mode': 0x2030,
           'Off': 0x2040, 'On': 0x2048, 'Auto': 0x2050, 'Gadget': 0x2060}
TYPE_U32, TYPE_FLOAT = 0x3100, 0x3200          # IType objects in .data
CLASS_OBJECT, ENUM_OBJECT = 0x3800, 0x3900     # registered objects in .bss
VECTOR_CTOR, TYPE_CTOR, STOP = 0x1E00, 0x1F00, 0x1F80
REG = {'rax': 0, 'rcx': 1, 'rdx': 2, 'rbx': 3, 'rsp': 4, 'rbp': 5, 'rsi': 6, 'rdi': 7}


class Asm:
    """The handful of x86-64 encodings the fixtures need."""

    def __init__(self, rva):
        self.start = rva
        self.code = bytearray()

    @property
    def pc(self):
        return self.start + len(self.code)

    def emit(self, *chunks):
        for chunk in chunks:
            self.code += chunk if isinstance(chunk, (bytes, bytearray)) else bytes(chunk)
        return self

    def lea_rip(self, reg, target):
        disp = target - (self.pc + 7)
        return self.emit([0x48, 0x8D, (REG[reg] << 3) | 5], struct.pack('<i', disp))

    def lea_rsp(self, reg, disp):
        return self.emit([0x48, 0x8D, 0x84 | (REG[reg] << 3), 0x24], struct.pack('<i', disp))

    def store_rsp(self, disp, reg):
        return self.emit([0x48, 0x89, 0x84 | (REG[reg] << 3), 0x24], struct.pack('<i', disp))

    def store_rcx(self, disp, reg):
        return self.emit([0x48, 0x89, 0x81 | (REG[reg] << 3)], struct.pack('<i', disp))

    def dword_rsp(self, disp, value):
        return self.emit([0xC7, 0x84, 0x24], struct.pack('<iI', disp, value & 0xFFFFFFFF))

    def qword_rsp(self, disp, value):
        return self.emit([0x48, 0xC7, 0x84, 0x24], struct.pack('<ii', disp, value))

    def dword_rcx(self, disp, value):
        return self.emit([0xC7, 0x81], struct.pack('<iI', disp, value & 0xFFFFFFFF))

    def qword_rcx(self, disp, value):
        return self.emit([0x48, 0xC7, 0x81], struct.pack('<ii', disp, value))

    def call(self, target):
        return self.emit([0xE8], struct.pack('<i', target - (self.pc + 5)))

    def jmp(self, target):
        return self.emit([0xE9], struct.pack('<i', target - (self.pc + 5)))

    def sub_rsp(self, value):
        return self.emit([0x48, 0x81, 0xEC], struct.pack('<I', value))

    def add_rsp(self, value):
        return self.emit([0x48, 0x81, 0xC4], struct.pack('<I', value))

    def xor_r8d(self):
        return self.emit([0x45, 0x31, 0xC0])

    def ret(self):
        return self.emit([0xC3])


def _member(asm, at, name, type_rva, offset):
    """One 0x38-byte member record ``{name, IType*, offset, flags, attrs}``."""
    asm.lea_rip('rax', STRINGS[name]).store_rsp(at, 'rax')
    asm.lea_rip('rax', type_rva).store_rsp(at + 8, 'rax')
    asm.dword_rsp(at + 0x10, offset).dword_rsp(at + 0x14, 0)
    asm.qword_rsp(at + 0x18, 0).qword_rsp(at + 0x20, 0).qword_rsp(at + 0x28, 0)
    asm.qword_rsp(at + 0x30, -1)


def _initializer_list(asm, pair, destination, begin, end):
    asm.lea_rsp('rax', begin).store_rsp(pair, 'rax')
    asm.lea_rsp('rax', end).store_rsp(pair + 8, 'rax')
    asm.lea_rsp('rcx', destination).lea_rsp('rdx', pair).call(VECTOR_CTOR)


def _image(functions):
    """A PE-like image: ``functions`` = ``{rva: Asm}`` in .text, strings in
    .rdata, two static IType objects in .data, objects in .bss."""
    text = bytearray(b'\xCC' * 0x1000)
    ranges = []
    for rva, asm in functions.items():
        text[rva - TEXT:rva - TEXT + len(asm.code)] = asm.code
        ranges.append((rva, rva + len(asm.code), rva))
    for stub in (VECTOR_CTOR, TYPE_CTOR):        # never executed: int3 bodies
        ranges.append((stub, stub + 0x10, stub))
    rdata = bytearray(0x1000)
    for text_value, rva in STRINGS.items():
        raw = text_value.encode('ascii') + b'\0'
        rdata[rva - RDATA:rva - RDATA + len(raw)] = raw
    data = bytearray(DATA_RAW)
    struct.pack_into('<QIHBB', data, TYPE_U32 - DATA, 0, 4, 4, 0, 0xFF)
    struct.pack_into('<QIHBB', data, TYPE_FLOAT - DATA, 0, 4, 4, 0, 0xFF)
    sections = [('.text', TEXT, 0x1000, bytes(text), True, False),
                ('.rdata', RDATA, 0x1000, bytes(rdata), False, False),
                ('.data', DATA, 0x1000, bytes(data), False, True)]
    return H.Image(BASE, sections, ranges, 'f' * 64, 'synthetic.exe')


def _evaluate(functions, site, kind='class'):
    image = _image(functions)
    return H.evaluate_registration(image, H.Decoder(image), kind, site)


def _class_registration(prologue=None):
    """Inline ClassType descriptor at rsp+0x100: Widget, 0x18 bytes, align 8,
    members count@8 (u32) and scale@0x10 (float), no bases."""
    asm = Asm(TEXT)
    asm.sub_rsp(0x200)
    if prologue:
        prologue(asm)
    asm.lea_rip('rax', STRINGS['Widget']).store_rsp(0x100, 'rax')
    asm.dword_rsp(0x108, 0x18).dword_rsp(0x10C, 8)
    for slot in range(4):
        asm.qword_rsp(0x110 + 8 * slot, 0)
    _member(asm, 0x20, 'count', TYPE_U32, 8)
    _member(asm, 0x58, 'scale', TYPE_FLOAT, 0x10)
    _initializer_list(asm, 0x190, 0x130, 0x20, 0x90)
    for offset in (0x148, 0x150, 0x158, 0x160, 0x168, 0x170):
        asm.qword_rsp(offset, 0)
    asm.qword_rsp(0x178, -1)
    asm.lea_rip('rcx', CLASS_OBJECT).lea_rsp('rdx', 0x100).xor_r8d()
    site = asm.pc
    asm.call(TYPE_CTOR).add_rsp(0x200).ret()
    return asm, site


def test_inline_class_descriptor_is_read_with_members():
    asm, site = _class_registration()
    result = _evaluate({TEXT: asm}, site)
    assert result.verdict == H.OK, result.reason
    assert result.function == TEXT and result.object == CLASS_OBJECT
    record = result.record
    assert (record['name'], record['size'], record['align']) == ('Widget', 0x18, 8)
    assert record['flags'] == 0 and record['bases'] == []
    assert all(v is None for v in record['lifecycle'].values())
    assert [(m['name'], m['type_rva'], m['offset']) for m in record['members']] == [
        ('count', TYPE_U32, 8), ('scale', TYPE_FLOAT, 0x10)]
    assert [m['has_attributes'] for m in record['members']] == [False, False]


def test_builder_function_fills_the_callers_descriptor():
    builder = Asm(0x1400)
    builder.emit([0x48, 0x89, 0xC8])                     # mov rax, rcx
    builder.lea_rip('rdx', STRINGS['Gadget']).store_rcx(0, 'rdx')
    builder.dword_rcx(8, 0x30).dword_rcx(0xC, 0x10)
    for offset in range(0x10, 0x78, 8):
        builder.qword_rcx(offset, 0)
    builder.qword_rcx(0x78, -1)
    builder.lea_rip('rdx', 0x1600).store_rcx(0x10, 'rdx')   # construct thunk
    builder.ret()
    caller = Asm(TEXT)
    caller.sub_rsp(0x200).lea_rsp('rcx', 0x100).call(0x1400)
    caller.lea_rip('rcx', CLASS_OBJECT)
    caller.emit([0x48, 0x89, 0xC2])                      # mov rdx, rax
    caller.xor_r8d()
    site = caller.pc
    caller.call(TYPE_CTOR).add_rsp(0x200).ret()
    thunk = Asm(0x1600).jmp(0x1700)
    target = Asm(0x1700).ret()
    result = _evaluate({TEXT: caller, 0x1400: builder, 0x1600: thunk, 0x1700: target}, site)
    assert result.verdict == H.OK, result.reason
    record = result.record
    assert (record['name'], record['size'], record['align']) == ('Gadget', 0x30, 0x10)
    assert record['lifecycle']['construct'] == 0x1600 and record['members'] == []
    image = _image({TEXT: caller, 0x1400: builder, 0x1600: thunk, 0x1700: target})
    assert H.lifecycle_thunk(image, H.Decoder(image), 0x1600).target == 0x1700


def test_enum_descriptor_constants_are_signed():
    asm = Asm(TEXT)
    asm.sub_rsp(0x200)
    asm.lea_rip('rax', STRINGS['Widget::Mode']).store_rsp(0x100, 'rax')
    asm.dword_rsp(0x108, 1).dword_rsp(0x10C, 1)
    for index, (name, value) in enumerate((('Off', 0), ('On', 1), ('Auto', -1))):
        at = 0x20 + 0x30 * index
        asm.lea_rip('rax', STRINGS[name]).store_rsp(at, 'rax').qword_rsp(at + 8, value)
        asm.qword_rsp(at + 0x10, 0).qword_rsp(at + 0x18, 0).qword_rsp(at + 0x20, 0)
        asm.qword_rsp(at + 0x28, -1)
    _initializer_list(asm, 0x190, 0x110, 0x20, 0xB0)
    for offset in (0x128, 0x130, 0x138):
        asm.qword_rsp(offset, 0)
    asm.qword_rsp(0x140, -1)
    asm.lea_rip('rcx', ENUM_OBJECT).lea_rsp('rdx', 0x100)
    site = asm.pc
    asm.call(TYPE_CTOR).add_rsp(0x200).ret()
    result = _evaluate({TEXT: asm}, site, 'enum')
    assert result.verdict == H.OK, result.reason
    assert result.record['name'] == 'Widget::Mode' and result.record['size'] == 1
    assert [(c['name'], c['value']) for c in result.record['constants']] == [
        ('Off', 0), ('On', 1), ('Auto', -1)]
    assert H._enum_checks(result.record) == []


def test_callee_branching_on_unknown_data_is_abandoned_not_guessed():
    unknown = Asm(0x1400)
    unknown.emit([0x48, 0x83, 0xBC, 0x24], struct.pack('<i', -0x800), [0])  # cmp [rsp-0x800], 0
    unknown.emit([0x74, 0x01]).ret().ret()                                 # je +1
    asm, site = _class_registration(lambda a: a.call(0x1400))
    image = _image({TEXT: asm, 0x1400: unknown})
    machine = H.Machine(image, H.Decoder(image))
    machine.run(BASE + TEXT, BASE + site)
    assert any(note.startswith('callee_abandoned: branch on unknown flags')
               for note in machine.notes)
    result = H.evaluate_registration(image, H.Decoder(image), 'class', site)
    assert result.verdict == H.OK and len(result.record['members']) == 2


def test_abandoned_callee_restores_callee_saved_registers():
    callee = Asm(0x1400)
    callee.emit([0x53, 0xBB], struct.pack('<I', 5))       # push rbx; mov ebx, 5
    callee.emit([0x48, 0x83, 0xBC, 0x24], struct.pack('<i', -0x800), [0])
    callee.emit([0x74, 0x02, 0x5B]).ret()                 # je +2; pop rbx; ret
    caller = Asm(TEXT)
    caller.emit([0xBB], struct.pack('<I', 7))             # mov ebx, 7
    caller.call(0x1400)
    site = caller.pc
    caller.ret()
    image = _image({TEXT: caller, 0x1400: callee})
    machine = H.Machine(image, H.Decoder(image))
    machine.run(BASE + TEXT, BASE + site)
    assert machine.regs[3] == 7 and machine.regs[0] is None
    assert machine.regs[4] == H.STACK_TOP - 8


def test_stack_probe_keeps_rax_and_moves_rsp():
    asm = Asm(TEXT)
    asm.emit([0xB8], struct.pack('<I', 0x3000))          # mov eax, 0x3000
    asm.call(VECTOR_CTOR)                                 # __chkstk stand-in
    asm.emit([0x48, 0x29, 0xC4])                          # sub rsp, rax
    site = asm.pc
    asm.ret()
    image = _image({TEXT: asm})
    machine = H.Machine(image, H.Decoder(image))
    machine.run(BASE + TEXT, BASE + site)
    assert machine.regs[4] == H.STACK_TOP - 8 - 0x3000
    assert machine.notes['stack_probe'] == 1


def test_unevaluable_registration_reports_its_reason():
    asm = Asm(TEXT)
    asm.emit([0x48, 0x83, 0xBC, 0x24], struct.pack('<i', -0x800), [0])
    asm.emit([0x74, 0x05])                                # je on unknown data
    site = asm.pc
    asm.call(TYPE_CTOR).ret()
    result = _evaluate({TEXT: asm}, site)
    assert result.verdict == H.NOT_EVALUATED
    assert result.reason == 'branch on unknown flags'


def test_bss_reads_as_zero_and_static_type_object_fields():
    image = _image({TEXT: Asm(TEXT).ret()})
    machine = H.Machine(image, H.Decoder(image))
    assert machine.read_int(BASE + CLASS_OBJECT, 8) == 0          # .bss
    assert machine.read_int(H.STACK_TOP - 0x100, 8) is None       # unwritten stack
    assert image.dword(TYPE_FLOAT + 8) == 4


def test_lifecycle_thunk_zero_fill_then_tail_jump():
    thunk = Asm(0x1600)
    thunk.emit([0x53])                                    # push rbx
    thunk.emit([0x31, 0xD2])                              # xor edx, edx
    thunk.emit([0x41, 0xB8], struct.pack('<I', 0xA0))     # mov r8d, 0xA0
    thunk.emit([0x48, 0x89, 0xCB])                        # mov rbx, rcx
    thunk.call(0x1700)                                    # memset
    thunk.emit([0x48, 0x89, 0xD9, 0x5B])                  # mov rcx, rbx; pop rbx
    thunk.jmp(0x1800)
    inline = Asm(0x1680).emit([0x31, 0xC0]).ret()         # body inline: no target
    image = _image({0x1600: thunk, 0x1680: inline, 0x1700: Asm(0x1700).ret(),
                    0x1800: Asm(0x1800).ret()})
    decoder = H.Decoder(image)
    assert H.lifecycle_thunk(image, decoder, 0x1600) == H.ThunkInfo(0x1800, 0xA0)
    assert H.lifecycle_thunk(image, decoder, 0x1680) == H.ThunkInfo(None, None)
    assert H.lifecycle_thunk(image, decoder, None) == H.ThunkInfo(None, None)


def test_lifecycle_thunk_without_pdata_and_linker_stubs():
    # A jmp-only thunk (a leaf: no .pdata) -> a linker stub (no .pdata) -> the
    # special member (a .pdata function).
    thunk = Asm(0x1600).jmp(0x1650)
    stub = Asm(0x1650).jmp(0x1700)
    target = Asm(0x1700).ret()
    image = _image({0x1700: target})
    text = bytearray(image.sections[0][3])
    for asm in (thunk, stub):
        text[asm.start - TEXT:asm.start - TEXT + len(asm.code)] = asm.code
    image.sections[0] = image.sections[0][:3] + (bytes(text),) + image.sections[0][4:]
    decoder = H.Decoder(image)
    assert image.range_at(0x1600) is None and image.range_at(0x1650) is None
    assert H.lifecycle_thunk(image, decoder, 0x1600).target == 0x1700
    assert H.follow_stubs(image, decoder, 0x1650) == 0x1700
    assert H.jump_stubs(image, [0x1700]) == {0x1700: [0x1650]}


def test_class_checks_flag_overlap_and_overrun():
    entry = {'size': 0x10, 'construct_zero_fill': None,
             'bases': [{'offset': 0, 'size': 8, 'type': 'Base'}],
             'members': [{'offset': 4, 'size': 4, 'name': 'a'},
                         {'offset': 0xC, 'size': 8, 'name': 'b'},
                         {'offset': 8, 'size': None, 'name': 'c'}]}
    problems = H._class_checks(entry)
    assert 'size unknown: c' in problems
    assert any(p.startswith('past end: b') for p in problems)
    assert any(p.startswith('overlap: base Base') for p in problems)


@pytest.mark.parametrize('offset,size,room,expected', [
    (8, 4, 0x10, H.AGREE),                 # same offset and size
    (0x10, 1, 0x14, H.AGREE_PADDING),      # CommonLibSF 4-byte TEnum over 3 padding bytes
    (0x10, 1, 0x11, H.SIZE_DIFFERS),       # ... but the next member starts at 0x11
    (0x18, 4, 0x20, H.UNNAMED_IN_COMMONLIB),
    (0x24, 4, 0x28, H.INSIDE_FIELD),
    (0x2C, 8, 0x38, H.STRADDLES),
    (0x40, 4, 0x48, None),
])
def test_compare_member_verdicts(offset, size, room, expected):
    fields = [['__vftable', 0, 8, 'vtblptr:X'], ['count', 8, 4, 'u32'],
              ['mode', 0x10, 4, 'enum:Mode'], ['unk18', 0x18, 8, 'u64'],
              ['inner', 0x20, 0x10, 'struct:Inner'], ['tail', 0x30, 8, 'u64']]
    assert H.compare_member(offset, size, fields, room)[0] == expected


def test_size_verdicts_and_member_names():
    assert H._size_verdict(0xB8, 0xA8, 0xB8) == 'size_commonlib_differs_game_agrees'
    assert H._size_verdict(0x40, 0x40, None) == 'size_agrees_no_game_size'
    assert H._size_verdict(0x40, 1, None) == 'size_commonlib_stub_no_game_size'
    assert H._size_verdict(0x40, None, 0x48) == 'size_not_in_commonlib_game_differs'
    assert H.same_member_name('pTrackedActorValue', 'trackedActorValue')
    assert H.same_member_name('SpellItems', 'spellItems')
    assert not H.same_member_name('TargetValue', 'resetTargetValue')


def test_type_spelling_helpers():
    text = H.tidy_cpp_type('class BSReflection::BSArrayType<class BSTArray<float,'
                           'class BSTArrayHeapAllocator> >')
    assert text == 'BSReflection::BSArrayType<BSTArray<float,BSTArrayHeapAllocator>>'
    assert H.template_argument(text) == 'BSTArray<float,BSTArrayHeapAllocator>'
    assert H.tidy_cpp_type('class ActorValueInfo * __ptr64') == 'ActorValueInfo*'
    assert H.template_argument('BasicType') is None


def _typed(name, object_rva, targets, kind='class'):
    slots = H.LIFECYCLE_SLOTS
    return {'kind': kind, 'name': name, 'object_rva': hex(object_rva),
            'registration': {'site_rva': '0x10'},
            'lifecycle': {s: ('0x%X' % (0x9000 + i) if targets.get(s) else None)
                          for i, s in enumerate(slots)},
            'lifecycle_targets': {s: ('0x%X' % targets[s] if targets.get(s) else None)
                                  for s in slots}}


def test_reflection_names_only_unique_special_members():
    types = [
        _typed('Widget', 0x3800, {'construct': 0x1100, 'destroy': 0x5000,
                                  'move': 0x1200, 'copy': 0x1200}),
        _typed('Gadget', 0x3810, {'construct': 0x1300, 'destroy': 0x5000}),   # folded dtor
        _typed('Pair', 0x3820, {'construct': 0x1400}),
        _typed('Pair', 0x3830, {'construct': 0x1500}),                        # name twice
        _typed('Gizmo', 0x3840, {'construct': 0x1600, 'copy': 0x1600}),       # mixed roles
    ]
    rows = H.reflection_names(types, {'class': 0x2000, 'enum': 0x2100})
    funcs = {rva: name for rva, name, kind, _e in rows if kind == 'func'}
    assert funcs == {0x2000: 'BSReflection::ClassType::ctor',
                     0x2100: 'BSReflection::EnumerationType::ctor',
                     0x1100: 'Widget::ctor', 0x1200: 'Widget::copy_ctor',
                     0x1300: 'Gadget::ctor'}
    labels = {name for _rva, name, kind, _e in rows if kind == 'label'}
    assert labels == {'Widget::ReflectionType', 'Gadget::ReflectionType',
                      'Gizmo::ReflectionType'}


def test_name_table_contract(tmp_path):
    path = tmp_path / 'reflection.csv'
    H.write_name_table(str(path), 'a' * 64, [(0x1100, 'Widget::ctor', 'func', 'ev')])
    lines = path.read_text(encoding='utf-8').splitlines()
    assert lines[:3] == ['# bgs-name-table v1', '# exe_sha256=' + 'a' * 64,
                         '# source=reflection']
    assert lines[4:] == ['rva,name,kind,evidence', '0x00001100,Widget::ctor,func,ev']


def test_compare_with_commonlib_counts_enums_and_classes():
    types = [
        {'kind': 'enum', 'name': 'Mode', 'size': 1,
         'constants': [{'name': 'Off', 'value': 0}, {'name': 'On', 'value': 1},
                       {'name': 'Count', 'value': 2}]},
        {'kind': 'class', 'name': 'Widget', 'size': 0x18, 'members': [
            {'name': 'count', 'offset': 8, 'size': 4, 'type': 'uint32_t'},
            {'name': 'scale', 'offset': 0x10, 'size': 4, 'type': 'float'}]},
        {'kind': 'class', 'name': 'Gadget', 'size': 0x30, 'members': []},
    ]
    snapshot = {'enums': {'RE::Mode': {'size': 4, 'values': [['kOff', 0], ['kOn', 1]]}},
                'structs': {'RE::Widget': {'size': 0x18, 'fields': [
                    ['__vftable', 0, 8, 'vtblptr:Widget'], ['count', 8, 4, 'u32'],
                    ['unk10', 0x10, 8, 'u64']]}}}
    rows, counts = H.compare_with_commonlib(types, snapshot, {'Gadget': (0x30, 'dtor')})
    assert counts['enum_values_agree'] == 1 and counts['enum_size_differs'] == 1
    assert counts['member_agree'] == 1 and counts['member_agree_same_name'] == 1
    assert counts['member_unnamed_in_commonlib'] == 1
    assert counts['size_not_in_commonlib_game_agrees'] == 1
    assert counts['size_agrees_no_game_size'] == 1
    assert rows[0][-1] == 'commonlib values missing here: -; reflection adds: Count'
