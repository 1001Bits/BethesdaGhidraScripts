"""Tests for the self-naming string name source (``self_naming_strings``).

Synthetic PE images: small x64 functions in ``.text`` that ``lea`` strings
from ``.rdata``, MSVC RTTI (TypeDescriptor in ``.data``, CompleteObjectLocator
and vtable in ``.rdata``) and a real ``.pdata`` table with a chained unwind
fragment.  The same image is analysed in memory and written as a PE file.
"""

import csv
import hashlib
import json
import os
import struct
import sys

import pytest

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _CORE_DIR)

import self_naming_strings as S  # noqa: E402

BASE = 0x140000000
TEXT, RDATA, PDATA, DATA = 0x1000, 0x3000, 0x5000, 0x6000
SECTION_SIZE = 0x1000
IMAGE_SIZE = 0x7000


class Builder:
    """Assemble a tiny PE32+ image: strings, functions, RTTI, ``.pdata``."""

    def __init__(self):
        self.text = bytearray(b'\xCC' * SECTION_SIZE)
        self.rdata = bytearray(SECTION_SIZE)
        self.data = bytearray(SECTION_SIZE)
        self.records = []                       # (begin, end, unwind)
        self._string_at = RDATA + 0x10
        self._function_at = TEXT
        self._unwind_at = RDATA + 0xC00
        self._classes = 0
        self.primary_unwind = self._unwind(bytes([0x01, 0, 0, 0]))

    def _unwind(self, raw):
        rva = self._unwind_at
        self.rdata[rva - RDATA:rva - RDATA + len(raw)] = raw
        self._unwind_at += (len(raw) + 3) & ~3
        return rva

    def string(self, text):
        rva = self._string_at
        raw = text.encode('ascii') + b'\0'
        self.rdata[rva - RDATA:rva - RDATA + len(raw)] = raw
        self._string_at = (rva + len(raw) + 8) & ~7
        return rva

    def function(self, *targets, pdata=True, chained_to=None):
        """``sub rsp,28h; lea rcx,[rip+string]...; add rsp,28h; ret``."""
        rva = self._function_at
        code = bytearray(bytes.fromhex('4883EC28'))
        for target in targets:
            at = rva + len(code)
            code += bytes.fromhex('488D0D') + struct.pack('<i', target - (at + 7))
        code += bytes.fromhex('4883C428C3')
        self.text[rva - TEXT:rva - TEXT + len(code)] = code
        self._function_at += 0x40
        if pdata:
            unwind = self.primary_unwind
            if chained_to is not None:
                parent = next(r for r in self.records if r[0] == chained_to)
                unwind = self._unwind(bytes([0x01 | (S.UNW_FLAG_CHAININFO << 3), 0, 0, 0]) +
                                      struct.pack('<III', *parent))
            self.records.append((rva, rva + len(code), unwind))
        return rva

    def rtti_class(self, decorated, slots=()):
        index = self._classes
        self._classes += 1
        descriptor = DATA + 0x100 + index * 0x40
        self.data[descriptor - DATA + 16:descriptor - DATA + 16 + len(decorated)] = \
            decorated.encode('latin-1')
        locator = RDATA + 0x800 + index * 0x20
        struct.pack_into('<6I', self.rdata, locator - RDATA, 1, 0, 0, descriptor,
                         descriptor, locator)
        vtable = RDATA + 0x908 + index * 0x40
        struct.pack_into('<Q', self.rdata, vtable - 8 - RDATA, BASE + locator)
        for slot, target in enumerate(slots):
            struct.pack_into('<Q', self.rdata, vtable + slot * 8 - RDATA, BASE + target)
        return vtable

    def data_pointer(self, target):
        struct.pack_into('<Q', self.data, 0x800, BASE + target)

    def pdata_bytes(self):
        return b''.join(struct.pack('<III', *r) for r in sorted(self.records))

    def sections(self):
        return [S.Section('.text', TEXT, bytes(self.text), True, False),
                S.Section('.rdata', RDATA, bytes(self.rdata), False, False),
                S.Section('.pdata', PDATA, self.pdata_bytes(), False, False),
                S.Section('.data', DATA, bytes(self.data), False, True)]

    def image(self, sha='ab' * 32):
        image = S.PEImage(BASE, self.sections(), (), sha)
        image.set_runtime_functions(
            S.read_runtime_functions(image, PDATA, len(self.pdata_bytes())))
        return image

    def write(self, path):
        sections = self.sections()
        headers = 0x400
        blob = bytearray(headers)
        blob[:2] = b'MZ'
        struct.pack_into('<I', blob, 0x3C, 0x80)
        blob[0x80:0x84] = b'PE\0\0'
        struct.pack_into('<HHIIIHH', blob, 0x84, 0x8664, len(sections), 0, 0, 0,
                         0xF0, 0x22)
        opt = 0x98
        struct.pack_into('<H', blob, opt, 0x20B)
        struct.pack_into('<Q', blob, opt + 24, BASE)
        struct.pack_into('<I', blob, opt + 56, IMAGE_SIZE)
        struct.pack_into('<I', blob, opt + 108, 16)
        struct.pack_into('<II', blob, opt + 112 + 3 * 8, PDATA, len(self.pdata_bytes()))
        raw = headers
        body = bytearray()
        for index, section in enumerate(sections):
            size = (len(section.data) + 0x1FF) & ~0x1FF
            chars = (0x60000020 if section.executable else
                     0xC0000040 if section.writable else 0x40000040)
            struct.pack_into('<8sIIIIIIHHI', blob, opt + 0xF0 + index * 40,
                             section.name.encode(), len(section.data), section.rva,
                             size, raw, 0, 0, 0, 0, chars)
            body += section.data + b'\0' * (size - len(section.data))
            raw += size
        path.write_bytes(bytes(blob) + bytes(body))
        return hashlib.sha256(bytes(blob) + bytes(body)).hexdigest()


def build_program():
    """Every rule once.  Returns ``(builder, {label: rva})``."""
    b = Builder()
    s = {}
    s['message'] = b.string('Foo::Load: cannot open %s\n')
    s['operator'] = b.string('hkArray<int>::operator []')
    s['timer'] = b.string('TtBar::update')
    s['virtual'] = b.string('Foo::Tick')
    s['plain'] = b.string('Bar::Helper')
    s['shared'] = b.string('Bar::Shared: oops')
    s['alpha'] = b.string('Foo::Alpha: x')
    s['beta'] = b.string('Bar::Beta: y')
    s['type'] = b.string('Foo::Nested')
    s['call'] = b.string('Foo::Run: calling Start')
    s['expand'] = b.string('Baz::Go() - z')
    s['unknown'] = b.string('Nope::Go: z')
    s['outside'] = b.string('Bar::Leaf: q')
    s['dataref'] = b.string('Bar::Ptr: r')
    s['same1'] = b.string('Foo::Same: a')
    s['same2'] = b.string('Foo::Same: a')
    s['cold'] = b.string('NS::Baz::Cold: c')
    s['member'] = b.string('Foo::m_count')
    s['stream'] = b.string('Foo::contactStream')

    f = {}
    f['message'] = b.function(s['message'], s['operator'])
    f['operator2'] = b.function(s['operator'])
    f['timer'] = b.function(s['timer'])
    f['virtual'] = b.function(s['virtual'])
    f['plain'] = b.function(s['plain'])
    f['shared1'] = b.function(s['shared'])
    f['shared2'] = b.function(s['shared'])
    f['conflict'] = b.function(s['alpha'], s['beta'])
    f['type'] = b.function(s['type'])
    f['call'] = b.function(s['call'])
    f['expand'] = b.function(s['expand'])
    f['unknown'] = b.function(s['unknown'])
    f['outside'] = b.function(s['outside'], pdata=False)
    f['dataref'] = b.function(s['dataref'])
    f['same1'] = b.function(s['same1'])
    f['same2'] = b.function(s['same2'])
    f['hot'] = b.function()
    f['cold'] = b.function(s['cold'], chained_to=f['hot'])
    f['member'] = b.function(s['member'])
    f['stream'] = b.function(s['stream'])
    b.data_pointer(s['dataref'])
    b.rtti_class('.?AVFoo@@', [f['virtual'], f['stream']])
    b.rtti_class('.?AVBar@@')
    b.rtti_class('.?AVBaz@NS@@')
    b.rtti_class('.?AVNested@Foo@@')
    return b, s, f


@pytest.fixture(scope='module')
def program():
    b, s, f = build_program()
    image = b.image()
    analysis = S.Analysis(image, S.ClassIndex(S.rtti_class_names(image))).run()
    verdicts = {row.rva: row.verdict for row in analysis.strings}
    named = {row.rva: row.name for row in analysis.names}
    return analysis, s, f, verdicts, named


# ------------------------------------------------------------ string forms


@pytest.mark.parametrize('text, qname, form, verdict', [
    ('Foo::Bar', 'Foo::Bar', 'bare', ''),
    ('Foo::Bar()', 'Foo::Bar', 'bare', ''),
    ('NS::Foo::~Foo', 'NS::Foo::~Foo', 'bare', ''),
    ('Foo::Bar: x', 'Foo::Bar', 'message', ''),
    ('Foo::Bar(int): x', 'Foo::Bar', 'message', ''),
    ('Foo::Bar() - x', 'Foo::Bar', 'message', ''),
    ('Foo::Bar - x', 'Foo::Bar', 'message', ''),
    ('Foo::Bar failed to open', 'Foo::Bar', None, S.NOT_SELF),
    ('Foo::sValue set to %d', 'Foo::sValue', None, S.NOT_SELF),
    ('Foo::Bar: see Baz::Qux', 'Foo::Bar', 'message', S.OTHER_SYMBOL),
    ('Foo::Bar - Baz::Qux failed.', 'Foo::Bar', 'message', S.OTHER_SYMBOL),
    ('Foo::Bar: called from x', 'Foo::Bar', 'message', S.MENTIONS_CALL),
    ('Foo::Bar: error calling Init', 'Foo::Bar', 'message', S.MENTIONS_CALL),
    ('hkArrayBase<struct A<int> >::operator []', 'hkArrayBase<struct A<int> >::operator []',
     'bare', ''),
    ('The method Foo::Bar() is not implemented', None, None, S.NOT_QUALIFIED),
    ('Foo', None, None, S.NOT_QUALIFIED),
])
def test_self_name_form(text, qname, form, verdict):
    assert S.self_name_form(text) == (qname, form, verdict)


def test_havok_timer_prefix_is_dropped_when_the_owner_is_known():
    classes = S.ClassIndex({'hkbClipGenerator', 'TtReal'})
    claim = S.classify('TthkbClipGenerator::update', classes)
    assert (claim.qname, claim.prefix, claim.form) == ('hkbClipGenerator::update', 'Tt', 'bare')
    assert S.classify('LthkbClipGenerator::update', classes).prefix == 'Lt'
    # A class that really starts with "Tt" keeps its name.
    assert S.classify('TtReal::go', classes).qname == 'TtReal::go'
    assert S.classify('Tt', classes).qname is None


def test_owner_lookup_prefers_rtti_and_expands_unique_suffixes():
    classes = S.ClassIndex({'Scaleform::GFx::Sprite', 'A::Sprite2', 'X::Dup', 'Y::Dup'},
                           {'Sprite2', 'Lib::Only', 'Scaleform::GFx::Sprite'},
                           {'Foo::Mode'})
    assert classes.owner('Scaleform::GFx::Sprite') == ('Scaleform::GFx::Sprite', 'rtti')
    assert classes.owner('Sprite') == ('Scaleform::GFx::Sprite', 'rtti_expanded')
    assert classes.owner('GFx::Sprite') == ('Scaleform::GFx::Sprite', 'rtti_expanded')
    # The RTTI suffix match wins over the importer's namespace-less spelling.
    assert classes.owner('Sprite2') == ('A::Sprite2', 'rtti_expanded')
    assert classes.owner('Only') == ('Lib::Only', 'importer_expanded')
    assert classes.owner('Dup') == (None, 'ambiguous')
    assert classes.owner('Nope') == (None, 'unknown')
    assert classes.is_type('Foo::Mode') and classes.is_type('GFx::Sprite')
    assert not classes.is_type('Foo::Run')


@pytest.mark.parametrize('qname, expected', [
    ('Foo::Run', ('Foo::Run', 'rtti')),
    ('Bar::Run', ('NS::Bar::Run', 'rtti_expanded')),
    ('Foo::Inner', (None, S.NAMES_TYPE)),
    ('Foo::m_count', (None, S.NAMES_MEMBER)),
    ('Foo::kMax', (None, S.NAMES_MEMBER)),
    ('Nope::Run', (None, S.OWNER_UNKNOWN)),
    ('Foo<int>::Run', (None, S.TEMPLATE)),
])
def test_resolve_name(qname, expected):
    classes = S.ClassIndex({'Foo', 'NS::Bar', 'Foo::Inner'})
    assert S.resolve_name(S.Claim(qname, 'bare', '', ''), classes) == expected


# ------------------------------------------------------- PE / .pdata reading


def test_chained_unwind_fragment_belongs_to_its_function():
    b, _s, f = build_program()
    image = b.image()
    assert image.range_at(f['cold'] + 4)[2] == f['hot']
    assert image.range_at(f['message'] + 4)[:3:2] == (f['message'], f['message'])
    assert image.range_at(f['outside'] + 4) is None


def test_rtti_class_names_and_vtable_slots():
    b, _s, f = build_program()
    image = b.image()
    assert S.rtti_class_names(image) == {'Foo', 'Bar', 'NS::Baz', 'Foo::Nested'}
    slots = S.vtable_slots(image)
    assert slots[f['virtual']] == {'Foo': 0}
    assert slots[f['stream']] == {'Foo': 1}
    assert f['plain'] not in slots


def test_rip_relative_references_are_found_and_confirmed():
    b, s, f = build_program()
    image = b.image()
    sites = S.rip_relative_sites(image, lambda rva: rva == s['shared'])
    assert sorted(sites) == [s['shared']]
    refs = S.string_references(image, sites)[s['shared']]
    assert sorted(r.function for r in refs) == [f['shared1'], f['shared2']]
    assert sorted(r.insn for r in refs) == [f['shared1'] + 4, f['shared2'] + 4]
    assert S.pointers_in_data(image, [s['shared'], s['dataref']]) == {s['dataref']}


# ------------------------------------------------------------- the analysis


@pytest.mark.parametrize('label, verdict', [
    ('message', S.NAMED),
    ('timer', S.NAMED),
    ('virtual', S.NAMED),
    ('expand', S.NAMED),
    ('cold', S.NAMED),
    ('plain', S.BARE_NOT_VIRTUAL),
    ('stream', S.BARE_LABEL),
    ('shared', S.SEVERAL_FUNCTIONS),
    ('alpha', S.FUNCTION_CONFLICT),
    ('beta', S.FUNCTION_CONFLICT),
    ('type', S.NAMES_TYPE),
    ('member', S.NAMES_MEMBER),
    ('call', S.MENTIONS_CALL),
    ('unknown', S.OWNER_UNKNOWN),
    ('outside', S.OUTSIDE_PDATA),
    ('dataref', S.DATA_REF),
    ('same1', S.NAME_REPEATED),
    ('same2', S.NAME_REPEATED),
    ('operator', S.TEMPLATE),
])
def test_string_verdicts(program, label, verdict):
    _analysis, s, _f, verdicts, _named = program
    assert verdicts[s[label]] == verdict


def test_named_functions(program):
    analysis, s, f, _verdicts, named = program
    assert named == {
        f['message']: 'Foo::Load',         # an inlined operator[] assert does not block it
        f['timer']: 'Bar::update',
        f['virtual']: 'Foo::Tick',
        f['expand']: 'NS::Baz::Go',
        f['hot']: 'NS::Baz::Cold',         # named at the function, not the fragment
    }
    evidence = {row.rva: row.evidence for row in analysis.names}
    assert evidence[f['message']] == 'string 0x{:X} "Foo::Load: cannot open %s\\n"'.format(
        s['message'])
    assert evidence[f['virtual']].endswith('; vtable=Foo slot 0')
    counts = analysis.counts()
    assert counts['functions_named'] == 5
    assert counts['function_skip:' + S.FUNCTION_CONFLICT] == 1
    assert counts['function_skip:' + S.NAME_REPEATED] == 2


def test_an_operand_lookalike_inside_another_instruction_blocks_the_string():
    b = Builder()
    target = b.string('Foo::Load: x')
    good = b.function(target)
    # ``mov eax, imm32`` whose immediate starts with a "ModRM 0Dh + disp32"
    # that reaches the string; the sweep decodes it as a ``mov``, so the
    # byte-scan hit is never confirmed -- and the string is not trusted.
    rva = b._function_at
    disp = struct.pack('<i', target - (rva + 6))
    code = bytes.fromhex('B80D') + disp + bytes.fromhex('C3C3')
    b.text[rva - TEXT:rva - TEXT + len(code)] = code
    b.records.append((rva, rva + len(code), b.primary_unwind))
    image = b.image()
    sites = S.rip_relative_sites(image, lambda r: r == target)
    refs = S.string_references(image, sites)[target]
    assert {(r.function, r.insn) for r in refs} == {(good, good + 4), (rva, None)}
    analysis = S.Analysis(image, S.ClassIndex({'Foo'}), vtables={}).run()
    assert [row.verdict for row in analysis.strings] == [S.UNCONFIRMED]
    assert analysis.names == []


# ---------------------------------------------------------------- output


def test_table_format(tmp_path):
    path = tmp_path / 'abc' / 'self_naming.csv'
    sha = 'cd' * 32
    rows = [S.NameRow(0x2000, 'B::f', 'func', 'string 0x10 "B::f: a, b"', (0x10,)),
            S.NameRow(0x1000, 'A::g', 'func', 'string 0x20 "A::g"', (0x20,))]
    S.write_table(str(path), sha, rows)
    raw = path.read_bytes()
    assert b'\r' not in raw
    lines = raw.decode('utf-8').split('\n')
    assert lines[:5] == ['# bgs-name-table v1', '# exe_sha256=' + sha,
                         '# source=self_naming', '# generator=' + S.GENERATOR,
                         'rva,name,kind,evidence']
    assert lines[5] == '0x00001000,A::g,func,"string 0x20 ""A::g"""'
    table = list(csv.DictReader(lines[4:]))
    assert [(r['rva'], r['name'], r['evidence']) for r in table] == [
        ('0x00001000', 'A::g', 'string 0x20 "A::g"'),
        ('0x00002000', 'B::f', 'string 0x10 "B::f: a, b"')]
    assert S.table_path(sha, str(tmp_path)) == os.path.join(
        str(tmp_path), sha[:12], 'self_naming.csv')
    with pytest.raises(ValueError):
        S.write_table(str(path), 'CD' * 32, rows)


def test_table_reads_back_through_the_applier(tmp_path):
    applier = pytest.importorskip('apply_name_table')
    path = tmp_path / 'self_naming.csv'
    S.write_table(str(path), 'cd' * 32, [S.NameRow(0x10, 'Foo::Bar', 'func',
                                                   'string 0x20 "Foo::Bar: x"', ())])
    meta, rows = applier.read_table(str(path))
    assert meta['exe_sha256'] == 'cd' * 32 and meta['source'] == 'self_naming'
    assert rows == [(0x10, 'Foo::Bar', 'func', 'string 0x20 "Foo::Bar: x"')]


def test_long_and_multiline_evidence_is_escaped_and_truncated():
    texts = {0x10: 'A::b: ' + 'x' * 200 + '\n', 0x20: 'A::b: y'}
    evidence = S._evidence([0x10, 0x20], texts)
    assert '\n' not in evidence and evidence.endswith('..." +1 more')
    assert len(evidence) < 140


# ----------------------------------------------------------------- audit


@pytest.mark.parametrize('ours, theirs, verdict', [
    ('Foo::Bar', 'Foo::Bar', S.AGREE),
    ('Bar::f', 'NS::Bar::f', S.AGREE_NAMESPACE),
    ('NS::Bar::f', 'Bar::f', S.AGREE_NAMESPACE),
    ('Foo::Bar', 'Foo::Func12', S.PLACEHOLDER_SAME_CLASS),
    ('Foo::Bar', 'Foo::sub', S.PLACEHOLDER_SAME_CLASS),
    ('A::B::f', 'A__B::Func4', S.PLACEHOLDER_SAME_CLASS),
    ('Foo::Bar', 'Other::Func3', S.PLACEHOLDER_OTHER_CLASS),
    ('Foo::Bar', 'Foo::Baz', S.CONFLICT),
])
def test_audit_verdict(ours, theirs, verdict):
    assert S.audit_verdict(ours, theirs) == verdict


@pytest.mark.parametrize('raw, plain', [
    ('public: virtual void __cdecl CXAPOBase::UnlockForProcess(void)',
     'CXAPOBase::UnlockForProcess'),
    ('hkbClipGenerator::update(hkbContext&,float)', 'hkbClipGenerator::update'),
    ('RE::Actor::Update', 'Actor::Update'),
    ('void __cdecl A<int, float>::f(int) const', 'A<int, float>::f'),
    ('Json::Value::operator[](int)', 'Json::Value::operator[]'),
])
def test_plain_name(raw, plain):
    assert S.plain_name(raw) == plain


def _compact(value):
    return json.dumps(value, separators=(',', ':'))


def _importer(path, sha, symbols, fallback=()):
    """A generated-importer lookalike: the lines the readers parse."""
    lines = [
        "VERSION = 'sf'",
        "VERSION_KEYS = {'sf': ('sf', 'ai'), 'se': ('s', 'si')}",
        "TARGET_MANIFESTS = _json_target.loads('{}')".format(_compact([{'sha256': sha}])),
        'ENUMS = [',
        "    ('Mode', 'RE::Foo::Mode', 4, '/X', []),",
        ']',
        'STRUCTS = [',
        "    ('Foo', 'RE::Foo', 'class', 8, '/X', [], [], True),",
        "    ('U', 'RE::U', 'union', 8, '/X', [], [], False),",
        ']',
        "SYMBOLS = _json_sym.loads('{}')".format(_compact(list(symbols))),
        "FALLBACK_SYMBOLS = _json.loads('{}')".format(_compact(list(fallback))),
    ]
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def test_importer_types_and_names_without_executing(tmp_path):
    sha, other = 'a' * 64, 'b' * 64
    path = tmp_path / 'CommonLibImport_SF.py'
    _importer(path, sha, [
        {'n': 'Foo::Load', 'sf': 0x1000},                                  # manifest-bound
        {'n': 'Foo::Bound', 'sf': 0x2000, 's': 0x2100,
         'target_sha256': {'sf': sha, 's': other}},
        {'n': 'Foo::Elsewhere', 's': 0x3000, 'target_sha256': {'s': other}},
    ], [{'n': 'public: void __cdecl Foo::Fallback(int)', 'sf': 0x4000,
         'target_sha256': sha}])
    classes, types = S.importer_types(str(path))
    assert classes == {'Foo'} and types == {'Foo', 'U', 'Foo::Mode'}
    names = S.importer_names([str(path)], [sha, other])
    assert names[sha] == {0x1000: {'Foo::Load'}, 0x2000: {'Foo::Bound'},
                          0x4000: {'Foo::Fallback'}}
    assert names[other] == {0x2100: {'Foo::Bound'}, 0x3000: {'Foo::Elsewhere'}}


def test_audit_reports_a_name_the_importers_place_elsewhere():
    rows = [S.NameRow(0x10, 'Foo::Load', 'func', '', ()),
            S.NameRow(0x20, 'Foo::Save', 'func', '', ()),
            S.NameRow(0x30, 'Foo::Tick', 'func', '', ()),
            S.NameRow(0x40, 'Foo::Quit', 'func', '', ())]
    names_at = {0x10: {'Foo::Load', 'Foo::Func3'}, 0x20: {'Foo::Func9'},
                0x30: {'Bar::Other'}, 0x99: {'Foo::Save'}}
    verdicts = [(row.name, verdict, theirs) for row, verdict, theirs in
                S.audit(rows, names_at)]
    assert verdicts == [('Foo::Load', S.AGREE, 'Foo::Load'),
                        ('Foo::Save', S.CONFLICT_ELSEWHERE, '0x99'),
                        ('Foo::Tick', S.CONFLICT, 'Bar::Other'),
                        ('Foo::Quit', S.NO_NAME, '')]


# --------------------------------------------------------- end to end


def test_main_writes_the_table_for_a_pe_file(tmp_path, capsys):
    b, _s, f = build_program()
    exe = tmp_path / 'Fixture.exe'
    sha = b.write(exe)
    image = S.PEImage.from_file(str(exe))
    assert image.sha256 == sha and image.image_base == BASE
    assert image.range_at(f['cold'])[2] == f['hot']

    importers = tmp_path / 'importers'
    importers.mkdir()
    _importer(importers / 'CommonLibImport_SF.py', sha,
              [{'n': 'Foo::Load', 'sf': f['message']},
               {'n': 'Bar::Func4', 'sf': f['timer']}])
    out, reports = tmp_path / 'tables', tmp_path / 'reports'
    assert S.main([str(exe), '--out-dir', str(out), '--report-dir', str(reports),
                   '--importer-dir', str(importers)]) == 0
    table = out / sha[:12] / 'self_naming.csv'
    lines = table.read_text(encoding='utf-8').split('\n')
    assert lines[1] == '# exe_sha256=' + sha
    rows = list(csv.DictReader(line for line in lines if line and not line.startswith('#')))
    assert {(int(r['rva'], 16), r['name']) for r in rows} == {
        (f['message'], 'Foo::Load'), (f['timer'], 'Bar::update'),
        (f['virtual'], 'Foo::Tick'), (f['expand'], 'NS::Baz::Go'),
        (f['hot'], 'NS::Baz::Cold')}
    audit = list(csv.DictReader((reports / (sha[:12] + '.audit.csv')).open(encoding='utf-8')))
    assert {r['name']: r['verdict'] for r in audit}['Foo::Load'] == S.AGREE
    assert {r['name']: r['verdict'] for r in audit}['Bar::update'] == S.PLACEHOLDER_SAME_CLASS
    summary = json.loads((reports / 'summary.json').read_text(encoding='utf-8'))
    assert summary[0]['counts']['functions_named'] == 5
    assert 'functions named' in capsys.readouterr().out


def test_staged_executables_prefer_the_unpacked_artifact(tmp_path):
    directory = tmp_path / 'exes' / 'skyrim' / '17104'
    directory.mkdir(parents=True)
    (directory / 'SkyrimSE.exe').write_bytes(b'MZ')
    assert S.staged_executables(str(tmp_path)) == [str(directory / 'SkyrimSE.exe')]
    (directory / 'SkyrimSE.exe.unpacked.exe').write_bytes(b'MZ')
    assert S.staged_executables(str(tmp_path)) == [
        str(directory / 'SkyrimSE.exe.unpacked.exe')]
    assert S.game_of('x/Fallout4VR.exe') == 'f4' and S.game_of('Starfield.exe') == 'starfield'
