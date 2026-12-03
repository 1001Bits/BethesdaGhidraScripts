"""Check generated record sizes against the sizes the executable itself uses.

Generated layouts come straight from clang's record layouts, so they always
agree with the CommonLib headers.  Whether the HEADERS agree with the game is
never checked by the generator.  The executable answers that for every class
with an RTTI vtable, from two kinds of code that hard-code ``sizeof(Class)``:

``deleting_dtor``
    MSVC's scalar deleting destructor (the vtable slot of a virtual
    destructor, normally slot 0) ends in ``if (flags & 1) operator
    delete(this, sizeof(Class))``::

        mov ebx, edx           ; flags
        mov rdi, rcx           ; this
        call Class::~Class
        test bl, 1
        je skip
        mov edx, 0A8h          ; sizeof(Class)
        mov rcx, rdi
        call operator delete(void*, size_t)

``alloc_ctor``
    The engine allocator (``MemoryManager::Allocate(heap, size, align,
    aligned)``, resolved through the Address Library) called with an
    immediate size, whose result then becomes an object of exactly one
    class: the LAST vtable stored at ``[object]`` -- inline, or by the
    constructor the object is passed to (a function whose final store to
    ``[this]`` is that vtable).  A derived class that inlines its own
    constructor stores its vtable after the base constructor returns, so the
    allocation is credited to the derived class, never to the base.

A class's binary size is reported only when every evidence site for that
exact vtable agrees.  Anything unclear -- a vtable store through a pointer
that is no longer tracked, a constructor that stores more than one candidate
vtable, sizes that disagree -- yields no evidence, never a guess.

Verdicts per generated record that maps to an RTTI vtable:
  VERIFIED    the binary size equals the generated size
  MISMATCH    the binary size differs (evidence kind and RVA are reported)
  UNVERIFIED  no evidence, or evidence sites that disagree

The decoder is capstone (``disasm_lite``) plus a small, conservative
register/stack-slot tracker; nothing here executes or opens Ghidra.

Command line (reports land in ``build/evidence/layout_check/``)::

    py scripts/core/layout_binary_check.py               # every staged runtime
    py scripts/core/layout_binary_check.py CommonLibImport_SE
"""
from __future__ import annotations

import argparse
import ast
import bisect
import csv
import importlib.util
import json
import os
import re
import struct
import sys
from collections import Counter, defaultdict, namedtuple
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from vtable_label_check import (  # noqa: E402
    MATCH, ColError, SectionImage, UnsupportedName, compare_label,
    parse_type_descriptor_name, read_vtable_col)

REPO_DIR = os.path.dirname(os.path.dirname(_CORE_DIR))
REPORT_DIR = os.path.join(REPO_DIR, 'build', 'evidence', 'layout_check')

VERIFIED = 'VERIFIED'
MISMATCH = 'MISMATCH'
UNVERIFIED = 'UNVERIFIED'
VERDICTS = (VERIFIED, MISMATCH, UNVERIFIED)

DELETING_DTOR = 'deleting_dtor'
ALLOC_CTOR = 'alloc_ctor'

DESCRIPTION_PREFIX = 'BGS layout check:'

# Instructions an allocation site is followed for, looking for the
# constructor call / inline vtable store.
ALLOC_WINDOW = 96
# A polymorphic object is pointer-aligned; anything else is not ``sizeof``.
_MAX_OBJECT_SIZE = 0x100000

GeneratedRecord = namedtuple(
    'GeneratedRecord', 'full_name size has_vtable record_kind dtor_slot')
Evidence = namedtuple('Evidence', 'kind size rva')
ClassCheck = namedtuple(
    'ClassCheck',
    'class_name generated_size binary_size verdict evidence_kind evidence_rva '
    'evidence_count vtable_rva rtti_name note')


# ---------------------------------------------------------------------------
# Generated importer data (read without executing the importer)
# ---------------------------------------------------------------------------

def _literal(line: str):
    return ast.literal_eval(line.strip().rstrip(','))


def read_importer(path: str) -> Tuple[str, List[GeneratedRecord]]:
    """Return ``(VERSION, records)`` from a generated ``CommonLibImport_*.py``.

    STRUCTS/VTABLES rows are one literal tuple per line
    (``ghidra_import_gen.generate_script``); like ``generated_symbols`` the
    file is parsed with ``ast``, never executed.  ``dtor_slot`` is the
    primary-vtable slot the header declares the destructor in, or None.
    """
    version = None
    structs = []
    dtor_slots: Dict[str, int] = {}
    section = None
    with open(path, encoding='utf-8') as handle:
        for line in handle:
            if section is None:
                if line.startswith('VERSION = '):
                    version = ast.literal_eval(line.split('=', 1)[1].strip())
                elif line.startswith('STRUCTS = ['):
                    section = 'STRUCTS'
                elif line.startswith('VTABLES = ['):
                    section = 'VTABLES'
                elif line.startswith('SYMBOLS = '):
                    break
                continue
            if line.startswith(']'):
                section = None
                continue
            row = _literal(line)
            if section == 'STRUCTS':
                structs.append(row)
            else:
                _name, class_full_name, _size, _category, slots, kind, _sub = row
                if kind != 'primary':
                    continue
                for offset, slot_name, _ret, _params in slots:
                    if slot_name.startswith('~'):
                        dtor_slots.setdefault(class_full_name, offset // 8)
                        break
    if version is None or not structs:
        raise ValueError('{} is not a generated CommonLib importer'.format(path))
    records = [GeneratedRecord(full_name, int(size), bool(has_vtable), kind,
                               dtor_slots.get(full_name))
               for (_name, full_name, kind, size, _category, _fields, _bases,
                    has_vtable) in structs]
    return version, records


def records_from_structs(structs: dict, vtable_structs: Optional[dict] = None
                         ) -> List[GeneratedRecord]:
    """The generator's in-memory ``structs`` dict as ``GeneratedRecord`` rows."""
    dtor_slots: Dict[str, int] = {}
    for vt in (vtable_structs or {}).values():
        if vt.get('vtable_kind', 'primary') != 'primary':
            continue
        for offset, slot_name, _ret, _params in vt.get('slots', ()):
            if slot_name.startswith('~'):
                dtor_slots.setdefault(vt['class_full_name'], offset // 8)
                break
    records = []
    for st in structs.values():
        kind = st.get('record_kind', 'struct')
        if kind == 'namespace':
            continue
        records.append(GeneratedRecord(
            st['full_name'], int(st.get('size') or 0), bool(st.get('has_vtable')),
            kind, dtor_slots.get(st['full_name'])))
    return records


# ---------------------------------------------------------------------------
# PE image: sections, .pdata ranges, RTTI vtables
# ---------------------------------------------------------------------------

class CodeImage(SectionImage):
    """Every file-backed section of a PE32+ image plus its ``.pdata`` ranges."""

    def __init__(self, image_base: int, image_size: int, sections,
                 executable: Iterable[Tuple[int, int]] = (),
                 runtime_functions: Iterable[Tuple[int, int]] = (),
                 sha256: str = '', path: str = ''):
        super().__init__(image_base, image_size, sections)
        self.executable = sorted((int(a), int(b)) for a, b in executable)
        ranges = sorted({(int(a), int(b)) for a, b in runtime_functions if a < b})
        self.range_begins = [a for a, _b in ranges]
        self.range_ends = [b for _a, b in ranges]
        self.function_end = dict(ranges)
        self.sha256 = sha256
        self.path = path

    @classmethod
    def from_file(cls, path: str) -> 'CodeImage':
        try:
            from pe_layout import PELayout
        except ImportError:
            sys.path.append(os.path.join(os.path.dirname(_CORE_DIR), 'commonlibsf'))
            from pe_layout import PELayout
        layout = PELayout.read(path)
        if layout.pointer_size != 8 or layout.machine != 0x8664:
            raise ValueError('layout check requires an AMD64 PE32+: {}'.format(path))
        with open(path, 'rb') as stream:
            data = stream.read()
        sections, executable = [], []
        for section in layout.sections:
            if not section.raw_size:
                continue
            size = min(section.raw_size, section.size)
            sections.append((section.rva,
                             data[section.raw_offset:section.raw_offset + size]))
            if section.executable:
                executable.append((section.rva, section.rva + size))
        return cls(layout.image_base, layout.image_size, sections, executable,
                   _runtime_function_ranges(data, layout), layout.sha256, path)

    def is_code(self, rva: int) -> bool:
        return any(start <= rva < end for start, end in self.executable)

    def containing_range(self, rva: int) -> Optional[Tuple[int, int]]:
        index = bisect.bisect_right(self.range_begins, rva) - 1
        if index >= 0 and rva < self.range_ends[index]:
            return self.range_begins[index], self.range_ends[index]
        return None

    def section_bytes(self):
        """``(rva, bytes, executable)`` per file-backed section."""
        for rva, data in self.sections:
            yield rva, data, self.is_code(rva)


def _runtime_function_ranges(data: bytes, layout) -> List[Tuple[int, int]]:
    """``(begin, end)`` of every ``.pdata`` record, chained fragments included."""
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    opt_off = pe_off + 24
    count = struct.unpack_from('<I', data, opt_off + 108)[0]
    if count <= 3:
        return []
    rva, size = struct.unpack_from('<II', data, opt_off + 112 + 3 * 8)
    section = layout.section_for_rva(rva) if rva else None
    if section is None or size < 12:
        return []
    start = section.raw_offset + rva - section.rva
    blob = data[start:start + min(size, section.raw_size - (rva - section.rva))]
    out = []
    for begin, end, _unwind in struct.iter_unpack('<III', blob[:len(blob) // 12 * 12]):
        if 0 < begin < end <= layout.image_size:
            out.append((begin, end))
    return out


RttiVtable = namedtuple('RttiVtable', 'rva decorated subobject_offset')


def scan_rtti_vtables(image: SectionImage) -> Dict[int, RttiVtable]:
    """Every MSVC x64 vtable in the image, keyed by RVA.

    A CompleteObjectLocator is ``{1, offset, cdOffset, pTypeDescriptor,
    pClassDescriptor, pSelf}`` with ``pSelf`` its own RVA; a vtable is the
    pointer-aligned slot right after a pointer to one.
    """
    import numpy as np

    data_sections = [(rva, data) for rva, data in image.sections
                     if not getattr(image, 'is_code', lambda _r: False)(rva)]
    locators = []
    for rva, data in data_sections:
        words = np.frombuffer(data[:len(data) // 4 * 4], dtype='<u4')
        if len(words) < 6:
            continue
        index = np.nonzero(words[:-5] == 1)[0]
        own = (rva + index * 4).astype(np.uint64)
        locators.extend(int(x) for x in own[words[index + 5] == own])
    if not locators:
        return {}
    wanted = np.array(sorted(image.image_base + rva for rva in locators), dtype='<u8')
    out: Dict[int, RttiVtable] = {}
    for rva, data in data_sections:
        if rva % 8:
            continue
        qwords = np.frombuffer(data[:len(data) // 8 * 8], dtype='<u8')
        for index in np.nonzero(np.isin(qwords, wanted))[0]:
            vtable = rva + int(index) * 8 + 8
            try:
                col = read_vtable_col(image, vtable)
            except ColError:
                continue
            out[vtable] = RttiVtable(vtable, col.decorated_name, col.subobject_offset)
    return out


# ---------------------------------------------------------------------------
# Generated class <-> RTTI vtable
# ---------------------------------------------------------------------------

_STD_SPELLINGS = (
    ('std::uint8_t', 'unsigned char'), ('std::int8_t', 'signed char'),
    ('std::uint16_t', 'unsigned short'), ('std::int16_t', 'short'),
    ('std::uint32_t', 'unsigned int'), ('std::int32_t', 'int'),
    ('std::uint64_t', 'unsigned __int64'), ('std::int64_t', '__int64'),
    ('std::size_t', 'unsigned __int64'), ('std::ptrdiff_t', '__int64'),
)
_ROOT_RE = re.compile(r'(?<![A-Za-z0-9_])RE::')
# MSVC x64 pointer / reference type codes (``PEAV``, ``QEBU``, ``AEAV`` ...).
_POINTER_CODE = re.compile(r'[PQRS]E[ABCD]')
_REFERENCE_CODE = re.compile(r'(?<![PQRS$])AE[ABCD]')
_IDENT_RE = re.compile(r'[A-Za-z_]\w*')
# Spellings that are type keywords, not identifiers, in an undecorated name.
_TYPE_WORDS = frozenset((
    'unsigned', 'signed', 'char', 'short', 'int', 'long', 'float', 'double',
    'bool', 'void', 'wchar_t', 'char8_t', 'char16_t', 'char32_t', '__int8',
    '__int16', '__int32', '__int64', 'const', 'volatile', 'struct', 'class',
    'union', 'enum'))


def _game_spelling(full_name: str) -> str:
    """CommonLib's ``RE::`` namespace does not exist in the game's RTTI."""
    text = _ROOT_RE.sub('', full_name)
    for ours, msvc in _STD_SPELLINGS:
        text = text.replace(ours, msvc)
    return text


def map_records_to_vtables(records: Sequence[GeneratedRecord],
                           vtables: Dict[int, RttiVtable]
                           ) -> Dict[str, RttiVtable]:
    """``{full_name: primary RttiVtable}`` for records the RTTI names.

    A plain ``A::B`` RTTI name maps to the record spelled ``RE::A::B`` (or
    ``A::B`` outside ``RE``) exactly.  A template name maps through
    ``vtable_label_check.compare_label`` and only when the pairing is unique
    in both directions.  A name with two primary vtables (two
    TypeDescriptors that print alike) maps to nothing.
    """
    by_name: Dict[str, List[RttiVtable]] = defaultdict(list)
    for vt in vtables.values():
        if vt.subobject_offset == 0:
            by_name[vt.decorated].append(vt)
    plain: Dict[str, List[RttiVtable]] = defaultdict(list)
    templates: Dict[tuple, List[RttiVtable]] = defaultdict(list)
    for decorated, rows in by_name.items():
        if len(rows) != 1:
            continue
        try:
            tokens = parse_type_descriptor_name(decorated)
        except UnsupportedName:
            continue
        if '?$' not in decorated and all(kind == 'id' for kind, _text in tokens):
            plain['::'.join(text for _kind, text in tokens)].append(rows[0])
        else:
            templates[tuple(text for kind, text in tokens if kind == 'id')].append(rows[0])

    candidates: Dict[str, List[RttiVtable]] = defaultdict(list)
    for record in records:
        if record.record_kind == 'union':
            continue
        spelled = _game_spelling(record.full_name)
        if '<' not in spelled:
            candidates[record.full_name].extend(plain.get(spelled, ()))
            continue
        identifiers = tuple(word for word in _IDENT_RE.findall(spelled)
                            if word not in _TYPE_WORDS)
        for vt in templates.get(identifiers, ()):
            # compare_label ignores pointer/reference spellings: require the
            # same number of them so ``X<T>`` never pairs with ``X<T*>``.
            if (compare_label(spelled, vt.decorated)[0] == MATCH and
                    spelled.count('*') == len(_POINTER_CODE.findall(vt.decorated)) and
                    spelled.count('&') == len(_REFERENCE_CODE.findall(vt.decorated))):
                candidates[record.full_name].append(vt)
    claims = Counter(vt.rva for rows in candidates.values() for vt in rows)
    return {name: rows[0] for name, rows in candidates.items()
            if len(rows) == 1 and claims[rows[0].rva] == 1}


# ---------------------------------------------------------------------------
# x64 decoding and a conservative register / stack-slot tracker
# ---------------------------------------------------------------------------

_GPR = {}
for _canon, _names in {
        'rax': ('eax', 'ax', 'al', 'ah'), 'rbx': ('ebx', 'bx', 'bl', 'bh'),
        'rcx': ('ecx', 'cx', 'cl', 'ch'), 'rdx': ('edx', 'dx', 'dl', 'dh'),
        'rsi': ('esi', 'si', 'sil'), 'rdi': ('edi', 'di', 'dil'),
        'rbp': ('ebp', 'bp', 'bpl'), 'rsp': ('esp', 'sp', 'spl')}.items():
    _GPR[_canon] = (_canon, 64)
    for _sub in _names:
        _GPR[_sub] = (_canon, 32 if _sub.startswith('e') else 8)
for _n in range(8, 16):
    _GPR['r%d' % _n] = ('r%d' % _n, 64)
    _GPR['r%dd' % _n] = ('r%d' % _n, 32)
    _GPR['r%dw' % _n] = ('r%d' % _n, 16)
    _GPR['r%db' % _n] = ('r%d' % _n, 8)
for _sub in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp'):
    _GPR[_sub] = (_GPR[_sub][0], 16)

_VOLATILE = ('rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11')
_FRAME_REGS = ('rsp', 'rbp')
_PREFIXES = {'lock', 'rep', 'repe', 'repne', 'repz', 'repnz', 'bnd', 'notrack',
             'xacquire', 'xrelease'}
_NO_WRITE = {'cmp', 'test', 'bt', 'push', 'nop', 'jmp', 'call', 'ret', 'retn',
             'int3', 'ud2', 'prefetchw', 'prefetcht0', 'prefetcht1',
             'prefetcht2', 'prefetchnta', 'ucomiss', 'ucomisd', 'comiss',
             'comisd', 'ptest', 'clflush', 'mfence', 'lfence', 'sfence',
             'pause'}
_IMPLICIT = {
    'mul': ('rax', 'rdx'), 'div': ('rax', 'rdx'), 'idiv': ('rax', 'rdx'),
    'cdq': ('rdx',), 'cqo': ('rdx',), 'cwd': ('rdx',), 'cdqe': ('rax',),
    'cwde': ('rax',), 'cbw': ('rax',), 'cpuid': ('rax', 'rbx', 'rcx', 'rdx'),
    'rdtsc': ('rax', 'rdx'), 'rdtscp': ('rax', 'rcx', 'rdx'),
    'xgetbv': ('rax', 'rdx'), 'cmpxchg': ('rax',), 'lahf': ('rax',),
    'syscall': ('rax', 'rcx', 'r11'), 'leave': ('rbp',),
}
_STRING_OPS = ('stos', 'movs', 'lods', 'scas', 'cmps')
_MEM_RE = re.compile(r'(?:(\w+) ptr )?(?:\w+:)?\[([^\]]*)\]\Z')

Insn = namedtuple('Insn', 'addr size mnemonic ops')
Mem = namedtuple('Mem', 'width base index disp')

_WIDTHS = {'byte': 8, 'word': 16, 'dword': 32, 'qword': 64}


def _parse_mem(op: str) -> Optional[Mem]:
    match = _MEM_RE.match(op)
    if not match:
        return None
    base = index = None
    disp = 0
    for sign, term in re.findall(r'([+-]?)\s*([^+-]+)', match.group(2)):
        term = term.strip()
        if '*' in term:
            index = term
        elif term in _GPR or term == 'rip':
            if base is None:
                base = term
            else:
                index = term
        else:
            try:
                value = int(term, 0)
            except ValueError:
                return None
            disp += -value if sign == '-' else value
    return Mem(_WIDTHS.get(match.group(1) or '', 0), base, index, disp)


def _imm(op: str) -> Optional[int]:
    try:
        return int(op, 0)
    except ValueError:
        return None


_DISASSEMBLER = None


def _disassembler():
    global _DISASSEMBLER
    if _DISASSEMBLER is None:
        import capstone
        _DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return _DISASSEMBLER


def decode(image: CodeImage, start: int, end: Optional[int] = None,
           limit: int = 0x4000) -> List[Insn]:
    """Decode ``[start, end)``; without ``end`` (a leaf function: no
    ``.pdata`` record) stop at the first return/jump no branch skips over."""
    if not image.is_code(start):
        return []
    span = (end - start) if end else 0x800
    data = image.read(start, span)
    while data is None and span > 16:
        span //= 2
        data = image.read(start, span)
    if data is None:
        return []
    out: List[Insn] = []
    reach = start
    for addr, size, mnemonic, op_str in _disassembler().disasm_lite(data, start):
        words = mnemonic.split()
        while len(words) > 1 and words[0] in _PREFIXES:
            words.pop(0)
        insn = Insn(addr, size, ' '.join(words), op_str.split(', ') if op_str else [])
        out.append(insn)
        if len(out) >= limit:
            break
        target = _branch_target(insn)
        if target is not None and target > reach:
            reach = target
        if end is None and insn.mnemonic in ('ret', 'retn', 'jmp', 'int3') \
                and addr >= reach:
            break
    return out


def _branch_target(insn: Insn) -> Optional[int]:
    if insn.mnemonic.startswith('j') and len(insn.ops) == 1:
        return _imm(insn.ops[0])
    return None


def _written(insn: Insn) -> Tuple[set, set]:
    """Registers and frame bases an instruction may write (over-approximated)."""
    regs, frames = set(), set()
    m, ops = insn.mnemonic, insn.ops
    if m == 'call':
        regs.update(_VOLATILE)
    elif m in ('push', 'pop'):
        frames.add('rsp')
    for name in _IMPLICIT.get(m, ()):
        regs.add(name)
    if m.startswith(_STRING_OPS) and (not ops or not ops[0].startswith('xmm')):
        regs.update(('rax', 'rcx', 'rsi', 'rdi'))
    if m in ('mul', 'imul') and len(ops) == 1:
        regs.update(('rax', 'rdx'))
    if m in ('xchg', 'xadd'):
        for op in ops:
            if op in _GPR:
                regs.add(_GPR[op][0])
    if m not in _NO_WRITE and not m.startswith('j') and ops and ops[0] in _GPR:
        regs.add(_GPR[ops[0]][0])
    if m == 'pop' and ops and ops[0] in _GPR:
        regs.add(_GPR[ops[0]][0])
    for name in list(regs):
        if name in _FRAME_REGS:
            frames.add(name)
    return regs, frames


def _meet(states):
    regs = dict(states[0][0])
    slots = dict(states[0][1])
    for other_regs, other_slots in states[1:]:
        for key in list(regs):
            if other_regs.get(key) != regs[key]:
                del regs[key]
        for key in list(slots):
            if other_slots.get(key) != slots[key]:
                del slots[key]
    return regs, slots


def walk(insns: Sequence[Insn], entry: dict, call_result=None):
    """Yield ``(insn, regs, slots)`` with the state BEFORE each instruction.

    Forward merges intersect the incoming states; a loop head keeps only what
    the loop body (``[head, last back edge]``) never writes.  Code reached by
    no known edge (after a return or an indirect jump) starts empty.
    ``call_result(insn, regs)`` supplies the tag of ``rax`` after a call.
    """
    incoming: Dict[int, List[int]] = defaultdict(list)
    for insn in insns:
        target = _branch_target(insn)
        if target is not None:
            incoming[target].append(insn.addr)
    loop_kills: Dict[int, Tuple[set, set]] = {}
    position = {insn.addr: i for i, insn in enumerate(insns)}
    for target, sources in incoming.items():
        back = [s for s in sources if s >= target]
        if back and target in position:
            regs, frames = set(), set()
            for insn in insns[position[target]:position[max(back)] + 1]:
                r, f = _written(insn)
                regs |= r
                frames |= f
                mem = _parse_mem(insn.ops[0]) if insn.ops else None
                if mem is not None and mem.base in _FRAME_REGS:
                    frames.add(mem.base)
            loop_kills[target] = (regs, frames)

    pending: Dict[int, list] = defaultdict(list)
    regs: dict = dict(entry)
    slots: dict = {}
    live = True
    for insn in insns:
        if insn.addr in incoming:
            states = pending.pop(insn.addr, [])
            if live:
                states.append((regs, slots))
            regs, slots = _meet(states) if states else ({}, {})
            if insn.addr in loop_kills:
                kill_regs, kill_frames = loop_kills[insn.addr]
                regs = {k: v for k, v in regs.items() if k not in kill_regs}
                slots = {k: v for k, v in slots.items() if k[0] not in kill_frames}
        elif not live:
            regs, slots = {}, {}
        live = True
        yield insn, regs, slots
        regs, slots = dict(regs), dict(slots)
        live = _transfer(insn, regs, slots, call_result)
        target = _branch_target(insn)
        if target is not None and target > insn.addr:
            pending[target].append((dict(regs), dict(slots)))


def _is_frame(base: Optional[str], regs: dict) -> bool:
    """``rsp`` always addresses the frame; ``rbp`` only once it was derived
    from ``rsp`` -- MSVC freely uses it as a general register (``this``)."""
    return base == 'rsp' or (base == 'rbp' and regs.get('rbp') == ('frame',))


def _transfer(insn: Insn, regs: dict, slots: dict, call_result) -> bool:
    """Apply one instruction to ``regs``/``slots``; False when control does
    not fall through."""
    m, ops = insn.mnemonic, insn.ops
    if m in ('ret', 'retn', 'int3', 'ud2'):
        return False
    if m == 'jmp':
        return False
    if m.startswith('j'):
        return True
    before = dict(regs)
    kill_regs, kill_frames = _written(insn)
    for name in kill_regs:
        regs.pop(name, None)
    for key in [k for k in slots if k[0] in kill_frames]:
        del slots[key]
    dest_mem = _parse_mem(ops[0]) if ops else None
    if dest_mem is not None and _is_frame(dest_mem.base, before) and m not in _NO_WRITE:
        width = (dest_mem.width or 64) // 8
        for key in [k for k in slots if k[0] == dest_mem.base and
                    k[1] < dest_mem.disp + width and dest_mem.disp < k[1] + 8]:
            del slots[key]
        if (m == 'mov' and dest_mem.width == 64 and dest_mem.index is None and
                len(ops) == 2 and ops[1] in _GPR and _GPR[ops[1]][1] == 64):
            tag = before.get(_GPR[ops[1]][0])
            if tag is not None:
                slots[(dest_mem.base, dest_mem.disp)] = tag
        return True
    if m == 'call':
        if call_result is not None:
            tag = call_result(insn, before)
            if tag is not None:
                regs['rax'] = tag
        return True
    if not ops or ops[0] not in _GPR or len(ops) != 2:
        return True
    dest, width = _GPR[ops[0]]
    src = ops[1]
    if m in ('mov', 'movabs'):
        if src == 'rsp' and width == 64:
            regs[dest] = ('frame',)
        elif src in _GPR:
            tag = before.get(_GPR[src][0])
            if tag is not None and width == 64 and _GPR[src][1] == 64:
                regs[dest] = tag
            elif tag is not None and width == 32 and _GPR[src][1] == 32 and \
                    tag[0] in ('imm', 'flags'):
                regs[dest] = tag if tag[0] == 'flags' else ('imm', tag[1] & 0xFFFFFFFF)
        elif _imm(src) is not None and width in (32, 64):
            value = _imm(src) & ((1 << width) - 1)
            regs[dest] = ('imm', value)
        else:
            mem = _parse_mem(src)
            if (mem is not None and width == 64 and mem.index is None and
                    _is_frame(mem.base, before) and (mem.base, mem.disp) in slots):
                regs[dest] = slots[(mem.base, mem.disp)]
    elif m == 'lea':
        mem = _parse_mem(src)
        if mem is None or mem.index is not None:
            return True
        if mem.base == 'rip':
            regs[dest] = ('addr', insn.addr + insn.size + mem.disp)
        elif _is_frame(mem.base, before):
            regs[dest] = ('frame',)
        elif mem.base in _GPR:
            tag = before.get(_GPR[mem.base][0])
            if tag is None:
                return True
            if tag[0] == 'imm' and width in (32, 64):
                regs[dest] = ('imm', (tag[1] + mem.disp) & ((1 << width) - 1))
            elif width == 64 and tag[0] in ('this', 'obj'):
                regs[dest] = tag if mem.disp == 0 else ('ptr', tag, mem.disp)
    elif m in ('xor', 'sub') and src == ops[0] and width in (32, 64):
        regs[dest] = ('imm', 0)
    elif m == 'and' and _imm(src) == 1 and before.get(dest) == ('flags',):
        regs[dest] = ('flags',)
    elif m == 'xchg' and src in _GPR and width == 64 and _GPR[src][1] == 64:
        other = _GPR[src][0]
        if before.get(other) is not None:
            regs[dest] = before[other]
        if before.get(dest) is not None:
            regs[other] = before[dest]
    return True


def _vtable_store(insn: Insn, regs: dict) -> Optional[Tuple[Optional[tuple], int]]:
    """``(base_tag, vtable_rva)`` for ``mov qword ptr [reg], reg`` whose value
    is a RIP-relative address; None otherwise."""
    if insn.mnemonic != 'mov' or len(insn.ops) != 2:
        return None
    mem = _parse_mem(insn.ops[0])
    if (mem is None or mem.width != 64 or mem.index is not None or mem.disp != 0
            or mem.base is None or mem.base == 'rip'):
        return None
    src = insn.ops[1]
    if src not in _GPR or _GPR[src][1] != 64:
        return None
    tag = regs.get(_GPR[src][0])
    if not tag or tag[0] != 'addr':
        return None
    if _is_frame(mem.base, regs):
        return ('frame',), tag[1]
    return regs.get(_GPR[mem.base][0]), tag[1]


# ---------------------------------------------------------------------------
# Evidence: scalar deleting destructors
# ---------------------------------------------------------------------------

def _is_size(value) -> bool:
    return 8 <= value <= _MAX_OBJECT_SIZE and value % 8 == 0


def function_insns(image: CodeImage, start: int, cache: dict) -> List[Insn]:
    if start not in cache:
        cache[start] = decode(image, start, image.function_end.get(start))
    return cache[start]


def deleting_dtor_size(image: CodeImage, function: int, cache: dict
                       ) -> Optional[Tuple[int, int]]:
    """``(size, deallocator)`` when ``function`` is a scalar deleting
    destructor that frees ``this`` with an immediate size, else None."""
    tested = False
    found = set()
    for insn, regs, _slots in walk(function_insns(image, function, cache),
                                   {'rcx': ('this',), 'rdx': ('flags',)}):
        m, ops = insn.mnemonic, insn.ops
        if m in ('test', 'and', 'bt') and len(ops) == 2 and ops[0] in _GPR and \
                regs.get(_GPR[ops[0]][0]) == ('flags',):
            value = _imm(ops[1])
            if value is not None and ((m == 'bt' and value == 0) or
                                      (m != 'bt' and value & 1)):
                tested = True
        elif m == 'call' and tested and len(ops) == 1:
            target = _imm(ops[0])
            size = regs.get('rdx')
            if target is not None and regs.get('rcx') == ('this',) and \
                    size and size[0] == 'imm':
                found.add((size[1], target))
    sizes = {size for size, _target in found}
    if len(found) != 1 or not _is_size(next(iter(sizes))):
        return None
    return next(iter(found))


def deleting_dtor_evidence(image: CodeImage, vtables: Dict[int, RttiVtable],
                           dtor_slots: Dict[int, Optional[int]], cache: dict
                           ) -> Dict[int, List[Evidence]]:
    """Deleting-destructor evidence per primary vtable RVA.

    ``dtor_slots`` maps a vtable to the slot its header declares the
    destructor in; slot 0 is always tried too.  A deallocator seen in only
    one destructor of the whole image is not trusted.
    """
    raw: Dict[int, List[Tuple[int, int, int]]] = defaultdict(list)
    for vt_rva, header_slot in dtor_slots.items():
        slots = {0} | ({header_slot} if header_slot else set())
        for slot in sorted(slots):
            pointer = image.read(vt_rva + slot * 8, 8)
            if pointer is None:
                continue
            function = struct.unpack('<Q', pointer)[0] - image.image_base
            if not image.is_code(function):
                continue
            result = deleting_dtor_size(image, function, cache)
            if result is not None:
                raw[vt_rva].append((result[0], result[1], function))
    users = Counter(target for rows in raw.values()
                    for _size, target, function in set(rows))
    evidence: Dict[int, List[Evidence]] = {}
    for vt_rva, rows in raw.items():
        kept = sorted({Evidence(DELETING_DTOR, size, function)
                       for size, target, function in rows if users[target] >= 2})
        if kept:
            evidence[vt_rva] = kept
    return evidence


# ---------------------------------------------------------------------------
# Evidence: engine allocations followed by a constructor
# ---------------------------------------------------------------------------

AMBIGUOUS = 'ambiguous'


class CtorAnalyzer:
    """``final_vtable(F)``: the vtable a constructor ``F`` leaves at ``[this]``.

    Returns the primary vtable RVA of the LAST store to ``[this]`` (directly
    or through a callee that receives ``this``), None when ``F`` stores no
    vtable there at all, or ``AMBIGUOUS`` when it stores one that cannot be
    attributed (a secondary vtable at offset 0, or a vtable stored through a
    pointer that is no longer tracked).
    """

    def __init__(self, image: CodeImage, vtables: Dict[int, RttiVtable],
                 cache: dict, depth: int = 12):
        self.image = image
        self.vtables = vtables
        self.cache = cache
        self.depth = depth
        self.memo: Dict[int, object] = {}
        self.active: set = set()

    def final_vtable(self, function: int, depth: int = 0):
        if function in self.memo:
            return self.memo[function]
        if function in self.active or not self.image.is_code(function):
            return None
        if depth > self.depth:
            # A callee chain this deep may still store a vtable: unknown.
            return AMBIGUOUS
        self.active.add(function)
        try:
            result = self._analyze(function, depth)
        finally:
            self.active.discard(function)
        self.memo[function] = result
        return result

    def _analyze(self, function: int, depth: int):
        current = None
        insns = function_insns(self.image, function, self.cache)
        end = self.image.function_end.get(function)

        def call_result(insn, regs):
            target = _imm(insn.ops[0]) if len(insn.ops) == 1 else None
            if target is None or regs.get('rcx') != ('this',):
                return None
            result = self.final_vtable(target, depth + 1)
            return ('this',) if result not in (None, AMBIGUOUS) else None

        for insn, regs, _slots in walk(insns, {'rcx': ('this',)}, call_result):
            store = _vtable_store(insn, regs)
            if store is not None and store[1] in self.vtables:
                base, vt = store
                if base == ('this',):
                    if self.vtables[vt].subobject_offset != 0:
                        return AMBIGUOUS
                    current = vt
                elif base is None:
                    return AMBIGUOUS
                continue
            tail = insn.mnemonic == 'jmp' and len(insn.ops) == 1 and \
                _imm(insn.ops[0]) is not None and not (
                    function <= _imm(insn.ops[0]) < (end or insn.addr + 1))
            if (insn.mnemonic == 'call' or tail) and len(insn.ops) == 1 and \
                    regs.get('rcx') == ('this',):
                target = _imm(insn.ops[0])
                if target is None:
                    continue
                result = self.final_vtable(target, depth + 1)
                if result == AMBIGUOUS:
                    return AMBIGUOUS
                if result is not None:
                    current = result
        return current


class _Site:
    __slots__ = ('rva', 'size', 'events', 'remaining')

    def __init__(self, rva: int, size: int):
        self.rva = rva
        self.size = size
        self.events: List[Tuple[str, int]] = []
        self.remaining = ALLOC_WINDOW


def allocation_sites(image: CodeImage, allocators: Dict[int, str]) -> List[int]:
    """RVAs of ``call rel32`` instructions to any of ``allocators``."""
    import numpy as np

    sites = []
    for rva, data, executable in image.section_bytes():
        if not executable:
            continue
        raw = np.frombuffer(data, dtype=np.uint8)
        if len(raw) < 5:
            continue
        index = np.nonzero(raw[:-4] == 0xE8)[0]
        rel = (raw[index + 1].astype(np.int64) | (raw[index + 2].astype(np.int64) << 8) |
               (raw[index + 3].astype(np.int64) << 16) |
               (raw[index + 4].astype(np.int64) << 24))
        rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
        targets = rva + index + 5 + rel
        hits = np.isin(targets, np.array(sorted(allocators), dtype=np.int64))
        sites.extend(int(rva + i) for i in index[hits])
    return sorted(sites)


def find_allocator_wrappers(image: CodeImage, allocator: int, sites: Sequence[int],
                            tail_sites: Sequence[int], cache: dict) -> Dict[int, str]:
    """Small functions that only forward one argument register as the size
    to ``allocator`` and return its result: ``{function: size_register}``."""
    wrappers: Dict[int, str] = {}
    entry = {name: ('arg', name) for name in ('rcx', 'rdx', 'r8', 'r9')}
    for site in sorted(set(sites) | set(tail_sites)):
        span = image.containing_range(site)
        start = span[0] if span else None
        if start is None or start in wrappers:
            continue
        insns = function_insns(image, start, cache)
        if len(insns) > 24 or start not in image.function_end:
            continue
        size_reg = None
        returns = set()

        def call_result(insn, regs):
            nonlocal size_reg
            if _imm(insn.ops[0]) == allocator and regs.get('rdx', ('',))[0] == 'arg':
                size_reg = regs['rdx'][1]
                return ('wrapped',)
            return None

        for insn, regs, _slots in walk(insns, entry, call_result):
            if insn.mnemonic in ('ret', 'retn'):
                returns.add(regs.get('rax'))
            elif insn.mnemonic == 'jmp' and len(insn.ops) == 1 and \
                    _imm(insn.ops[0]) == allocator:
                tag = regs.get('rdx')
                if tag and tag[0] == 'arg':
                    size_reg = tag[1]
                    returns.add(('wrapped',))
                else:
                    returns.add(None)
        if size_reg and returns == {('wrapped',)}:
            wrappers[start] = size_reg
    return wrappers


def allocation_evidence(image: CodeImage, vtables: Dict[int, RttiVtable],
                        allocators: Dict[int, str], ctors: CtorAnalyzer,
                        cache: dict) -> Dict[int, List[Evidence]]:
    """Allocation evidence per primary vtable RVA."""
    sites = allocation_sites(image, allocators)
    functions = sorted({span[0] for span in map(image.containing_range, sites) if span})
    evidence: Dict[int, List[Evidence]] = defaultdict(list)
    for start in functions:
        for site in _function_allocations(image, start, vtables, allocators, ctors, cache):
            vt = _resolve_site(site, ctors)
            if vt is not None and vt not in (AMBIGUOUS,) and \
                    vtables[vt].subobject_offset == 0:
                evidence[vt].append(Evidence(ALLOC_CTOR, site.size, site.rva))
    return evidence


def _function_allocations(image, start, vtables, allocators, ctors, cache):
    insns = function_insns(image, start, cache)
    open_sites: Dict[int, _Site] = {}
    done: List[_Site] = []

    def owner(tag):
        if tag and tag[0] in ('obj', 'objret') and tag[1] in open_sites:
            return open_sites[tag[1]], tag[0]
        return None, None

    def call_result(insn, regs):
        target = _imm(insn.ops[0]) if len(insn.ops) == 1 else None
        if target in allocators:
            size = regs.get(allocators[target])
            if size and size[0] == 'imm' and _is_size(size[1]):
                open_sites[insn.addr] = _Site(insn.addr, size[1])
                return ('obj', insn.addr)
            return None
        site, _kind = owner(regs.get('rcx'))
        if site is None or target is None:
            return None
        result = ctors.final_vtable(target)
        if result not in (None, AMBIGUOUS):
            return ('obj', site.rva)
        return ('objret', site.rva)

    for insn, regs, _slots in walk(insns, {}, call_result):
        store = _vtable_store(insn, regs)
        if store is not None and store[1] in vtables:
            base, vt = store
            site, kind = owner(base)
            if site is not None:
                site.events.append(('store' if kind == 'obj' else 'store_maybe', vt))
            elif base is None:
                for other in open_sites.values():
                    other.events.append(('foreign', vt))
        elif insn.mnemonic in ('call', 'jmp') and len(insn.ops) == 1:
            site, kind = owner(regs.get('rcx'))
            target = _imm(insn.ops[0])
            if site is not None and target is not None and target not in allocators:
                site.events.append(('call' if kind == 'obj' else 'call_maybe', target))
        for rva in list(open_sites):
            site = open_sites[rva]
            site.remaining -= 1
            if site.remaining <= 0 and rva != insn.addr:
                done.append(open_sites.pop(rva))
    done.extend(open_sites.values())
    return done


def _resolve_site(site: _Site, ctors: CtorAnalyzer):
    current = None
    for kind, value in site.events:
        if kind == 'store':
            current = value
        elif kind in ('call', 'call_maybe'):
            result = ctors.final_vtable(value)
            if result == AMBIGUOUS:
                return AMBIGUOUS
            if result is not None:
                # ``call_maybe``: rcx is the return value of a call that was
                # not recognised as a constructor -- possibly not the object.
                if kind == 'call_maybe' and result != current:
                    return AMBIGUOUS
                current = result
        elif kind == 'store_maybe':
            if current is None or value != current:
                return AMBIGUOUS
        elif kind == 'foreign' and current is not None:
            return AMBIGUOUS
    return current


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------

def _sizes(values) -> str:
    return ' '.join('0x{:X}'.format(v) for v in sorted(values))


def judge(generated_size: int, evidence: Sequence[Evidence]
          ) -> Tuple[str, Optional[int], List[Evidence], str]:
    """``(verdict, binary_size, deciding_evidence, note)`` for one class.

    A deleting destructor states ``sizeof(Class)`` exactly.  An allocation
    is only an UPPER bound: an object that embeds the class as its first
    member (``struct W { TESFullName name; std::uint32_t extra; }``) carries
    the class's vtable at ``[object]`` and is larger.  Hence:

    * destructors that disagree, or an allocation SMALLER than the
      destructor's size: UNVERIFIED;
    * a destructor size: VERIFIED/MISMATCH against it (larger allocations
      are consistent and ignored);
    * allocations only: they must all agree.  Equal to the generated size is
      VERIFIED, smaller is MISMATCH (no real object is that large), larger is
      UNVERIFIED -- it may be an embedding object.
    """
    if not evidence:
        return UNVERIFIED, None, [], 'no size evidence'
    exact = {e.size for e in evidence if e.kind == DELETING_DTOR}
    bounds = {e.size for e in evidence if e.kind == ALLOC_CTOR}
    if len(exact) > 1:
        return UNVERIFIED, None, [], 'deleting destructors disagree: ' + _sizes(exact)
    if exact:
        size = next(iter(exact))
        smaller = {b for b in bounds if b < size}
        if smaller:
            return UNVERIFIED, None, [], 'allocation {} below deleting-destructor size 0x{:X}'.format(
                _sizes(smaller), size)
    elif len(bounds) > 1:
        return UNVERIFIED, None, [], 'allocations disagree: ' + _sizes(bounds)
    else:
        size = next(iter(bounds))
    deciding = [e for e in evidence if e.size == size]
    if generated_size <= 0:
        return UNVERIFIED, None, deciding, 'generated record has no layout; game uses 0x{:X}'.format(size)
    if size == generated_size:
        return VERIFIED, size, deciding, ''
    if not exact and size > generated_size:
        return UNVERIFIED, None, deciding, (
            'only allocated as 0x{:X}: an upper bound (may embed the class)'.format(size))
    return MISMATCH, size, deciding, ''


class LayoutCheckResult:
    def __init__(self, checks: Sequence[ClassCheck], sha256: str,
                 allocator_rva: Optional[int], unmapped_polymorphic: int):
        self.checks = sorted(checks, key=lambda c: c.class_name)
        self.sha256 = sha256
        self.allocator_rva = allocator_rva
        self.unmapped_polymorphic = unmapped_polymorphic

    def counts(self) -> Dict[str, int]:
        counts = Counter(c.verdict for c in self.checks)
        return {verdict: counts.get(verdict, 0) for verdict in VERDICTS}

    def by_class(self) -> Dict[str, ClassCheck]:
        return {c.class_name: c for c in self.checks}

    def summary(self) -> str:
        c = self.counts()
        return ('{} classes with an RTTI vtable: {} VERIFIED, {} MISMATCH, '
                '{} UNVERIFIED ({} polymorphic records without an RTTI vtable '
                'not checked)'.format(len(self.checks), c[VERIFIED], c[MISMATCH],
                                      c[UNVERIFIED], self.unmapped_polymorphic))


def check_image(image: CodeImage, records: Sequence[GeneratedRecord],
                allocator_rva: Optional[int], log=None) -> LayoutCheckResult:
    """Compare ``records`` with the sizes ``image`` uses."""
    vtables = scan_rtti_vtables(image)
    mapping = map_records_to_vtables(records, vtables)
    records_by_name = {r.full_name: r for r in records}
    cache: dict = {}
    dtor_slots = {vt.rva: records_by_name[name].dtor_slot
                  for name, vt in mapping.items()}
    evidence: Dict[int, List[Evidence]] = defaultdict(list)
    for vt_rva, rows in deleting_dtor_evidence(image, vtables, dtor_slots, cache).items():
        evidence[vt_rva].extend(rows)
    if allocator_rva is not None:
        allocators = {allocator_rva: 'rdx'}
        ctors = CtorAnalyzer(image, vtables, cache)
        direct = allocation_sites(image, allocators)
        allocators.update(find_allocator_wrappers(
            image, allocator_rva, direct, _tail_jump_sites(image, allocator_rva), cache))
        for vt_rva, rows in allocation_evidence(image, vtables, allocators,
                                                ctors, cache).items():
            evidence[vt_rva].extend(rows)
        if log:
            log('  allocator 0x{:X}: {} direct call sites, {} wrapper(s)'.format(
                allocator_rva, len(direct), len(allocators) - 1))
    checks = []
    for name, vt in mapping.items():
        record = records_by_name[name]
        rows = sorted(evidence.get(vt.rva, ()), key=lambda e: (e.kind != DELETING_DTOR, e.rva))
        verdict, binary_size, deciding, note = judge(record.size, rows)
        first = deciding[0] if deciding else None
        checks.append(ClassCheck(
            name, record.size, binary_size, verdict,
            ','.join(sorted({e.kind for e in deciding})),
            first.rva if first else None, len(deciding), vt.rva, vt.decorated, note))
    unmapped = sum(1 for r in records if r.has_vtable and r.size > 0
                   and r.full_name not in mapping)
    return LayoutCheckResult(checks, image.sha256, allocator_rva, unmapped)


# Incremental linking (/INCREMENTAL; the Fallout 76 profile build) routes every
# call and vtable slot through the incremental-linking table: one unbroken run
# of 5-byte ``jmp rel32`` stubs (Fallout 76 profile: 280,637 stubs at
# 0x1005-0x157936).  No retail build has a run longer than 65 (Skyrim SE / VR;
# Fallout 4, Starfield and Skyrim AE at most 6).
ILT_MIN_DENSE = 10000


def _rel32(raw, index):
    import numpy as np

    value = (raw[index + 1].astype(np.int64) | (raw[index + 2].astype(np.int64) << 8) |
             (raw[index + 3].astype(np.int64) << 16) | (raw[index + 4].astype(np.int64) << 24))
    return np.where(value >= 1 << 31, value - (1 << 32), value)


def incremental_link_stubs(code_sections, range_begins: Sequence[int],
                           range_ends: Sequence[int],
                           min_dense: Optional[int] = None) -> Dict[int, int]:
    """``{stub RVA: target RVA}`` of the incremental-linking table, else ``{}``.

    ``code_sections`` are ``(rva, bytes)`` of the executable sections.  A
    candidate is a ``jmp rel32`` outside every ``.pdata`` range that jumps
    into an executable section; the table is every unbroken run of candidates
    5 bytes apart that is at least ``min_dense`` long.  Its stubs jump to
    function bodies, also leaf functions without ``.pdata``.  An image with no
    such run gets ``{}`` and is analysed exactly as before.
    """
    import numpy as np

    min_dense = ILT_MIN_DENSE if min_dense is None else min_dense
    code_sections = [(int(rva), data) for rva, data in code_sections]
    begins = np.asarray(range_begins, dtype=np.int64)
    ends = np.asarray(range_ends, dtype=np.int64)
    sources, targets = [], []
    for rva, data in code_sections:
        raw = np.frombuffer(data, dtype=np.uint8)
        if len(raw) < 5:
            continue
        index = np.nonzero(raw[:-4] == 0xE9)[0]
        source = rva + index
        target = source + 5 + _rel32(raw, index)
        into_code = np.zeros(len(target), dtype=bool)
        for start, code in code_sections:
            into_code |= (target >= start) & (target < start + len(code))
        if len(begins):
            slot = np.searchsorted(begins, source, side='right') - 1
            inside = (slot >= 0) & (source < ends[np.maximum(slot, 0)])
        else:
            inside = np.zeros(len(source), dtype=bool)
        keep = into_code & ~inside
        sources.append(source[keep])
        targets.append(target[keep])
    if not sources:
        return {}
    source = np.concatenate(sources)
    target = np.concatenate(targets)
    stubs = {}
    # A run is consecutive grid cells of one residue mod 5; a stray 0xE9
    # inside a stub's rel32 sits on another residue and never joins it.
    for residue in range(5):
        mask = source % 5 == residue
        cells, jumps = source[mask] // 5, target[mask]
        order = np.argsort(cells)
        cells, jumps = cells[order], jumps[order]
        for run in np.split(np.arange(len(cells)), np.nonzero(np.diff(cells) != 1)[0] + 1):
            if len(run) >= min_dense:
                stubs.update(zip((cells[run] * 5 + residue).tolist(), jumps[run].tolist()))
    return stubs


def _tail_jump_sites(image: CodeImage, target: int) -> List[int]:
    import numpy as np

    sites = []
    for rva, data, executable in image.section_bytes():
        if not executable:
            continue
        raw = np.frombuffer(data, dtype=np.uint8)
        index = np.nonzero(raw[:-4] == 0xE9)[0]
        rel = (raw[index + 1].astype(np.int64) | (raw[index + 2].astype(np.int64) << 8) |
               (raw[index + 3].astype(np.int64) << 16) |
               (raw[index + 4].astype(np.int64) << 24))
        rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
        sites.extend(int(rva + i) for i in index[rva + index + 5 + rel == target])
    return sites


# ---------------------------------------------------------------------------
# Runtimes, address libraries, reports
# ---------------------------------------------------------------------------

Runtime = namedtuple('Runtime', 'importer version exe_dir addrlib id_space allocator_id')

# The Skyrim SE/VR and AE ID namespaces are disjoint; the allocator ID of each
# runtime is the one its own CommonLib relocation names
# (CommonLibSSE ``RELOCATION_ID(66859, 68115)``, CommonLibF4
# ``ID::MemoryManager::Allocate`` 2267872, CommonLibF4VR ``RelocationID(652767,
# ...)`` on the OG-keyed VR CSV, CommonLibSF ``ID::MemoryManager::Allocate``).
RUNTIMES = (
    Runtime('CommonLibImport_SE', 'se', ('skyrim', 'se'),
            ('sse', 'version-1-5-97-0.bin'), 'skyrim_se', 66859),
    Runtime('CommonLibImport_AE', 'ae', ('skyrim', 'ae'),
            ('sse', 'versionlib-1-6-1170-0.bin'), 'skyrim_ae', 68115),
    Runtime('CommonLibImport_AE_1_6_640', '16640', ('skyrim', '16640'),
            ('sse', 'versionlib-1-6-640-0.bin'), 'skyrim_ae', 68115),
    Runtime('CommonLibImport_AE_1_7_104', '17104', ('skyrim', '17104'),
            ('sse', 'versionlib-1-7-104-0.bin'), 'skyrim_ae', 68115),
    Runtime('CommonLibImport_VR', 'svr', ('skyrim', 'vr'),
            ('sse', 'version-1-4-15-0.csv'), 'skyrim_se', 66859),
    Runtime('CommonLibImport_CLVR_VR', 'svr', ('skyrim', 'vr'),
            ('sse', 'version-1-4-15-0.csv'), 'skyrim_se', 66859),
    Runtime('CommonLibImport_F4_240', 'f4_240', ('f4', '240'),
            ('f4', 'version-1-11-240-0.bin'), 'f4', 2267872),
    Runtime('CommonLibImport_F4_221', 'f4_221', ('f4', '221'),
            ('f4', 'version-1-11-221-0.bin'), 'f4', 2267872),
    Runtime('CommonLibImport_F4_NG', 'f4_ng', ('f4', 'ng'),
            ('f4', 'version-1-10-984-0.bin'), 'f4', 2267872),
    Runtime('CommonLibImport_CLF4VR_VR', 'f4_vr', ('f4', 'vr'),
            ('f4', 'version-1-2-72-0.csv'), 'f4', 652767),
    # Starfield 1.16.244 is the default importer; 1.16.236 has its own
    # (scripts/commonlibsf/sf_runtimes.py).  Both importers declare VERSION 'sf'.
    Runtime('CommonLibImport_SF', 'sf', ('starfield', '244'),
            ('starfield', 'versionlib-1-16-244-0.bin'), 'starfield', 123792),
    Runtime('CommonLibImport_SF_236', 'sf', ('starfield', 'sf'),
            ('starfield', 'versionlib-1-16-236-0.bin'), 'starfield', 123792),
)


def runtime_for(importer: str) -> Runtime:
    stem = os.path.splitext(os.path.basename(importer))[0]
    for runtime in RUNTIMES:
        if runtime.importer == stem:
            return runtime
    raise KeyError('no layout-check runtime for {}'.format(stem))


def runtime_for_version(version: str) -> Runtime:
    """The runtime of an importer ``VERSION`` (forks such as CLVR share one)."""
    for runtime in RUNTIMES:
        if runtime.version == version:
            return runtime
    raise KeyError('no layout-check runtime for version {}'.format(version))


def staged_executable(runtime: Runtime, repo_dir: str = REPO_DIR) -> Optional[str]:
    """The analyzed executable of a runtime: the Steamless ``.unpacked.exe``
    artifact when one sits next to the packed source, else the source."""
    return staged_executable_in(runtime.exe_dir, repo_dir)


def staged_executable_in(exe_dir: Sequence[str], repo_dir: str = REPO_DIR) -> Optional[str]:
    """``staged_executable`` of an ``exes/<game>/<version>`` directory, also
    one without a runtime here (a game with no headers, such as Fallout 76)."""
    directory = os.path.join(repo_dir, 'exes', *exe_dir)
    if not os.path.isdir(directory):
        return None
    names = sorted(os.listdir(directory))
    unpacked = [n for n in names if n.lower().endswith('.unpacked.exe')]
    sources = [n for n in names if n.lower().endswith('.exe') and n not in unpacked]
    if len(unpacked) == 1:
        return os.path.join(directory, unpacked[0])
    if len(sources) == 1 and not unpacked:
        return os.path.join(directory, sources[0])
    return None


def _load_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def allocator_rva(runtime: Runtime, repo_dir: str = REPO_DIR) -> Optional[int]:
    """Resolve the runtime's allocator ID in its OWN address library."""
    path = os.path.join(repo_dir, 'addresslibrary', *runtime.addrlib)
    if not os.path.isfile(path):
        return None
    scripts = os.path.dirname(_CORE_DIR)
    if runtime.id_space in ('skyrim_se', 'skyrim_ae'):
        module = _load_module('_bgs_layout_sse_addrlib',
                              os.path.join(scripts, 'commonlibsse', 'address_library.py'))
        if path.endswith('.csv'):
            database = module.AddressLibrary.load_csv(path)
        else:
            database = module.AddressLibrary().load_bin(path)
    elif runtime.id_space == 'f4':
        module = _load_module('_bgs_layout_f4_addrlib',
                              os.path.join(scripts, 'commonlibf4', 'address_library.py'))
        if path.endswith('.csv'):
            database = module.F4AddressLibrary.load_csv(path)
        else:
            database = module.F4AddressLibrary().load_bin(path)
    else:
        from versionlib_map import read_versionlib
        database = read_versionlib(path)
    return database.get(runtime.allocator_id)


def check_runtime(runtime: Runtime, records: Sequence[GeneratedRecord],
                  exe_path: Optional[str] = None, repo_dir: str = REPO_DIR,
                  log=print) -> LayoutCheckResult:
    exe_path = exe_path or staged_executable(runtime, repo_dir)
    if exe_path is None:
        raise FileNotFoundError('no staged executable for {}'.format(runtime.importer))
    image = CodeImage.from_file(exe_path)
    allocator = allocator_rva(runtime, repo_dir)
    if allocator is not None and image.function_end.get(allocator) is None:
        log('  allocator ID {} -> 0x{:X} is not a .pdata function start; '
            'allocation evidence disabled'.format(runtime.allocator_id, allocator))
        allocator = None
    return check_image(image, records, allocator, log=log)


def _hex(value) -> str:
    return '' if value is None else '0x{:X}'.format(value)


def write_report(path: str, result: LayoutCheckResult) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(['class', 'generated_size', 'binary_size', 'verdict',
                         'evidence_kind', 'evidence_rva', 'evidence_count',
                         'vtable_rva', 'rtti_name', 'note'])
        for c in result.checks:
            writer.writerow([c.class_name, _hex(c.generated_size), _hex(c.binary_size),
                             c.verdict, c.evidence_kind, _hex(c.evidence_rva),
                             c.evidence_count, _hex(c.vtable_rva), c.rtti_name, c.note])


def describe(check: ClassCheck, sha256: str) -> Optional[str]:
    """The Ghidra description line for one VERIFIED/MISMATCH class."""
    target = (sha256 or '')[:12]
    if check.verdict == VERIFIED:
        return '{} VERIFIED size 0x{:X} against {} ({} at 0x{:X})'.format(
            DESCRIPTION_PREFIX, check.binary_size, target,
            check.evidence_kind, check.evidence_rva)
    if check.verdict == MISMATCH:
        return ('{} MISMATCH: game uses 0x{:X}, header gives 0x{:X} ({} at 0x{:X}, '
                '{} site(s)) against {}').format(
            DESCRIPTION_PREFIX, check.binary_size, check.generated_size,
            check.evidence_kind, check.evidence_rva, check.evidence_count, target)
    return None


def struct_descriptions(result: LayoutCheckResult) -> Dict[str, str]:
    """``{full_name: description}`` for the importer's description hook."""
    out = {}
    for check in result.checks:
        text = describe(check, result.sha256)
        if text:
            out[check.class_name] = text
    return out


def run_importer(importer_path: str, report_dir: str = REPORT_DIR,
                 repo_dir: str = REPO_DIR, log=print) -> Optional[LayoutCheckResult]:
    runtime = runtime_for(importer_path)
    exe_path = staged_executable(runtime, repo_dir)
    if exe_path is None:
        log('{}: no staged executable under exes/{}; skipped'.format(
            runtime.importer, '/'.join(runtime.exe_dir)))
        return None
    version, records = read_importer(importer_path)
    if version != runtime.version:
        raise ValueError('{} declares VERSION {!r}, expected {!r}'.format(
            importer_path, version, runtime.version))
    try:
        shown = os.path.relpath(exe_path, repo_dir)
    except ValueError:              # another drive
        shown = exe_path
    log('{} ({}):'.format(runtime.importer, shown))
    result = check_runtime(runtime, records, exe_path, repo_dir, log=log)
    path = os.path.join(report_dir, runtime.importer + '.csv')
    write_report(path, result)
    log('  ' + result.summary())
    log('  report: {}'.format(path))
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('importers', nargs='*',
                    help='importer names or paths (default: every runtime with '
                         'an importer and a staged executable)')
    ap.add_argument('--report-dir', default=REPORT_DIR)
    args = ap.parse_args(argv)
    scripts_dir = os.path.join(REPO_DIR, 'ghidrascripts')
    targets = args.importers or [r.importer for r in RUNTIMES]
    summary = {}
    for target in targets:
        path = target if target.endswith('.py') else os.path.join(
            scripts_dir, target + '.py')
        if not os.path.isfile(path):
            if args.importers:
                print('{}: importer not found'.format(path))
            continue
        result = run_importer(path, args.report_dir)
        if result is not None:
            summary[runtime_for(path).importer] = dict(
                result.counts(), sha256=result.sha256,
                allocator_rva=_hex(result.allocator_rva),
                unmapped_polymorphic=result.unmapped_polymorphic)
    if summary:
        os.makedirs(args.report_dir, exist_ok=True)
        with open(os.path.join(args.report_dir, 'summary.json'), 'w',
                  encoding='utf-8', newline='\n') as handle:
            json.dump(summary, handle, indent=1, sort_keys=True)
            handle.write('\n')
        print('\n{:<28} {:>9} {:>9} {:>11}'.format(
            'runtime', VERIFIED, MISMATCH, UNVERIFIED))
        for name, row in summary.items():
            print('{:<28} {:>9} {:>9} {:>11}'.format(
                name, row[VERIFIED], row[MISMATCH], row[UNVERIFIED]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
