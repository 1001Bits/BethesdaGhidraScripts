"""Harvest Starfield's own BSReflection type registrations from the executable.

Starfield describes a large part of its data model to its own reflection
system (``BSReflection``; it backs the component database, the ``.cdb``/JSON
serializers and the editor).  Every reflected type is a static object built by
a dynamic initializer at startup:

* ``BSReflection::ClassType`` -- one constructor (the only code that stores
  the ``ClassType`` vtable).  Its descriptor argument holds the type name,
  ``sizeof``, ``alignof``, four lifecycle thunks (construct in place,
  destroy, move-construct, copy-construct), a ``std::vector`` of members ``{name, IType*,
  offset, flags, attributes}`` (stride 0x38), a ``std::vector`` of bases
  ``{IType*, offset}`` and the class attributes.
* ``BSReflection::EnumerationType`` -- one constructor; descriptor = name,
  size, alignment and a ``std::vector`` of constants ``{name, int64 value,
  attributes}`` (stride 0x30).
* every other type (``BasicType`` ``float``/``bool``/..., ``TESFormPointer<
  X*>``, ``BSArrayType<BSTArray<T>>``, ``StdVectorType<...>``, ...) is a
  constant-initialized object in ``.data`` whose vtable's RTTI names the full
  C++ type.  Every ``IType`` starts ``{vtable, u32 size, u16 align, u8 kind,
  u8 flags}``.

The registration code builds each descriptor with straight-line stores of
constants and RIP-relative addresses (inline, or in a builder function that
fills the caller's descriptor).  This module finds every call to the two
constructors (``.pdata`` + ``E8`` scan, confirmed by capstone), evaluates the
calling function from its entry to the call with a small CONCRETE x86-64
evaluator (capstone decoded; registers, stack and the image as bytes; unknown
values tracked as unknown, never guessed) and reads the descriptor the
constructor would receive.  Calls are followed into builders; a call whose
``rdx`` points at a ``{begin, end}`` pair of stack pointers is a
``std::vector`` construction from an initializer list and is modelled (the
engine allocator is never run); a callee that branches on an unknown value is
abandoned with its volatile registers unknown.  A site that does not evaluate
cleanly is reported with its reason, never patched up.

Everything reads the PE file: no Ghidra, no PDB, nothing is written anywhere
but ``build/``.

Outputs (one set per executable, ``<sha12>`` = first 12 hex of its SHA-256):

* ``build/reflection/<sha12>/sf_reflection_layouts.json`` -- types with
  members, offsets, member types and sizes, bases, enum constants, lifecycle
  functions; bound by ``.identity.json`` (``bgs-enrichment-evidence-v2``).
* ``build/evidence/reflection/<sha12>.types.csv`` -- one row per registration
  site (verdict, addresses, counts, the game's own size); ``<sha12>.members.csv``
  one row per member/constant; ``<sha12>.commonlib.csv`` the comparison with
  the CommonLibSF importer and the game's own sizes; ``<sha12>.summary.json``.
* ``build/name_tables/<sha12>/reflection.csv`` -- a ``bgs-name-table v1``
  table (special members reached from exactly one class's lifecycle thunk,
  the two type constructors, labels for the type objects) for
  ``core/apply_name_table.py``, written only when the harvest validates (every
  registration evaluated, every member type resolved, no layout problem, every
  game size equal); nothing is applied here.

Constructor calls through incremental-linking stubs (``jmp`` thunks outside
``.pdata``, as the Creation Kit uses) are followed.

Command line::

    py -3.12 scripts/commonlibsf/sf_reflection_harvest.py
    py -3.12 scripts/commonlibsf/sf_reflection_harvest.py exes/starfield/sf/Starfield.exe   # 1.16.236
"""
from __future__ import annotations

import argparse
import bisect
import csv
import ctypes
import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter, OrderedDict, namedtuple
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_CORE_DIR = os.path.join(os.path.dirname(_HERE), 'core')
if _CORE_DIR not in sys.path:
    sys.path.append(_CORE_DIR)

REPO_DIR = os.path.dirname(os.path.dirname(_HERE))
if _HERE not in sys.path:
    sys.path.append(_HERE)
import sf_runtimes  # noqa: E402

# The default target: Starfield 1.16.244 (sf_runtimes).
DEFAULT_EXE = os.path.join(sf_runtimes.exe_dir_path(sf_runtimes.get(sf_runtimes.DEFAULT_KEY),
                                                    REPO_DIR), 'Starfield.exe')
OUT_DIR = os.path.join(REPO_DIR, 'build', 'reflection')
EVIDENCE_DIR = os.path.join(REPO_DIR, 'build', 'evidence', 'reflection')
IMPORTER = os.path.join(REPO_DIR, 'ghidrascripts', 'CommonLibImport_SF.py')

SCHEMA = 'bgs-sf-reflection/1'
EVIDENCE_KIND = 'sf_reflection_layouts'
LAYOUT_FILE = 'sf_reflection_layouts.json'
# The builds this harvester was validated on (Starfield 1.16.244 and 1.16.236).
VALIDATED_SHA256 = frozenset(sf_runtimes.validated_shas())

CLASS_TYPE_RTTI = '.?AVClassType@BSReflection@@'
ENUM_TYPE_RTTI = '.?AVEnumerationType@BSReflection@@'
BASIC_TYPE_RTTI = '.?AVBasicType@BSReflection@@'
REFLECTION_SCOPE = 'BSReflection@@'

# Descriptor layouts (see the module docstring).
CLASS_DESC_SIZE = 0x80
CLASS_MEMBER_STRIDE = 0x38
CLASS_BASE_STRIDE = 0x10
ENUM_DESC_SIZE = 0x48
ENUM_CONSTANT_STRIDE = 0x30
ATTRIBUTES_EMPTY = (1 << 64) - 1      # attribute list "first entry" sentinel
# The four lifecycle thunks of a class descriptor (desc + 0x10 .. 0x28): each
# tail-jumps to the special member it stands for (default constructor,
# destructor, move constructor -- it clears the source's owning pointers --
# and copy constructor -- it adds references).
LIFECYCLE_SLOTS = ('construct', 'destroy', 'move', 'copy')
MAX_MEMBERS = 4096
MAX_NAME = 512

# Registration verdicts.
OK = 'ok'
NOT_EVALUATED = 'not_evaluated'          # evaluator stopped before the call
BAD_DESCRIPTOR = 'bad_descriptor'        # descriptor fields unknown/invalid
DUPLICATE_OBJECT = 'duplicate_object'    # two registrations, one type object


# ---------------------------------------------------------------------------
# PE image: file-backed bytes, zero-filled virtual tails, .pdata ranges
# ---------------------------------------------------------------------------

class Image:
    """Read-only view of one PE32+ for evaluation.

    ``sections`` are ``(name, rva, virtual_size, data, executable,
    writable)``; bytes past a section's raw data read as zero (``.bss``).
    Addresses are virtual addresses (``image_base + rva``) throughout, so
    pointers stored in ``.data`` compare equal to evaluated values.
    """

    def __init__(self, image_base: int, sections, runtime_functions=(),
                 sha256: str = '', path: str = ''):
        self.image_base = int(image_base)
        self.sections = sorted(sections, key=lambda s: s[1])
        self._starts = [s[1] for s in self.sections]
        self.sha256 = sha256
        self.path = path
        ranges = sorted((int(b), int(e), f) for b, e, f in runtime_functions if b < e)
        self.range_begins = [b for b, _e, _f in ranges]
        self.range_ends = [e for _b, e, _f in ranges]
        self.range_functions = [f for _b, _e, f in ranges]
        self.size_of_image = max((s[1] + max(s[2], len(s[3])) for s in self.sections),
                                 default=0)

    @classmethod
    def from_file(cls, path: str) -> 'Image':
        import hashlib
        from self_naming_strings import (PEImage, Section, _pe_manifest,
                                         read_runtime_functions)

        with open(path, 'rb') as stream:
            data = stream.read()
        manifest = _pe_manifest(data)
        if manifest['machine'] != 0x8664 or manifest['magic'] != 0x20B:
            raise ValueError('reflection harvest requires an AMD64 PE32+: {}'.format(path))
        view = memoryview(data)
        sections = []
        for name, rva, vsize, raw_off, raw_size, chars in manifest['sections']:
            size = min(raw_size, vsize) if vsize else raw_size
            sections.append((name, rva, max(vsize, size), view[raw_off:raw_off + size],
                             bool(chars & 0x20000000), bool(chars & 0x80000000)))
        # The self-naming scanner's PEImage resolves .pdata (chained unwind
        # fragments to their function); it only sees file-backed bytes.
        scanner = PEImage(manifest['image_base'], [
            Section(n, r, d, x, w) for n, r, _v, d, x, w in sections if len(d)])
        functions = read_runtime_functions(scanner, *manifest['exception'])
        return cls(manifest['image_base'], sections, functions,
                   hashlib.sha256(data).hexdigest(), path)

    def section_at(self, rva: int):
        index = bisect.bisect_right(self._starts, rva) - 1
        if index >= 0:
            section = self.sections[index]
            if rva < section[1] + section[2]:
                return section
        return None

    def byte_at_rva(self, rva: int) -> Optional[int]:
        section = self.section_at(rva)
        if section is None:
            return None
        offset = rva - section[1]
        data = section[3]
        return data[offset] if offset < len(data) else 0

    def read(self, rva: int, size: int) -> Optional[bytes]:
        section = self.section_at(rva)
        if section is None or size <= 0 or rva + size > section[1] + section[2]:
            return None
        offset = rva - section[1]
        chunk = bytes(section[3][offset:offset + size])
        return chunk + b'\0' * (size - len(chunk))

    def cstring(self, rva: int, limit: int = MAX_NAME) -> Optional[str]:
        raw = self.read(rva, 1)
        if raw is None:
            return None
        section = self.section_at(rva)
        offset = rva - section[1]
        chunk = bytes(section[3][offset:offset + limit])
        end = chunk.find(b'\0')
        if end <= 0:
            return None
        text = chunk[:end]
        if any(b < 0x20 or b > 0x7E for b in text):
            return None
        return text.decode('ascii')

    def is_executable(self, rva: int) -> bool:
        section = self.section_at(rva)
        return bool(section and section[4])

    def is_file_backed(self, rva: int) -> bool:
        section = self.section_at(rva)
        return bool(section and rva - section[1] < len(section[3]))

    def range_at(self, rva: int):
        index = bisect.bisect_right(self.range_begins, rva) - 1
        if index >= 0 and rva < self.range_ends[index]:
            return (self.range_begins[index], self.range_ends[index],
                    self.range_functions[index])
        return None

    def qword(self, rva: int) -> Optional[int]:
        raw = self.read(rva, 8)
        return struct.unpack('<Q', raw)[0] if raw else None

    def dword(self, rva: int) -> Optional[int]:
        raw = self.read(rva, 4)
        return struct.unpack('<I', raw)[0] if raw else None


# ---------------------------------------------------------------------------
# RTTI: vtable -> decorated type name, decorated -> readable
# ---------------------------------------------------------------------------

def vtable_rtti_name(image: Image, vtable_rva: int) -> Optional[str]:
    """Decorated TypeDescriptor name of the class whose vtable is at ``vtable_rva``."""
    col = image.qword(vtable_rva - 8)
    if not col or col < image.image_base:
        return None
    col -= image.image_base
    if image.dword(col) != 1 or image.dword(col + 0x14) != col:
        return None
    descriptor = image.dword(col + 0xC)
    if descriptor is None:
        return None
    return image.cstring(descriptor + 0x10, 4096)


def object_rtti_name(image: Image, object_rva: int) -> Optional[str]:
    """RTTI name of a constant-initialized object (its first qword is a vtable)."""
    vtable = image.qword(object_rva)
    if not vtable or vtable < image.image_base:
        return None
    return vtable_rtti_name(image, vtable - image.image_base)


_UNDNAME_BUFFER = 4096


def undecorate_type(decorated: str) -> Optional[str]:
    """``'.?AV?$X@H@N@@'`` -> ``'N::X<int>'`` via dbghelp (Windows), else None."""
    if not decorated.startswith('.?A') or os.name != 'nt':
        return None
    try:
        undecorate = ctypes.windll.dbghelp.UnDecorateSymbolName
    except (AttributeError, OSError):
        return None
    buffer = ctypes.create_string_buffer(_UNDNAME_BUFFER)
    symbol = ('??_R0' + decorated[1:] + '@8').encode('ascii')
    if not undecorate(symbol, buffer, _UNDNAME_BUFFER, 0):
        return None
    text = buffer.value.decode('ascii', 'replace')
    text = text.replace(" `RTTI Type Descriptor'", '')
    return tidy_cpp_type(re.sub(r'^(class|struct|union|enum) ', '', text))


def tidy_cpp_type(text: str) -> str:
    """Drop MSVC spelling noise: ``class ``/``struct ``, `` __ptr64``, spaces."""
    text = re.sub(r'\b(class|struct|union|enum) ', '', text)
    text = text.replace(' __ptr64', '').replace(' *', '*').replace(' &', '&')
    text = re.sub(r'\s*,\s*', ',', text)
    text = re.sub(r'>\s+>', '>>', text)
    while '> >' in text:
        text = text.replace('> >', '>>')
    return text.strip()


def template_argument(text: str) -> Optional[str]:
    """``'BSReflection::X<A<B>,C>'`` -> ``'A<B>,C'`` (outermost argument list)."""
    start = text.find('<')
    if start < 0 or not text.endswith('>'):
        return None
    return text[start + 1:-1]


# ---------------------------------------------------------------------------
# Concrete x86-64 evaluator
# ---------------------------------------------------------------------------

class EvalStop(Exception):
    """The evaluator cannot continue the current frame (with a reason)."""


_GPR = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
_VOLATILE = (0, 1, 2, 8, 9, 10, 11)
_NONVOLATILE = (3, 5, 6, 7, 12, 13, 14, 15)
MASK64 = (1 << 64) - 1


def _subregisters() -> Dict[str, Tuple[int, int, int]]:
    """capstone register name -> (GPR index, size in bytes, bit shift)."""
    table = {}
    legacy = {'rax': ('eax', 'ax', 'al', 'ah'), 'rcx': ('ecx', 'cx', 'cl', 'ch'),
              'rdx': ('edx', 'dx', 'dl', 'dh'), 'rbx': ('ebx', 'bx', 'bl', 'bh'),
              'rsp': ('esp', 'sp', 'spl', None), 'rbp': ('ebp', 'bp', 'bpl', None),
              'rsi': ('esi', 'si', 'sil', None), 'rdi': ('edi', 'di', 'dil', None)}
    for index, name in enumerate(_GPR):
        table[name] = (index, 8, 0)
        if name in legacy:
            r32, r16, r8, high = legacy[name]
        else:
            r32, r16, r8, high = name + 'd', name + 'w', name + 'b', None
        table[r32] = (index, 4, 0)
        table[r16] = (index, 2, 0)
        table[r8] = (index, 1, 0)
        if high:
            table[high] = (index, 1, 8)
    return table


_SUBREG = _subregisters()
_VECTOR_RE = re.compile(r'([xyz])mm(\d+)\Z')
_CONDITIONS = {
    'o': lambda f: f['of'], 'no': lambda f: not f['of'],
    'b': lambda f: f['cf'], 'c': lambda f: f['cf'], 'nae': lambda f: f['cf'],
    'ae': lambda f: not f['cf'], 'nb': lambda f: not f['cf'], 'nc': lambda f: not f['cf'],
    'e': lambda f: f['zf'], 'z': lambda f: f['zf'],
    'ne': lambda f: not f['zf'], 'nz': lambda f: not f['zf'],
    'be': lambda f: f['cf'] or f['zf'], 'na': lambda f: f['cf'] or f['zf'],
    'a': lambda f: not f['cf'] and not f['zf'], 'nbe': lambda f: not f['cf'] and not f['zf'],
    's': lambda f: f['sf'], 'ns': lambda f: not f['sf'],
    'p': lambda f: f['pf'], 'pe': lambda f: f['pf'],
    'np': lambda f: not f['pf'], 'po': lambda f: not f['pf'],
    'l': lambda f: f['sf'] != f['of'], 'nge': lambda f: f['sf'] != f['of'],
    'ge': lambda f: f['sf'] == f['of'], 'nl': lambda f: f['sf'] == f['of'],
    'le': lambda f: f['zf'] or f['sf'] != f['of'],
    'ng': lambda f: f['zf'] or f['sf'] != f['of'],
    'g': lambda f: not f['zf'] and f['sf'] == f['of'],
    'nle': lambda f: not f['zf'] and f['sf'] == f['of'],
}
_VECTOR_MOVES = frozenset((
    'movups', 'movaps', 'movdqu', 'movdqa', 'movupd', 'movapd', 'lddqu',
    'vmovups', 'vmovaps', 'vmovdqu', 'vmovdqa', 'vmovupd', 'vmovapd', 'vlddqu',
    'vmovdqu8', 'vmovdqu16', 'vmovdqu32', 'vmovdqu64', 'vmovdqa32', 'vmovdqa64',
    'movq', 'movd', 'vmovq', 'vmovd', 'movss', 'movsd', 'vmovss', 'vmovsd'))
_VECTOR_XORS = frozenset(('pxor', 'vpxor', 'xorps', 'vxorps', 'xorpd', 'vxorpd',
                          'vpxord', 'vpxorq'))

# Synthetic address space of the evaluator.
STACK_TOP = 0x00007FF000100000
STACK_LIMIT = STACK_TOP - 0x00100000
HEAP_BASE = 0x00007E0000000000
RETURN_SENTINEL = 0x00007DFFFFFF0000
MAX_STEPS = 200000            # per evaluated registration function
MAX_CALLEE_STEPS = 50000      # per descended callee
MAX_DEPTH = 2                 # registration function -> builder -> helper
MAX_VECTOR_BYTES = 0x40000


class Machine:
    """Concrete evaluation of one function on top of a read-only image.

    Registers hold ``int`` or ``None`` (unknown); memory is a byte overlay
    over the image (``.bss`` reads zero, the synthetic stack and heap read
    unknown until written).  Flags are a dict or ``None``.
    """

    def __init__(self, image: Image, decoder):
        self.image = image
        self.decoder = decoder
        self.base = image.image_base
        self.regs: List[Optional[int]] = [None] * 16
        self.vec: List[List[Optional[int]]] = [[None] * 32 for _ in range(16)]
        self.flags: Optional[dict] = None
        self.memory: Dict[int, Optional[int]] = {}
        self.heap = HEAP_BASE
        # (return VA, rsp after return, step at entry, callee-saved registers)
        self.frames: List[tuple] = []
        self.steps = 0
        self.notes: Counter = Counter()

    # -- memory ---------------------------------------------------------
    def read_bytes(self, va: Optional[int], size: int) -> List[Optional[int]]:
        if va is None:
            return [None] * size
        out = []
        memory = self.memory
        for address in range(va, va + size):
            if address in memory:
                out.append(memory[address])
                continue
            rva = address - self.base
            if 0 <= rva < self.image.size_of_image:
                out.append(self.image.byte_at_rva(rva))
            else:
                out.append(None)
        return out

    def write_bytes(self, va: Optional[int], values: Sequence[Optional[int]]) -> None:
        if va is None:
            self.notes['write_to_unknown_address'] += 1
            return
        rva = va - self.base
        if 0 <= rva < self.image.size_of_image and self.image.is_executable(rva):
            raise EvalStop('write into code')
        memory = self.memory
        for offset, value in enumerate(values):
            memory[va + offset] = value

    def read_int(self, va: Optional[int], size: int) -> Optional[int]:
        raw = self.read_bytes(va, size)
        if any(b is None for b in raw):
            return None
        return int.from_bytes(bytes(raw), 'little')

    def write_int(self, va: Optional[int], size: int, value: Optional[int]) -> None:
        if value is None:
            self.write_bytes(va, [None] * size)
        else:
            self.write_bytes(va, list((value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')))

    def allocate(self, size: int) -> int:
        address = self.heap
        self.heap += (size + 0x3F) & ~0x3F
        return address

    # -- registers --------------------------------------------------------
    def get_reg(self, name: str) -> Optional[int]:
        index, size, shift = _SUBREG[name]
        value = self.regs[index]
        if value is None:
            return None
        return (value >> shift) & ((1 << (8 * size)) - 1)

    def set_reg(self, name: str, value: Optional[int]) -> None:
        index, size, shift = _SUBREG[name]
        if size == 8:
            self.regs[index] = None if value is None else value & MASK64
        elif size == 4:
            self.regs[index] = None if value is None else value & 0xFFFFFFFF
        else:
            old = self.regs[index]
            if old is None or value is None:
                self.regs[index] = None
            else:
                mask = ((1 << (8 * size)) - 1) << shift
                self.regs[index] = (old & ~mask) | ((value << shift) & mask)

    # -- operands ---------------------------------------------------------
    def address(self, insn, op) -> Optional[int]:
        from capstone import x86

        mem = op.mem
        if mem.segment != 0:
            return None
        total = mem.disp
        if mem.base != 0:
            if mem.base == x86.X86_REG_RIP:
                total += insn.address + insn.size
            else:
                value = self.get_reg(insn.reg_name(mem.base))
                if value is None:
                    return None
                total += value
        if mem.index != 0:
            value = self.get_reg(insn.reg_name(mem.index))
            if value is None:
                return None
            total += value * mem.scale
        return total & MASK64

    def read_op(self, insn, op, size: Optional[int] = None) -> Optional[int]:
        from capstone import x86

        size = size or op.size
        if op.type == x86.X86_OP_IMM:
            return op.imm & ((1 << (8 * size)) - 1)
        if op.type == x86.X86_OP_REG:
            name = insn.reg_name(op.reg)
            if name in _SUBREG:
                return self.get_reg(name)
            vector = _VECTOR_RE.match(name)
            if vector:
                raw = self.vec[int(vector.group(2))][:size]
                if any(b is None for b in raw):
                    return None
                return int.from_bytes(bytes(raw), 'little')
            return None
        if op.type == x86.X86_OP_MEM:
            return self.read_int(self.address(insn, op), size)
        return None

    def write_op(self, insn, op, value: Optional[int], size: Optional[int] = None) -> None:
        from capstone import x86

        size = size or op.size
        if op.type == x86.X86_OP_REG:
            name = insn.reg_name(op.reg)
            if name in _SUBREG:
                self.set_reg(name, value)
                return
            vector = _VECTOR_RE.match(name)
            if vector:
                raw = [None] * size if value is None else list(
                    (value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little'))
                self.set_vector(int(vector.group(2)), raw, insn.mnemonic.startswith('v'))
                return
            raise EvalStop('write to register ' + name)
        if op.type == x86.X86_OP_MEM:
            self.write_int(self.address(insn, op), size, value)
            return
        raise EvalStop('write to immediate')

    def set_vector(self, index: int, raw: Sequence[Optional[int]], vex: bool,
                   zero_to: int = 0) -> None:
        current = self.vec[index]
        new = list(raw) + current[len(raw):]
        if zero_to:
            new[len(raw):zero_to] = [0] * (zero_to - len(raw))
        if vex:
            new[max(len(raw), 16):] = [0] * (32 - max(len(raw), 16))
        self.vec[index] = new[:32]

    def vector_bytes(self, insn, op, size: int) -> List[Optional[int]]:
        from capstone import x86

        if op.type == x86.X86_OP_REG:
            vector = _VECTOR_RE.match(insn.reg_name(op.reg))
            if vector:
                return self.vec[int(vector.group(2))][:size]
            value = self.read_op(insn, op, size)
            return [None] * size if value is None else list(value.to_bytes(size, 'little'))
        if op.type == x86.X86_OP_MEM:
            return self.read_bytes(self.address(insn, op), size)
        return [None] * size

    # -- flags ------------------------------------------------------------
    def set_flags(self, result: Optional[int], size: int, cf=False, of=False) -> None:
        if result is None:
            self.flags = None
            return
        bits = 8 * size
        result &= (1 << bits) - 1
        self.flags = {'zf': result == 0, 'sf': bool(result >> (bits - 1)),
                      'cf': bool(cf), 'of': bool(of),
                      'pf': bin(result & 0xFF).count('1') % 2 == 0}

    def condition(self, code: str) -> bool:
        if self.flags is None:
            raise EvalStop('branch on unknown flags')
        return bool(_CONDITIONS[code](self.flags))

    # -- calls ------------------------------------------------------------
    def clobber_volatile(self) -> None:
        for index in _VOLATILE:
            self.regs[index] = None
        for index in range(6):
            self.vec[index] = [None] * 32
        self.flags = None

    def push(self, value: Optional[int]) -> None:
        rsp = self.regs[4]
        if rsp is None:
            raise EvalStop('unknown rsp')
        rsp = (rsp - 8) & MASK64
        self.regs[4] = rsp
        self.write_int(rsp, 8, value)

    def pop(self) -> Optional[int]:
        rsp = self.regs[4]
        if rsp is None:
            raise EvalStop('unknown rsp')
        value = self.read_int(rsp, 8)
        self.regs[4] = (rsp + 8) & MASK64
        return value

    def _initializer_list(self) -> Optional[Tuple[int, int, int]]:
        """``(destination, begin, end)`` when ``rdx`` points at a ``{begin,
        end}`` pair of stack (or evaluator heap) pointers -- a container built
        from a ``std::initializer_list``."""
        destination, pair = self.regs[1], self.regs[2]
        if destination is None or pair is None:
            return None
        begin, end = self.read_int(pair, 8), self.read_int(pair + 8, 8)
        if begin is None or end is None or not begin <= end or \
                end - begin > MAX_VECTOR_BYTES:
            return None
        if not (_synthetic(begin) and _synthetic(end) and _synthetic(pair)):
            return None
        return destination, begin, end

    def model_call(self, target: Optional[int], next_va: int, depth: int) -> bool:
        """Handle a call without descending; True when handled."""
        listed = self._initializer_list()
        if listed is not None:
            destination, begin, end = listed
            copy = self.allocate(end - begin)
            self.write_bytes(copy, self.read_bytes(begin, end - begin))
            self.write_int(destination, 8, copy)
            self.write_int(destination + 8, 8, copy + end - begin)
            self.write_int(destination + 16, 8, copy + end - begin)
            self.clobber_volatile()
            self.regs[0] = destination
            self.notes['initializer_list'] += 1
            return True
        follower = self.decoder.at(next_va)
        if follower is not None and follower.mnemonic == 'sub' and \
                follower.op_str.replace(' ', '') == 'rsp,rax':
            # ``mov eax, N; call __chkstk; sub rsp, rax``: the probe keeps rax.
            self.notes['stack_probe'] += 1
            return True
        if target is None or depth >= MAX_DEPTH or \
                not self.image.is_executable(target - self.base):
            self.clobber_volatile()
            self.notes['call_not_followed'] += 1
            return True
        return False

    # -- the loop -----------------------------------------------------------
    def run(self, start: int, stop: int, max_steps: int = MAX_STEPS) -> None:
        """Evaluate from ``start`` (VA) until ``rip == stop`` at depth 0."""
        self.regs = [None] * 16
        self.regs[4] = STACK_TOP - 8
        self.write_int(STACK_TOP - 8, 8, RETURN_SENTINEL)
        rip = start
        while True:
            if rip == stop and not self.frames:
                return
            self.steps += 1
            if self.steps > max_steps:
                raise EvalStop('step budget exhausted')
            try:
                if self.frames and self.steps - self.frames[-1][2] > MAX_CALLEE_STEPS:
                    raise EvalStop('callee step budget exhausted')
                rip = self.step(rip)
            except EvalStop as stop_reason:
                if not self.frames:
                    raise
                # The callee would have restored the callee-saved registers.
                return_va, rsp_after, _entry, saved = self.frames.pop()
                self.notes['callee_abandoned: ' + str(stop_reason)] += 1
                self.clobber_volatile()
                for index, value in zip(_NONVOLATILE, saved):
                    self.regs[index] = value
                self.regs[4] = rsp_after
                rip = return_va

    def step(self, rip: int) -> int:
        from capstone import x86

        insn = self.decoder.at(rip)
        if insn is None:
            raise EvalStop('undecodable instruction at 0x{:X}'.format(rip - self.base))
        mnemonic = insn.mnemonic
        ops = insn.operands
        next_va = rip + insn.size
        depth = len(self.frames)

        if mnemonic in ('nop', 'endbr64', 'pause', 'prefetcht0', 'prefetchw',
                        'prefetchnta', 'lfence', 'sfence', 'mfence'):
            return next_va
        if mnemonic == 'vzeroupper':
            for vector in self.vec:
                vector[16:] = [0] * 16
            return next_va
        if mnemonic in ('int3', 'ud2', 'hlt', 'syscall', 'int'):
            raise EvalStop(mnemonic)

        # control flow
        if mnemonic == 'call':
            # Direct and register targets are followed; a call through memory
            # (an import, a vtable slot) never is.
            target = None if ops[0].type == x86.X86_OP_MEM else self.read_op(insn, ops[0], 8)
            if self.model_call(target, next_va, depth):
                return next_va
            self.push(next_va)
            self.frames.append((next_va, self.regs[4] + 8, self.steps,
                                tuple(self.regs[i] for i in _NONVOLATILE)))
            return target
        if mnemonic == 'ret':
            value = self.pop()
            if ops and ops[0].type == x86.X86_OP_IMM:
                self.regs[4] = (self.regs[4] + ops[0].imm) & MASK64
            if not self.frames:
                raise EvalStop('returned before the registration call')
            return_va = self.frames.pop()[0]
            if value != return_va:
                raise EvalStop('return address mismatch')
            return return_va
        if mnemonic == 'jmp':
            if ops[0].type == x86.X86_OP_IMM:
                return ops[0].imm & MASK64
            target = self.read_op(insn, ops[0], 8)
            if ops[0].type == x86.X86_OP_MEM or target is None:
                # tail call through an import / unknown target: acts as a return
                if not self.frames:
                    raise EvalStop('indirect jump at depth 0')
                self.clobber_volatile()
                return self._return_unknown()
            return target
        if mnemonic.startswith('j'):
            code = mnemonic[1:]
            if code in ('rcxz', 'ecxz'):
                value = self.get_reg(code)
                if value is None:
                    raise EvalStop('branch on unknown rcx')
                return ops[0].imm if value == 0 else next_va
            if code not in _CONDITIONS:
                raise EvalStop('unsupported branch ' + mnemonic)
            return ops[0].imm & MASK64 if self.condition(code) else next_va

        self.execute(insn, mnemonic, ops)
        return next_va

    def _return_unknown(self) -> int:
        return_va, rsp_after = self.frames.pop()[:2]
        self.regs[4] = rsp_after
        return return_va

    def execute(self, insn, mnemonic: str, ops) -> None:
        from capstone import x86

        if mnemonic in ('mov', 'movabs'):
            self.write_op(insn, ops[0], self.read_op(insn, ops[1], ops[0].size))
            return
        if mnemonic == 'lea':
            value = self.address(insn, ops[1])
            self.write_op(insn, ops[0], value)
            return
        if mnemonic in ('movzx', 'movsx', 'movsxd'):
            value = self.read_op(insn, ops[1])
            if value is not None and mnemonic != 'movzx':
                bits = 8 * ops[1].size
                if value >> (bits - 1):
                    value -= 1 << bits
            self.write_op(insn, ops[0], value)
            return
        if mnemonic == 'push':
            self.push(self.read_op(insn, ops[0], 8))
            return
        if mnemonic == 'pop':
            self.write_op(insn, ops[0], self.pop(), 8)
            return
        if mnemonic in ('add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb', 'cmp', 'test'):
            self._arith(insn, mnemonic, ops)
            return
        if mnemonic in ('inc', 'dec', 'neg', 'not'):
            size = ops[0].size
            value = self.read_op(insn, ops[0])
            mask = (1 << (8 * size)) - 1
            if value is None:
                result = None
            elif mnemonic == 'inc':
                result = (value + 1) & mask
            elif mnemonic == 'dec':
                result = (value - 1) & mask
            elif mnemonic == 'neg':
                result = (-value) & mask
            else:
                result = (~value) & mask
            self.write_op(insn, ops[0], result)
            if mnemonic != 'not':
                old_cf = self.flags['cf'] if self.flags else None
                cf = bool(value) if mnemonic == 'neg' else old_cf
                if cf is None:
                    self.flags = None
                else:
                    self.set_flags(result, size, cf=cf)
            return
        if mnemonic in ('shl', 'sal', 'shr', 'sar', 'rol', 'ror'):
            self._shift(insn, mnemonic, ops)
            return
        if mnemonic in ('imul', 'mul'):
            self._multiply(insn, mnemonic, ops)
            return
        if mnemonic in ('cdqe', 'cwde', 'cbw'):
            src = {'cdqe': ('eax', 32, 'rax'), 'cwde': ('ax', 16, 'eax'),
                   'cbw': ('al', 8, 'ax')}[mnemonic]
            value = self.get_reg(src[0])
            if value is not None and value >> (src[1] - 1):
                value -= 1 << src[1]
            self.set_reg(src[2], value)
            return
        if mnemonic in ('cdq', 'cqo', 'cwd'):
            src, bits, dst = {'cdq': ('eax', 32, 'edx'), 'cqo': ('rax', 64, 'rdx'),
                              'cwd': ('ax', 16, 'dx')}[mnemonic]
            value = self.get_reg(src)
            self.set_reg(dst, None if value is None else
                         ((1 << bits) - 1 if value >> (bits - 1) else 0))
            return
        if mnemonic == 'xchg':
            first, second = self.read_op(insn, ops[0]), self.read_op(insn, ops[1])
            self.write_op(insn, ops[0], second)
            self.write_op(insn, ops[1], first)
            return
        if mnemonic.startswith('cmov'):
            if self.condition(mnemonic[4:]):
                self.write_op(insn, ops[0], self.read_op(insn, ops[1]))
            elif ops[0].size == 4:
                self.write_op(insn, ops[0], self.read_op(insn, ops[0]))
            return
        if mnemonic.startswith('set') and mnemonic[3:] in _CONDITIONS:
            self.write_op(insn, ops[0], 1 if self.condition(mnemonic[3:]) else 0)
            return
        if mnemonic == 'bt':
            value, bit = self.read_op(insn, ops[0]), self.read_op(insn, ops[1])
            if value is None or bit is None:
                self.flags = None
            else:
                self.flags = dict(self.flags or {'zf': False, 'sf': False, 'of': False,
                                                 'pf': False})
                self.flags['cf'] = bool((value >> (bit % (8 * ops[0].size))) & 1)
            return
        if mnemonic in _VECTOR_MOVES and len(ops) == 2:
            self._vector_move(insn, mnemonic, ops)
            return
        if mnemonic in _VECTOR_XORS:
            self._vector_xor(insn, mnemonic, ops)
            return
        if insn.prefix[0] in (0xF3, 0xF2) and mnemonic.startswith(('stos', 'movs')) \
                and len(ops) == 2 and ops[0].type == x86.X86_OP_MEM:
            self._rep_string(insn, mnemonic, ops)
            return
        self._havoc(insn, ops)

    def _arith(self, insn, mnemonic, ops) -> None:
        size = ops[0].size
        bits = 8 * size
        mask = (1 << bits) - 1
        same_reg = (len(ops) == 2 and ops[0].type == ops[1].type and
                    ops[0].type == 1 and ops[0].reg == ops[1].reg)
        if mnemonic in ('xor', 'sub') and same_reg:
            self.write_op(insn, ops[0], 0)
            self.set_flags(0, size)
            return
        left = self.read_op(insn, ops[0])
        right = self.read_op(insn, ops[1], size)
        carry_in = 0
        if mnemonic in ('adc', 'sbb'):
            if self.flags is None:
                left = None
            else:
                carry_in = int(self.flags['cf'])
        if mnemonic == 'sbb' and same_reg and self.flags is not None:
            result = (-carry_in) & mask
            self.write_op(insn, ops[0], result)
            self.set_flags(result, size, cf=bool(carry_in))
            return
        if left is None or right is None:
            if mnemonic not in ('cmp', 'test'):
                self.write_op(insn, ops[0], None)
            self.flags = None
            return
        sign = 1 << (bits - 1)
        if mnemonic in ('add', 'adc'):
            full = left + right + carry_in
            result = full & mask
            of = bool(~(left ^ right) & (left ^ result) & sign)
            self.set_flags(result, size, cf=full > mask, of=of)
        elif mnemonic in ('sub', 'sbb', 'cmp'):
            full = left - right - carry_in
            result = full & mask
            of = bool((left ^ right) & (left ^ result) & sign)
            self.set_flags(result, size, cf=full < 0, of=of)
        else:
            result = {'and': left & right, 'test': left & right,
                      'or': left | right, 'xor': left ^ right}[mnemonic]
            self.set_flags(result, size)
        if mnemonic not in ('cmp', 'test'):
            self.write_op(insn, ops[0], result)

    def _shift(self, insn, mnemonic, ops) -> None:
        size = ops[0].size
        bits = 8 * size
        mask = (1 << bits) - 1
        value = self.read_op(insn, ops[0])
        count = 1 if len(ops) == 1 else self.read_op(insn, ops[1], ops[1].size)
        if value is None or count is None:
            self.write_op(insn, ops[0], None)
            self.flags = None
            return
        count &= 0x3F if bits == 64 else 0x1F
        if count == 0:
            return
        if mnemonic in ('shl', 'sal'):
            result = (value << count) & mask
            cf = bool((value >> (bits - count)) & 1) if count <= bits else False
        elif mnemonic == 'shr':
            result = value >> count
            cf = bool((value >> (count - 1)) & 1)
        elif mnemonic == 'sar':
            signed = value - (1 << bits) if value >> (bits - 1) else value
            result = (signed >> count) & mask
            cf = bool((signed >> (count - 1)) & 1)
        elif mnemonic == 'rol':
            count %= bits
            result = ((value << count) | (value >> (bits - count))) & mask
            cf = bool(result & 1)
        else:
            count %= bits
            result = ((value >> count) | (value << (bits - count))) & mask
            cf = bool(result >> (bits - 1))
        self.write_op(insn, ops[0], result)
        self.set_flags(result, size, cf=cf)

    def _multiply(self, insn, mnemonic, ops) -> None:
        if len(ops) == 1:
            size = ops[0].size
            bits = 8 * size
            names = {8: ('rax', 'rdx'), 4: ('eax', 'edx'), 2: ('ax', 'dx')}.get(size)
            if names is None:
                self._havoc(insn, ops)
                return
            left, right = self.get_reg(names[0]), self.read_op(insn, ops[0])
            if left is None or right is None:
                self.set_reg(names[0], None)
                self.set_reg(names[1], None)
                self.flags = None
                return
            if mnemonic == 'imul':
                left = left - (1 << bits) if left >> (bits - 1) else left
                right = right - (1 << bits) if right >> (bits - 1) else right
            product = (left * right) & ((1 << (2 * bits)) - 1)
            self.set_reg(names[0], product & ((1 << bits) - 1))
            self.set_reg(names[1], product >> bits)
            self.flags = None
            return
        size = ops[0].size
        bits = 8 * size
        if len(ops) == 2:
            left, right = self.read_op(insn, ops[0]), self.read_op(insn, ops[1])
        else:
            left, right = self.read_op(insn, ops[1]), ops[2].imm
        if left is None or right is None:
            self.write_op(insn, ops[0], None)
        else:
            self.write_op(insn, ops[0], (left * right) & ((1 << bits) - 1))
        self.flags = None

    def _vector_move(self, insn, mnemonic, ops) -> None:
        from capstone import x86

        dst, src = ops
        size = dst.size if dst.type == x86.X86_OP_MEM else src.size
        if dst.type == x86.X86_OP_REG and src.type == x86.X86_OP_REG:
            size = min(dst.size, src.size)
        raw = self.vector_bytes(insn, src, size)
        if dst.type == x86.X86_OP_MEM:
            self.write_bytes(self.address(insn, dst), raw)
            return
        name = insn.reg_name(dst.reg)
        vector = _VECTOR_RE.match(name)
        if vector:
            # loads of a scalar from memory / a GPR zero the rest of the xmm
            zero = 16 if (src.type == x86.X86_OP_MEM or name != insn.reg_name(src.reg)
                          and not _VECTOR_RE.match(insn.reg_name(src.reg))) and size < 16 else 0
            self.set_vector(int(vector.group(2)), raw, mnemonic.startswith('v'), zero)
            return
        self.write_op(insn, dst, None if any(b is None for b in raw)
                      else int.from_bytes(bytes(raw), 'little'))

    def _vector_xor(self, insn, mnemonic, ops) -> None:
        from capstone import x86

        dst = ops[0]
        sources = ops[1:] if len(ops) == 3 else ops
        size = dst.size
        vector = _VECTOR_RE.match(insn.reg_name(dst.reg)) if dst.type == x86.X86_OP_REG else None
        if vector is None:
            self._havoc(insn, ops)
            return
        if all(s.type == x86.X86_OP_REG for s in sources) and \
                sources[0].reg == sources[1].reg:
            raw = [0] * size
        else:
            first = self.vector_bytes(insn, sources[0], size)
            second = self.vector_bytes(insn, sources[1], size)
            raw = [None if a is None or b is None else a ^ b for a, b in zip(first, second)]
        self.set_vector(int(vector.group(2)), raw, mnemonic.startswith('v'))

    def _rep_string(self, insn, mnemonic, ops) -> None:
        unit = {'b': 1, 'w': 2, 'd': 4, 'q': 8}.get(mnemonic[-1])
        count = self.get_reg('rcx')
        destination = self.get_reg('rdi')
        if unit is None or count is None or destination is None or \
                count * unit > MAX_VECTOR_BYTES:
            raise EvalStop('unmodelled ' + mnemonic)
        if mnemonic.startswith('stos'):
            value = self.get_reg({1: 'al', 2: 'ax', 4: 'eax', 8: 'rax'}[unit])
            raw = [None] * unit if value is None else list(value.to_bytes(unit, 'little'))
            self.write_bytes(destination, raw * count)
        else:
            source = self.get_reg('rsi')
            if source is None:
                raise EvalStop('unmodelled ' + mnemonic)
            self.write_bytes(destination, self.read_bytes(source, count * unit))
            self.set_reg('rsi', source + count * unit)
        self.set_reg('rdi', destination + count * unit)
        self.set_reg('rcx', 0)

    def _havoc(self, insn, ops) -> None:
        """An instruction outside the modelled subset: everything it writes
        becomes unknown."""
        from capstone import x86

        try:
            _read, written = insn.regs_access()
        except Exception:  # capstone raises on a few instructions
            written = []
        for reg in written:
            name = insn.reg_name(reg)
            if name in _SUBREG:
                self.set_reg(name, None)
            elif name in ('rflags', 'eflags', 'flags'):
                self.flags = None
            else:
                vector = _VECTOR_RE.match(name or '')
                if vector:
                    self.vec[int(vector.group(2))] = [None] * 32
        if ops and ops[0].type == x86.X86_OP_MEM and insn.mnemonic not in ('cmp', 'test',
                                                                          'ucomiss', 'comiss'):
            self.write_bytes(self.address(insn, ops[0]), [None] * ops[0].size)
        self.flags = None
        self.notes['havoc: ' + insn.mnemonic] += 1


def _synthetic(value: int) -> bool:
    """Inside the evaluator's synthetic stack or heap."""
    return STACK_LIMIT <= value <= STACK_TOP or HEAP_BASE <= value < RETURN_SENTINEL


class Decoder:
    """Cached capstone (detail mode) decoding of image code by VA."""

    def __init__(self, image: Image):
        import capstone

        self.image = image
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True
        self._cache: Dict[int, object] = {}

    def at(self, va: int):
        if va in self._cache:
            return self._cache[va]
        rva = va - self.image.image_base
        insn = None
        if self.image.is_executable(rva):
            raw = self.image.read(rva, 16)
            if raw:
                insn = next(self.cs.disasm(raw, va, 1), None)
        self._cache[va] = insn
        return insn


# ---------------------------------------------------------------------------
# Registrations: constructors, call sites, descriptors
# ---------------------------------------------------------------------------

Registration = namedtuple('Registration', 'kind site function object verdict reason record')


class _ScanView:
    """The scanner helpers of ``self_naming_strings`` on top of an Image."""

    def __init__(self, image: Image):
        from self_naming_strings import Section

        self._image = image
        self.image_base = image.image_base
        self.sections = [Section(n, r, d, x, w) for n, r, _v, d, x, w in image.sections
                         if len(d)]

    def read(self, rva, size):
        return self._image.read(rva, size)

    def range_at(self, rva):
        return self._image.range_at(rva)


def code_references(image: Image, targets: Iterable[int]) -> Dict[int, List[int]]:
    """``{target RVA: [instruction RVA, ...]}`` of RIP-relative operands,
    confirmed by capstone inside their ``.pdata`` range."""
    from self_naming_strings import RangeDecoder, rip_relative_sites

    wanted = set(targets)
    view = _ScanView(image)
    sites = rip_relative_sites(view, wanted=lambda t: t in wanted)
    decoder = RangeDecoder(view)
    out: Dict[int, List[int]] = {t: [] for t in wanted}
    for target, rows in sites.items():
        for site in rows:
            span = image.range_at(site)
            if span is None:
                continue
            insn = decoder.confirm(site, target, span[0], span[1])
            if insn is not None:
                out[target].append(insn)
    return out


def direct_call_sites(image: Image, targets: Iterable[int]) -> Dict[int, List[int]]:
    """``{target RVA: [call RVA, ...]}`` of ``E8 rel32`` calls inside a
    ``.pdata`` range, each decoded by capstone as that call."""
    import capstone
    import numpy as np

    wanted = sorted(set(targets))
    out: Dict[int, List[int]] = {t: [] for t in wanted}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for _name, rva, _v, data, executable, _w in image.sections:
        if not executable or len(data) < 5:
            continue
        raw = np.frombuffer(data, dtype=np.uint8)
        index = np.nonzero(raw[:-4] == 0xE8)[0]
        disp = (raw[index + 1].astype(np.int64) | (raw[index + 2].astype(np.int64) << 8) |
                (raw[index + 3].astype(np.int64) << 16) |
                (raw[index + 4].astype(np.int64) << 24))
        disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
        target = rva + index + 5 + disp
        for wanted_target in wanted:
            for at in index[target == wanted_target].tolist():
                site = rva + at
                if image.range_at(site) is None:
                    continue
                insn = next(cs.disasm(bytes(data[at:at + 5]), site, 1), None)
                if insn is not None and insn.mnemonic == 'call':
                    out[wanted_target].append(site)
    return out


def jump_stubs(image: Image, targets: Iterable[int]) -> Dict[int, List[int]]:
    """``{target RVA: [stub RVA, ...]}``: ``E9 rel32`` jumps to a target that
    lie outside every ``.pdata`` range -- incremental-linking thunks (the
    Creation Kit calls its functions through them)."""
    import capstone
    import numpy as np

    wanted = sorted(set(targets))
    out: Dict[int, List[int]] = {t: [] for t in wanted}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for _name, rva, _v, data, executable, _w in image.sections:
        if not executable or len(data) < 5:
            continue
        raw = np.frombuffer(data, dtype=np.uint8)
        index = np.nonzero(raw[:-4] == 0xE9)[0]
        disp = (raw[index + 1].astype(np.int64) | (raw[index + 2].astype(np.int64) << 8) |
                (raw[index + 3].astype(np.int64) << 16) |
                (raw[index + 4].astype(np.int64) << 24))
        disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
        target = rva + index + 5 + disp
        for wanted_target in wanted:
            for at in index[target == wanted_target].tolist():
                stub = rva + at
                if image.range_at(stub) is not None:
                    continue
                insn = next(cs.disasm(bytes(data[at:at + 5]), stub, 1), None)
                if insn is not None and insn.mnemonic == 'jmp':
                    out[wanted_target].append(stub)
    return out


def type_constructor(image: Image, decorated: str, vtables: Dict[int, str]) -> int:
    """RVA of the one function that stores the vtable of ``decorated``."""
    found = [v for v, name in vtables.items() if name == decorated]
    if len(found) != 1:
        raise ValueError('{}: expected one vtable, found {}'.format(decorated, len(found)))
    refs = code_references(image, found)[found[0]]
    functions = {image.range_at(r)[2] for r in refs}
    if len(functions) != 1 or None in functions:
        raise ValueError('{}: vtable stored by {} functions'.format(decorated, len(functions)))
    return functions.pop()


class DescriptorReader:
    """Reads a descriptor out of a Machine's memory at the constructor call."""

    def __init__(self, machine: Machine, image: Image):
        self.m = machine
        self.image = image
        self.base = image.image_base

    def qword(self, va):
        return self.m.read_int(va, 8)

    def dword(self, va):
        return self.m.read_int(va, 4)

    def word(self, va):
        return self.m.read_int(va, 2)

    def name(self, va) -> Optional[str]:
        pointer = self.qword(va)
        if pointer is None or pointer < self.base:
            return None
        return self.image.cstring(pointer - self.base)

    def image_rva(self, va) -> Optional[int]:
        """The image pointer stored at ``va`` as an RVA (None: unknown or not
        inside the image)."""
        pointer = self.qword(va)
        if pointer is None:
            return None
        rva = pointer - self.base
        return rva if 0 <= rva < self.image.size_of_image else None

    def vector(self, va, stride) -> Optional[List[int]]:
        begin, end = self.qword(va), self.qword(va + 8)
        if begin is None or end is None:
            return None
        if begin == 0 and end == 0:
            return []
        if end < begin or (end - begin) % stride or (end - begin) // stride > MAX_MEMBERS:
            return None
        return list(range(begin, end, stride))

    def has_attributes(self, va) -> Optional[bool]:
        first = self.qword(va + 0x18)
        return None if first is None else first != ATTRIBUTES_EMPTY


def read_class_descriptor(reader: DescriptorReader, desc: int, flags: Optional[int]):
    """``(record, '')`` of a ClassType descriptor, or ``(None, reason)``."""
    name = reader.name(desc)
    size, align = reader.dword(desc + 8), reader.word(desc + 0xC)
    if name is None:
        return None, 'name unknown'
    if size is None or align is None:
        return None, 'size/alignment unknown'
    if align == 0 or align & (align - 1):
        return None, 'alignment {} not a power of two'.format(align)
    lifecycle = OrderedDict()
    for index, slot in enumerate(LIFECYCLE_SLOTS):
        pointer = reader.qword(desc + 0x10 + 8 * index)
        if pointer is None:
            return None, 'lifecycle pointer unknown'
        lifecycle[slot] = pointer - reader.base if pointer else None
    members = reader.vector(desc + 0x30, CLASS_MEMBER_STRIDE)
    bases = reader.vector(desc + 0x48, CLASS_BASE_STRIDE)
    if members is None:
        return None, 'member vector unknown'
    if bases is None:
        return None, 'base vector unknown'
    record = OrderedDict(kind='class', name=name, size=size, align=align,
                         extra=reader.word(desc + 0xE), flags=flags,
                         lifecycle=lifecycle, bases=[], members=[],
                         has_attributes=reader.has_attributes(desc + 0x60))
    for at in bases:
        type_rva, offset = reader.image_rva(at), reader.qword(at + 8)
        if type_rva is None or offset is None:
            return None, 'base entry unknown'
        record['bases'].append(OrderedDict(type_rva=type_rva, offset=offset))
    for at in members:
        member_name = reader.name(at)
        type_rva, offset = reader.image_rva(at + 8), reader.dword(at + 0x10)
        if member_name is None or type_rva is None or offset is None:
            return None, 'member entry unknown'
        record['members'].append(OrderedDict(
            name=member_name, type_rva=type_rva, offset=offset,
            flags=reader.dword(at + 0x14),
            has_attributes=reader.has_attributes(at + 0x18)))
    return record, ''


def read_enum_descriptor(reader: DescriptorReader, desc: int):
    """``(record, '')`` of an EnumerationType descriptor, or ``(None, reason)``."""
    name = reader.name(desc)
    size, align = reader.dword(desc + 8), reader.word(desc + 0xC)
    if name is None:
        return None, 'name unknown'
    if size is None or align is None or size not in (1, 2, 4, 8):
        return None, 'size {} unknown/invalid'.format(size)
    constants = reader.vector(desc + 0x10, ENUM_CONSTANT_STRIDE)
    if constants is None:
        return None, 'constant vector unknown'
    record = OrderedDict(kind='enum', name=name, size=size, align=align, constants=[],
                         has_attributes=reader.has_attributes(desc + 0x28))
    for at in constants:
        constant, value = reader.name(at), reader.qword(at + 8)
        if constant is None or value is None:
            return None, 'constant entry unknown'
        if value >> 63:
            value -= 1 << 64
        record['constants'].append(OrderedDict(
            name=constant, value=value, has_attributes=reader.has_attributes(at + 0x10)))
    return record, ''


def evaluate_registration(image: Image, decoder: Decoder, kind: str, site: int) -> Registration:
    """Evaluate the function holding ``site`` up to the constructor call."""
    span = image.range_at(site)
    function = span[2] if span else None
    if function is None:
        return Registration(kind, site, None, None, NOT_EVALUATED, 'no .pdata function', None)
    machine = Machine(image, decoder)
    base = image.image_base
    try:
        machine.run(base + function, base + site)
    except EvalStop as stop:
        return Registration(kind, site, function, None, NOT_EVALUATED, str(stop), None)
    target, desc = machine.regs[1], machine.regs[2]
    if target is None or not 0 <= target - base < image.size_of_image:
        return Registration(kind, site, function, None, BAD_DESCRIPTOR,
                            'type object unknown', None)
    if desc is None:
        return Registration(kind, site, function, target - base, BAD_DESCRIPTOR,
                            'descriptor pointer unknown', None)
    reader = DescriptorReader(machine, image)
    if kind == 'class':
        flags = machine.regs[8]
        record, reason = read_class_descriptor(
            reader, desc, None if flags is None else flags & 0xFFFFFFFF)
    else:
        record, reason = read_enum_descriptor(reader, desc)
    if record is None:
        return Registration(kind, site, function, target - base, BAD_DESCRIPTOR, reason, None)
    return Registration(kind, site, function, target - base, OK, '', record)


def harvest_registrations(image: Image, vtables: Optional[Dict[int, str]] = None,
                          progress=None) -> Tuple[dict, List[Registration]]:
    """Every ClassType / EnumerationType registration of the executable."""
    vtables = reflection_vtables(image) if vtables is None else vtables
    constructors = OrderedDict(
        (('class', type_constructor(image, CLASS_TYPE_RTTI, vtables)),
         ('enum', type_constructor(image, ENUM_TYPE_RTTI, vtables))))
    stubs = jump_stubs(image, constructors.values())
    entries = {c: [c] + stubs[c] for c in constructors.values()}
    calls = direct_call_sites(image, [e for rows in entries.values() for e in rows])
    decoder = Decoder(image)
    out = []
    for kind, constructor in constructors.items():
        sites = sorted(site for entry in entries[constructor] for site in calls[entry])
        for index, site in enumerate(sites):
            out.append(evaluate_registration(image, decoder, kind, site))
            if progress and index % 100 == 0:
                progress('{} {}/{}'.format(kind, index, len(sites)))
    seen = Counter(r.object for r in out if r.verdict == OK)
    final = []
    for registration in out:
        if registration.verdict == OK and seen[registration.object] > 1:
            registration = registration._replace(verdict=DUPLICATE_OBJECT,
                                                 reason='type object registered twice')
        final.append(registration)
    return constructors, final


# ---------------------------------------------------------------------------
# Type objects: what a member's IType* is
# ---------------------------------------------------------------------------

TypeObject = namedtuple('TypeObject', 'rva vtable rtti kind text size align code origin')

# Non-template IType classes spelled as their C++ type.
_PLAIN_TYPE_TEXT = {
    'BSFixedStringType': 'BSFixedString',
    'ConstCStringType': 'const char*',
    'AnyType': 'BSReflection::Any',
}


def reflection_vtables(image: Image) -> Dict[int, str]:
    """``{vtable RVA: decorated name}`` of every class in the BSReflection
    namespace (including its templates)."""
    import numpy as np

    out = {}
    for _name, rva, _v, data, executable, writable in image.sections:
        if executable or writable or rva % 8:
            continue
        words = np.frombuffer(bytes(data[:len(data) // 8 * 8]), dtype='<u8')
        low, high = image.image_base + rva, image.image_base + rva + len(data)
        for index in np.nonzero((words >= low) & (words < high))[0].tolist():
            col = int(words[index]) - image.image_base
            if image.dword(col) != 1 or image.dword(col + 0x14) != col:
                continue
            vtable = rva + index * 8 + 8
            name = vtable_rtti_name(image, vtable)
            if name and REFLECTION_SCOPE in name and name.startswith('.?AV'):
                out[vtable] = name
    return out


def _short_class(decorated: str) -> str:
    match = re.match(r'\.\?A[VU](?:\?\$)?([A-Za-z_0-9]+)@', decorated)
    return match.group(1) if match else decorated


def describe_type_object(image: Image, rva: int, vtable: int, decorated: str,
                         size, align, code, origin: str) -> TypeObject:
    short = _short_class(decorated)
    if short == 'BasicType':
        pointer = image.qword(rva + 0x10)
        text = image.cstring(pointer - image.image_base) if pointer else None
    elif short in _PLAIN_TYPE_TEXT:
        text = _PLAIN_TYPE_TEXT[short]
    else:
        readable = undecorate_type(decorated)
        text = template_argument(readable) if readable else None
        text = text or readable or decorated
    return TypeObject(rva, vtable, decorated, short, text, size, align, code, origin)


def static_type_objects(image: Image, vtables: Dict[int, str]) -> Dict[int, TypeObject]:
    """Constant-initialized IType objects: a file-backed qword in writable
    data holding a BSReflection vtable."""
    import numpy as np

    wanted = np.array(sorted(image.image_base + v for v in vtables), dtype=np.uint64)
    out = {}
    for _name, rva, _v, data, executable, writable in image.sections:
        if executable or not writable or rva % 8:
            continue
        words = np.frombuffer(bytes(data[:len(data) // 8 * 8]), dtype='<u8')
        for index in np.nonzero(np.isin(words, wanted))[0].tolist():
            obj = rva + index * 8
            vtable = int(words[index]) - image.image_base
            raw = image.read(obj + 8, 8)
            size, align, code = struct.unpack('<IHB', raw[:7])
            out[obj] = describe_type_object(image, obj, vtable, vtables[vtable],
                                            size, align, code, 'static')
    return out


def dynamic_type_objects(image: Image, vtables: Dict[int, str], decoder: Decoder,
                         skip: Iterable[int] = ()) -> Dict[int, TypeObject]:
    """IType objects whose vtable code stores at startup (``lea reg,
    [vtable]`` then ``mov [rip + object], reg``).  Size, alignment and kind
    are read by evaluating the storing function up to the store."""
    from capstone import x86

    skip = set(skip)
    base = image.image_base
    out = {}
    for vtable, sites in code_references(image, [v for v in vtables if v not in skip]).items():
        for site in sites:
            insn = decoder.at(base + site)
            if insn is None or insn.mnemonic != 'lea' or insn.operands[0].type != x86.X86_OP_REG:
                continue
            register = insn.operands[0].reg
            va = base + site + insn.size
            for _ in range(6):
                follower = decoder.at(va)
                if follower is None:
                    break
                ops = follower.operands
                if follower.mnemonic == 'mov' and len(ops) == 2 and \
                        ops[0].type == x86.X86_OP_MEM and ops[0].size == 8 and \
                        ops[0].mem.base == x86.X86_REG_RIP and ops[1].type == x86.X86_OP_REG \
                        and ops[1].reg == register:
                    obj = va + follower.size + ops[0].mem.disp - base
                    out[obj] = _evaluate_dynamic(image, decoder, obj, vtable, vtables[vtable],
                                                 site, va + follower.size)
                    break
                if register in follower.regs_access()[1]:
                    break
                va += follower.size
    return out


def _evaluate_dynamic(image, decoder, obj, vtable, decorated, site, stop_va) -> TypeObject:
    size = align = code = None
    span = image.range_at(site)
    if span and span[2] is not None:
        machine = Machine(image, decoder)
        try:
            machine.run(image.image_base + span[2], stop_va)
            size = machine.read_int(image.image_base + obj + 8, 4)
            align = machine.read_int(image.image_base + obj + 0xC, 2)
            code = machine.read_int(image.image_base + obj + 0xE, 1)
        except EvalStop:
            pass
    return describe_type_object(image, obj, vtable, decorated, size, align, code, 'dynamic')


class TypeIndex:
    """Type object RVA -> (kind, C++ text, size) for registered and IType objects."""

    def __init__(self, registrations: Sequence[Registration], objects: Dict[int, TypeObject]):
        self.registered = {r.object: r.record for r in registrations if r.verdict == OK}
        self.objects = objects

    def describe(self, rva: int) -> Tuple[str, str, Optional[int]]:
        record = self.registered.get(rva)
        if record is not None:
            return record['kind'], record['name'], record['size']
        obj = self.objects.get(rva)
        if obj is not None:
            return obj.kind, obj.text, obj.size
        return 'unresolved', 'type@0x{:X}'.format(rva), None


# ---------------------------------------------------------------------------
# Layouts, consistency checks
# ---------------------------------------------------------------------------

ThunkInfo = namedtuple('ThunkInfo', 'target zero_fill')


def follow_stubs(image: Image, decoder: Decoder, rva: int, hops: int = 4) -> int:
    """The function an incremental-linking stub chain (``jmp rel32`` outside
    ``.pdata``) ends at; ``rva`` itself when it is no such stub."""
    for _ in range(hops):
        if image.range_at(rva) is not None:
            break
        insn = decoder.at(image.image_base + rva)
        if insn is None or insn.mnemonic != 'jmp' or insn.operands[0].type != 2:
            break
        rva = insn.operands[0].imm - image.image_base
    return rva
THUNK_WINDOW = 24


def lifecycle_thunk(image: Image, decoder: Decoder, rva: Optional[int]) -> ThunkInfo:
    """What a lifecycle thunk does before it hands over.

    ``target``: the function a straight-line thunk ends by jumping to (the
    special member itself), None when it returns or branches (its body is
    inline).  ``zero_fill``: the size a construct thunk clears first (``xor
    edx, edx; mov r8d, N; call memset``) -- at most ``sizeof``; the compiler
    stops it at the last byte the constructor does not store itself.
    """
    if not rva:
        return ThunkInfo(None, None)
    # The thunk itself is never skipped as a stub: a jmp-only lifecycle
    # thunk is a leaf without .pdata, exactly like a linker stub.  Only the
    # jump target is followed through stub chains.
    va = image.image_base + rva
    zero_edx = False
    zero_fill = pending = None
    for _ in range(THUNK_WINDOW):
        insn = decoder.at(va)
        if insn is None or insn.mnemonic == 'ret' or                 insn.mnemonic.startswith('j') and insn.mnemonic != 'jmp':
            break
        text = insn.op_str.replace(' ', '')
        if insn.mnemonic == 'jmp':
            if insn.operands[0].type == 2:  # X86_OP_IMM
                target = follow_stubs(image, decoder, insn.operands[0].imm - image.image_base)
                span = image.range_at(target)
                if span and span[0] == target:
                    return ThunkInfo(target, zero_fill)
            break
        if insn.mnemonic == 'xor' and text == 'edx,edx':
            zero_edx = True
        elif insn.mnemonic == 'mov' and text.startswith('r8d,') and zero_edx:
            try:
                pending = int(text[4:], 0)
            except ValueError:
                pending = None
        elif insn.mnemonic == 'call':
            if pending is not None and zero_fill is None:
                zero_fill = pending
            pending = None
        va += insn.size
    return ThunkInfo(None, zero_fill)


def build_types(image: Image, decoder: Decoder, registrations: Sequence[Registration],
                index: TypeIndex) -> List[OrderedDict]:
    """The output type records (registered classes and enums) with every
    member's type and size resolved and the layout checked."""
    out = []
    for r in registrations:
        if r.verdict != OK:
            continue
        record = r.record
        entry = OrderedDict(kind=record['kind'], name=record['name'],
                            object_rva=_hex(r.object), size=record['size'],
                            align=record['align'])
        entry['registration'] = OrderedDict(site_rva=_hex(r.site),
                                            function_rva=_hex(r.function))
        if record['kind'] == 'enum':
            entry['constants'] = [OrderedDict(name=c['name'], value=c['value'])
                                  for c in record['constants']]
            entry['checks'] = _enum_checks(record)
            out.append(entry)
            continue
        entry['flags'] = record['flags']
        entry['extra'] = record['extra']
        entry['lifecycle'] = OrderedDict((k, _hex(v)) for k, v in record['lifecycle'].items())
        thunks = OrderedDict((k, lifecycle_thunk(image, decoder, v))
                             for k, v in record['lifecycle'].items())
        entry['lifecycle_targets'] = OrderedDict((k, _hex(t.target)) for k, t in thunks.items())
        entry['construct_zero_fill'] = thunks['construct'].zero_fill
        entry['bases'] = []
        for base in record['bases']:
            kind, text, size = index.describe(base['type_rva'])
            entry['bases'].append(OrderedDict(type=text, type_kind=kind,
                                              type_rva=_hex(base['type_rva']),
                                              offset=base['offset'], size=size))
        entry['members'] = []
        for member in record['members']:
            kind, text, size = index.describe(member['type_rva'])
            entry['members'].append(OrderedDict(name=member['name'], offset=member['offset'],
                                                size=size, type=text, type_kind=kind,
                                                type_rva=_hex(member['type_rva']),
                                                flags=member['flags']))
        entry['checks'] = _class_checks(entry)
        out.append(entry)
    return out


def _class_checks(entry) -> List[str]:
    problems = []
    size = entry['size']
    spans = [(b['offset'], b['size'], 'base ' + b['type']) for b in entry['bases']]
    spans += [(m['offset'], m['size'], m['name']) for m in entry['members']]
    for offset, span, label in spans:
        if span is None:
            problems.append('size unknown: ' + label)
        elif offset + span > size:
            problems.append('past end: {} 0x{:X}+0x{:X} > 0x{:X}'.format(label, offset, span, size))
    known = sorted((o, s, l) for o, s, l in spans if s)
    for (o1, s1, l1), (o2, _s2, l2) in zip(known, known[1:]):
        if o2 < o1 + s1 and s1:
            problems.append('overlap: {} 0x{:X} and {} 0x{:X}'.format(l1, o1, l2, o2))
    if entry['construct_zero_fill'] is not None and entry['construct_zero_fill'] > size:
        problems.append('construct zero-fills 0x{:X} > size'.format(entry['construct_zero_fill']))
    return problems


def _enum_checks(record) -> List[str]:
    bits = 8 * record['size']
    problems = []
    for constant in record['constants']:
        value = constant['value']
        if not -(1 << (bits - 1)) <= value < (1 << bits):
            problems.append('value out of range: {}={}'.format(constant['name'], value))
    names = Counter(c['name'] for c in record['constants'])
    problems += ['duplicate constant: ' + n for n, c in names.items() if c > 1]
    return problems


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else '0x{:X}'.format(value)


# ---------------------------------------------------------------------------
# Comparison with CommonLibSF and the game's own object sizes
# ---------------------------------------------------------------------------

_FILLER_FIELD = re.compile(r'(unk|pad|_pad|__pad|unknown)[0-9A-Fa-f_]*\Z')
_VTABLE_FIELD = re.compile(r'__vftable')
_NAME_PREFIX = re.compile(r'\A(m_|p|b|f|i|u|s|e|k)(?=[A-Z])')

# Member verdicts.
AGREE = 'agree'                      # a CommonLibSF field at the offset, same size
AGREE_PADDING = 'agree_padding'      # same offset, CommonLibSF wider into padding only
SIZE_DIFFERS = 'size_differs'        # a field at the offset, other size
UNNAMED_IN_COMMONLIB = 'unnamed_in_commonlib'   # only unkXX/padXX bytes there
INSIDE_FIELD = 'inside_field'        # inside a larger CommonLibSF field
STRADDLES = 'straddles'              # CommonLibSF fields cross the member's bounds
PAST_COMMONLIB_END = 'past_commonlib_end'
NOT_IN_COMMONLIB = 'not_in_commonlib'


def load_commonlib(path: str) -> dict:
    """CommonLibSF layouts: a ``layout_baseline`` snapshot (.json) or the
    generated importer itself (read, never executed)."""
    import layout_baseline

    if path.endswith('.json'):
        return layout_baseline.load_snapshot(path)
    return layout_baseline.snapshot(path)


def game_sizes(types: Sequence[OrderedDict], exe_path: str, log=None
               ) -> Tuple[Dict[str, Tuple[int, str]], Dict[str, int]]:
    """``({class name: (sizeof, evidence)}, {class name: vtable RVA})``.

    The sizes are what the executable's own code proves for every reflected
    class with an RTTI vtable (``layout_binary_check``: deleting destructors
    and engine allocations, all sites agreeing); the second map holds every
    class the checker maps to a primary RTTI vtable (the polymorphic ones).
    """
    import layout_binary_check as checker

    records = [checker.GeneratedRecord(commonlib_key(t['name']), t['size'], True, 'class', None)
               for t in types if t['kind'] == 'class']
    runtime = checker.runtime_for('CommonLibImport_SF')
    # The engine allocator is resolved in the executable's OWN version
    # library; without one only the deleting destructors are evidence.
    library = version_library(exe_path)
    runtime = runtime._replace(addrlib=('starfield', library or 'missing-versionlib.bin'))
    result = checker.check_runtime(runtime, records, exe_path, log=log or (lambda *_a: None))
    out, vtables = {}, {}
    for check in result.checks:
        name = check.class_name[len('RE::'):]
        vtables[name] = check.vtable_rva
        if check.binary_size is not None:
            out[name] = (check.binary_size, '{} {}x at 0x{:X}'.format(
                check.evidence_kind, check.evidence_count, check.evidence_rva or 0))
    return out, vtables


def pe_version_text(exe_path: str) -> Optional[str]:
    from pe_version import get_pe_version

    version = get_pe_version(exe_path)
    return '.'.join(str(v) for v in (tuple(version) + (0, 0, 0, 0))[:4]) if version else None


def version_library(exe_path: str) -> Optional[str]:
    """``versionlib-<a>-<b>-<c>-<d>.bin`` of the executable's PE version, when
    the repository has it (``addresslibrary/starfield``)."""
    version = pe_version_text(exe_path)
    if not version or os.path.basename(exe_path).lower() != 'starfield.exe':
        return None
    name = 'versionlib-{}.bin'.format(version.replace('.', '-'))
    path = os.path.join(REPO_DIR, 'addresslibrary', 'starfield', name)
    return name if os.path.isfile(path) else None


def commonlib_key(name: str) -> str:
    return 'RE::' + name


def same_member_name(ours: str, theirs: str) -> bool:
    """``pTrackedActorValue`` ~ ``trackedActorValue``, ``SpellItems`` ~ ``spellItems``."""
    def norm(text):
        return re.sub(r'[^a-z0-9]', '', _NAME_PREFIX.sub('', text).lower())
    return bool(ours and theirs) and norm(ours) == norm(theirs)


def compare_member(offset: int, size: Optional[int], fields,
                   room: Optional[int] = None) -> Tuple[Optional[str], Optional[list]]:
    """Verdict of one reflected member against flattened CommonLibSF fields
    ``[name, offset, size, type]``.  ``room`` is where the next reflected
    member (or the class end) starts: a wider CommonLibSF field that ends
    there only covers padding."""
    end = offset + (size or 1)
    at = [f for f in fields if f[1] == offset and not _VTABLE_FIELD.match(f[0])]
    if at:
        exact = [f for f in at if f[2] == size]
        if exact:
            field = exact[0]
            return (UNNAMED_IN_COMMONLIB if _FILLER_FIELD.match(field[0]) else AGREE), field
        if all(_FILLER_FIELD.match(f[0]) for f in at):
            return UNNAMED_IN_COMMONLIB, at[0]
        wider = [f for f in at if size and f[2] > size and room and offset + f[2] <= room]
        if wider:
            return AGREE_PADDING, wider[0]
        return SIZE_DIFFERS, at[0]
    covering = [f for f in fields if f[1] < offset < f[1] + f[2]]
    if covering:
        field = covering[0]
        if all(_FILLER_FIELD.match(f[0]) for f in covering):
            return UNNAMED_IN_COMMONLIB, field
        if field[1] + field[2] >= end:
            return INSIDE_FIELD, field
        return STRADDLES, field
    inside = [f for f in fields if offset < f[1] < end]
    if inside:
        if all(_FILLER_FIELD.match(f[0]) for f in inside):
            return UNNAMED_IN_COMMONLIB, inside[0]
        return STRADDLES, inside[0]
    return None, None


COMPARISON_COLUMNS = ('owner', 'member', 'offset', 'reflection_size', 'reflection_type',
                      'commonlib_record', 'commonlib_field', 'commonlib_offset',
                      'commonlib_size', 'commonlib_type', 'game_size', 'names_match',
                      'verdict', 'detail')


def compare_with_commonlib(types: Sequence[OrderedDict], snapshot: dict,
                           sizes: Dict[str, Tuple[int, str]]) -> Tuple[list, dict]:
    """Rows (``COMPARISON_COLUMNS``) and counts of the comparison with
    CommonLibSF and the game's own sizes."""
    structs, enums = snapshot.get('structs', {}), snapshot.get('enums', {})
    rows = []
    counts = Counter()
    for entry in types:
        key = commonlib_key(entry['name'])
        if entry['kind'] == 'enum':
            theirs = enums.get(key)
            counts['enum_in_commonlib' if theirs else 'enum_not_in_commonlib'] += 1
            if not theirs:
                counts['enum_constants_not_in_commonlib'] += len(entry['constants'])
                continue
            ours = {c['value']: c['name'] for c in entry['constants']}
            missing = [n for n, v in theirs['values'] if v not in ours]
            added = sorted(set(ours) - {v for _n, v in theirs['values']})
            verdict = 'enum_values_differ' if missing else 'enum_values_agree'
            counts[verdict] += 1
            if theirs.get('size') != entry['size']:
                counts['enum_size_differs'] += 1
            rows.append((entry['name'], '', '', entry['size'], '', key, '', '',
                         theirs.get('size'), '', '', '', verdict,
                         'commonlib values missing here: {}; reflection adds: {}'.format(
                             ','.join(missing) or '-',
                             ','.join(ours[v] for v in added) or '-')))
            continue
        theirs = structs.get(key)
        game = sizes.get(entry['name'])
        counts['class_in_commonlib' if theirs else 'class_not_in_commonlib'] += 1
        size_verdict = _size_verdict(entry['size'], theirs['size'] if theirs else None,
                                     game[0] if game else None)
        counts[size_verdict] += 1
        rows.append((entry['name'], '', '', entry['size'], '', key if theirs else '', '', '',
                     theirs['size'] if theirs else '', '', game[0] if game else '', '',
                     size_verdict, game[1] if game else ''))
        if not theirs:
            counts['members_not_in_commonlib'] += len(entry['members'])
            continue
        fields = theirs['fields']
        starts = sorted({m['offset'] for m in entry['members']})
        for member in entry['members']:
            offset, size = member['offset'], member['size']
            later = [o for o in starts if o > offset]
            room = later[0] if later else entry['size']
            if offset >= theirs['size']:
                verdict, field = PAST_COMMONLIB_END, None
            else:
                verdict, field = compare_member(offset, size, fields, room)
                verdict = verdict or NOT_IN_COMMONLIB
            named = same_member_name(member['name'], field[0]) if field else False
            counts['member_' + verdict] += 1
            if named and verdict in (AGREE, AGREE_PADDING):
                counts['member_agree_same_name'] += 1
            rows.append((entry['name'], member['name'], offset, size, member['type'], key,
                         field[0] if field else '', field[1] if field else '',
                         field[2] if field else '', field[3] if field else '', '',
                         'yes' if named else '', verdict, ''))
    return rows, dict(counts)


def _size_verdict(ours: int, commonlib: Optional[int], game: Optional[int]) -> str:
    """``size_<reflection vs CommonLibSF>_<reflection vs game>``."""
    if commonlib is None:
        left = 'size_not_in_commonlib'
    elif commonlib == ours:
        left = 'size_agrees'
    elif commonlib < 0x10:
        left = 'size_commonlib_stub'
    else:
        left = 'size_commonlib_differs'
    if game is None:
        return left + '_no_game_size'
    return left + ('_game_agrees' if game == ours else '_game_differs')


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def sha_dir(sha256: str) -> str:
    return sha256[:12]


NAME_TABLE_DIR = os.path.join(REPO_DIR, 'build', 'name_tables')
NAME_TABLE_FILE = 'reflection.csv'
NAME_TABLE_SOURCE = 'reflection'
NAME_TABLE_GENERATOR = ('sf_reflection_harvest.py BSReflection ClassType lifecycle thunk '
                        'targets, type constructors and registered type objects')
# binary_roles spells constructors/destructors ``Class::ctor`` / ``Class::dtor``.
ROLE_NAMES = {'construct': 'ctor', 'destroy': 'dtor', 'move': 'move_ctor', 'copy': 'copy_ctor'}


def reflection_names(types: Sequence[OrderedDict], constructors: dict
                     ) -> List[Tuple[int, str, str, str]]:
    """``(rva, name, kind, evidence)`` rows of the ``bgs-name-table v1`` contract.

    * the ClassType / EnumerationType constructors (the only code storing
      their vtables);
    * a lifecycle thunk's tail-jump target when exactly ONE reflected class
      reaches it, in one role (copy and move together: the trivially
      copyable case, named ``copy_ctor``).  A target shared by several
      classes is identical code the linker folded and is never named;
    * a label on every registered type object whose type name is unique.
    """
    rows = [(constructors['class'], 'BSReflection::ClassType::ctor', 'func',
             'only function storing the ClassType vtable'),
            (constructors['enum'], 'BSReflection::EnumerationType::ctor', 'func',
             'only function storing the EnumerationType vtable')]
    names = Counter(t['name'] for t in types)
    users: Dict[int, set] = {}
    for entry in types:
        for slot, target in (entry.get('lifecycle_targets') or {}).items():
            if target:
                users.setdefault(int(target, 16), set()).add(
                    (entry['name'], slot, entry['lifecycle'][slot]))
    for target, uses in sorted(users.items()):
        owners = {name for name, _slot, _thunk in uses}
        roles = {slot for _name, slot, _thunk in uses}
        if len(owners) != 1:
            continue
        owner = owners.pop()
        if names[owner] != 1:
            continue
        if roles == {'copy', 'move'}:
            role = 'copy_ctor'
        elif len(roles) == 1:
            role = ROLE_NAMES[next(iter(roles))]
        else:
            continue
        evidence = '; '.join('{} thunk {}'.format(slot, thunk)
                             for _name, slot, thunk in sorted(uses))
        rows.append((target, '{}::{}'.format(owner, role), 'func',
                     'reflection ClassType {}: {}'.format(owner, evidence)))
    for entry in types:
        if names[entry['name']] == 1:
            rows.append((int(entry['object_rva'], 16), entry['name'] + '::ReflectionType',
                         'label', 'BSReflection {} object registered at {}'.format(
                             'ClassType' if entry['kind'] == 'class' else 'EnumerationType',
                             entry['registration']['site_rva'])))
    return rows


def run_problems(counts: dict) -> List[str]:
    """Why a harvest does not validate (empty when it does): every
    registration evaluated, every member type resolved, no layout check
    problem and every game size equal to the reflected one."""
    problems = []
    if not counts['registrations']:
        problems.append('no registrations')
    failed = counts['registrations'] - counts['verdicts'].get(OK, 0)
    if failed:
        problems.append('{} registrations not evaluated'.format(failed))
    if counts['unresolved_member_types']:
        problems.append('{} member types unresolved'.format(counts['unresolved_member_types']))
    bad = counts['classes_with_check_problems'] + counts['enums_with_check_problems']
    if bad:
        problems.append('{} types fail the layout checks'.format(bad))
    if counts['game_size_agrees'] != counts['classes_with_game_size']:
        problems.append('{} game sizes disagree'.format(
            counts['classes_with_game_size'] - counts['game_size_agrees']))
    return problems


def _remove_own_table(path: str) -> None:
    """Drop a stale reflection table this harvester wrote earlier."""
    try:
        with open(path, encoding='utf-8') as handle:
            head = [next(handle, '') for _ in range(3)]
    except OSError:
        return
    if head[0].startswith('# bgs-name-table v1') and             head[2].strip() == '# source=' + NAME_TABLE_SOURCE:
        os.remove(path)


def write_name_table(path: str, sha256: str, rows) -> None:
    """One ``bgs-name-table v1`` CSV (UTF-8, LF), written atomically."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp = path + '.tmp'
    with open(temp, 'w', encoding='utf-8', newline='') as handle:
        handle.write('# bgs-name-table v1\n# exe_sha256={}\n# source={}\n# generator={}\n'
                     .format(sha256, NAME_TABLE_SOURCE, NAME_TABLE_GENERATOR))
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(('rva', 'name', 'kind', 'evidence'))
        for rva, name, kind, evidence in sorted(rows):
            writer.writerow(('0x{:08X}'.format(rva), name, kind, evidence))
    os.replace(temp, path)


def write_layouts(path: str, image: Image, constructors: dict, types, objects,
                  counts: dict) -> None:
    payload = OrderedDict()
    payload['schema'] = SCHEMA
    payload['generator'] = ('sf_reflection_harvest.py: BSReflection ClassType/EnumerationType '
                            'registrations evaluated from the executable')
    payload['executable'] = OrderedDict(path=os.path.relpath(image.path, REPO_DIR)
                                        if image.path.startswith(REPO_DIR) else image.path,
                                        sha256=image.sha256,
                                        image_base=_hex(image.image_base))
    payload['address_coordinate'] = 'RVA'
    payload['constructors'] = OrderedDict((k, _hex(v)) for k, v in constructors.items())
    payload['counts'] = counts
    payload['types'] = list(types)
    payload['type_objects'] = [OrderedDict(rva=_hex(o.rva), kind=o.kind, type=o.text,
                                           size=o.size, align=o.align, code=o.code,
                                           origin=o.origin, rtti=o.rtti)
                               for o in sorted(objects.values(), key=lambda o: o.rva)]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp = path + '.tmp'
    with open(temp, 'w', encoding='utf-8', newline='\n') as handle:
        json.dump(payload, handle, indent=1)
        handle.write('\n')
    os.replace(temp, path)


def _write_csv(path: str, header: Sequence[str], rows: Iterable[Sequence]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(header)
        writer.writerows(rows)


def write_evidence(prefix: str, registrations, types) -> None:
    by_site = {(t['kind'], t['registration']['site_rva']): t for t in types}
    rows = []
    for r in registrations:
        entry = by_site.get((r.kind, _hex(r.site)), {})
        record = r.record or {}
        life = entry.get('lifecycle') or {}
        targets = entry.get('lifecycle_targets') or {}
        rows.append((r.kind, record.get('name', ''), _hex(r.object) or '', _hex(r.site),
                     _hex(r.function) or '', r.verdict, r.reason,
                     _hex(record.get('size')) or '', record.get('align', ''),
                     _hex(entry.get('game_size')) or '', entry.get('game_size_evidence', ''),
                     len(record.get('members', ())), len(record.get('bases', ())),
                     len(record.get('constants', ())),
                     *[life.get(slot) or '' for slot in LIFECYCLE_SLOTS],
                     *[targets.get(slot) or '' for slot in LIFECYCLE_SLOTS],
                     '; '.join(entry.get('checks', ()))))
    _write_csv(prefix + '.types.csv',
               ('kind', 'name', 'object_rva', 'site_rva', 'function_rva', 'verdict', 'reason',
                'size', 'align', 'game_size', 'game_size_evidence', 'members', 'bases',
                'constants')
               + tuple(slot + '_thunk' for slot in LIFECYCLE_SLOTS)
               + tuple(slot + '_target' for slot in LIFECYCLE_SLOTS) + ('checks',), rows)
    members = []
    for entry in types:
        for base in entry.get('bases', ()):
            members.append((entry['name'], 'base', '', _hex(base['offset']),
                            _hex(base['size']) or '', base['type'], base['type_kind'],
                            base['type_rva'], ''))
        for member in entry.get('members', ()):
            members.append((entry['name'], 'member', member['name'], _hex(member['offset']),
                            _hex(member['size']) or '', member['type'], member['type_kind'],
                            member['type_rva'], ''))
        for constant in entry.get('constants', ()):
            members.append((entry['name'], 'constant', constant['name'], '', '', '', '', '',
                            constant['value']))
    _write_csv(prefix + '.members.csv',
               ('owner', 'role', 'name', 'offset', 'size', 'type', 'type_kind', 'type_rva',
                'value'), members)


_HEX_COLUMNS = frozenset(COMPARISON_COLUMNS.index(c) for c in (
    'offset', 'reflection_size', 'commonlib_offset', 'commonlib_size', 'game_size'))


def write_comparison(prefix: str, rows) -> None:
    _write_csv(prefix + '.commonlib.csv', COMPARISON_COLUMNS,
               [tuple(_hex(v) if i in _HEX_COLUMNS and isinstance(v, int) else v
                      for i, v in enumerate(row)) for row in rows])


def harvest(path: str, commonlib: Optional[str] = IMPORTER, check_game_sizes: bool = True,
            out_dir: str = OUT_DIR, evidence_dir: str = EVIDENCE_DIR,
            name_table_dir: str = NAME_TABLE_DIR, log=print) -> dict:
    """Run the whole harvest for one executable; returns the summary."""
    from evidence_identity import bind_for_hash

    image = Image.from_file(path)
    log('{}: sha256 {}'.format(path, image.sha256))
    if image.sha256 not in VALIDATED_SHA256:
        log('warning: not a validated build (Starfield {}); results are unvalidated'.format(
            ' / '.join(sf_runtimes.version_text(r) for r in sf_runtimes.RUNTIMES)))
    vtables = reflection_vtables(image)
    constructors, registrations = harvest_registrations(image, vtables)
    decoder = Decoder(image)
    objects = static_type_objects(image, vtables)
    skip = [v for v, n in vtables.items() if n in (CLASS_TYPE_RTTI, ENUM_TYPE_RTTI)]
    for rva, obj in dynamic_type_objects(image, vtables, decoder, skip).items():
        objects.setdefault(rva, obj)
    index = TypeIndex(registrations, objects)
    types = build_types(image, decoder, registrations, index)
    classes = [t for t in types if t['kind'] == 'class']
    enums = [t for t in types if t['kind'] == 'enum']
    sizes, vtables = game_sizes(types, path, log) if check_game_sizes else ({}, {})
    names = Counter(t['name'] for t in classes)
    for entry in classes:
        game = sizes.get(entry['name'])
        entry['game_size'], entry['game_size_evidence'] = game if game else (None, '')
        vtable = vtables.get(entry['name']) if names[entry['name']] == 1 else None
        entry['vtable_rva'] = _hex(vtable)
        if game and game[0] != entry['size']:
            entry['checks'].append('game uses 0x{:X} ({})'.format(*game))
    member_kinds = Counter(m['type_kind'] for t in classes for m in t['members'])
    counts = OrderedDict(
        registrations=len(registrations),
        verdicts=dict(Counter(r.verdict for r in registrations)),
        classes=len(classes), classes_with_members=sum(1 for t in classes if t['members']),
        members=sum(len(t['members']) for t in classes),
        bases=sum(len(t['bases']) for t in classes),
        enums=len(enums), enum_constants=sum(len(t['constants']) for t in enums),
        type_objects=len(objects),
        member_type_kinds=dict(member_kinds.most_common()),
        unresolved_member_types=member_kinds.get('unresolved', 0),
        classes_with_check_problems=sum(1 for t in classes if t['checks']),
        enums_with_check_problems=sum(1 for t in enums if t['checks']),
        classes_with_rtti_vtable=sum(1 for t in classes if t['vtable_rva']),
        classes_with_game_size=sum(1 for t in classes if t['game_size'] is not None),
        game_size_agrees=sum(1 for t in classes if t['game_size'] == t['size']),
        construct_zero_fill_equals_size=sum(1 for t in classes
                                            if t['construct_zero_fill'] == t['size']),
        construct_zero_fill_known=sum(1 for t in classes
                                      if t['construct_zero_fill'] is not None),
        lifecycle_targets=OrderedDict(
            (slot, sum(1 for t in classes if t['lifecycle_targets'][slot]))
            for slot in LIFECYCLE_SLOTS),
        duplicate_names=sorted(n for n, c in Counter(t['name'] for t in types).items()
                               if c > 1))
    layout_path = os.path.join(out_dir, sha_dir(image.sha256), LAYOUT_FILE)
    write_layouts(layout_path, image, constructors, types, objects, counts)
    bind_for_hash(layout_path, EVIDENCE_KIND, image.sha256,
                  '{} {}'.format(os.path.basename(path), pe_version_text(path) or ''),
                  image_base=image.image_base, pointer_size=8, address_coordinate='RVA')
    prefix = os.path.join(evidence_dir, sha_dir(image.sha256))
    write_evidence(prefix, registrations, types)
    problems = run_problems(counts)
    table = os.path.join(name_table_dir, sha_dir(image.sha256), NAME_TABLE_FILE)
    summary = OrderedDict(executable=path, sha256=image.sha256,
                          version=pe_version_text(path),
                          validated_build=image.sha256 in VALIDATED_SHA256,
                          run_problems=problems, layouts=layout_path, counts=counts)
    if problems:
        # A name table is only as good as the run: none for a partial harvest.
        log('no name table: ' + '; '.join(problems))
        _remove_own_table(table)
    else:
        names = reflection_names(types, constructors)
        write_name_table(table, image.sha256, names)
        summary['name_table'] = table
        summary['name_table_rows'] = dict(Counter(kind for _r, _n, kind, _e in names))
    if commonlib and os.path.isfile(commonlib):
        snapshot = load_commonlib(commonlib)
        rows, comparison = compare_with_commonlib(types, snapshot, sizes)
        write_comparison(prefix, rows)
        summary['commonlib'] = OrderedDict(source=commonlib,
                                           importer_sha256=snapshot.get('importer_sha256'),
                                           counts=dict(sorted(comparison.items())))
    with open(prefix + '.summary.json', 'w', encoding='utf-8', newline='\n') as handle:
        json.dump(summary, handle, indent=1)
        handle.write('\n')
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('exe', nargs='?', default=DEFAULT_EXE)
    parser.add_argument('--commonlib', default=IMPORTER,
                        help='CommonLibSF importer (.py) or layout_baseline snapshot '
                             '(.json) to compare with; "" skips the comparison')
    parser.add_argument('--no-game-sizes', action='store_true',
                        help='skip the deleting-destructor / allocation size check')
    parser.add_argument('--out-dir', default=OUT_DIR)
    parser.add_argument('--evidence-dir', default=EVIDENCE_DIR)
    parser.add_argument('--name-table-dir', default=NAME_TABLE_DIR)
    args = parser.parse_args(argv)
    summary = harvest(args.exe, args.commonlib or None, not args.no_game_sizes,
                      args.out_dir, args.evidence_dir, args.name_table_dir)
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
