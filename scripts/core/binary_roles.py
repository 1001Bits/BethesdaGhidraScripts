"""Name RTTI classes' deleting destructors and constructors from the executable.

Name source ``binary_roles``: every name is derived from the PC executable
alone -- its MSVC RTTI, the code that stores a class's vtable and the engine
allocator -- so it also covers classes no header or community table knows.
The evidence engine is ``layout_binary_check`` (imported, never modified):
its RTTI vtable scan, its scalar-deleting-destructor shape test and its
allocation-site / constructor tracker.

Roles, for a class ``C`` with primary vtable ``V`` (subobject offset 0):

``C::dtor`` (evidence ``deleting_dtor``)
    The function in slot 0 of ``V`` when it has the scalar deleting
    destructor shape: it tests bit 0 of the flags argument and then frees
    ``this`` with an immediate ``sizeof(C)`` through a deallocator at least
    one other deleting destructor uses too (``size=``).  Where the engine
    frees without a size (Fallout 4 VR's ``MemoryManager::Deallocate(heap,
    this, aligned)``) the one call after the flags test that receives
    ``this`` must go to a deallocator at least ``_UNSIZED_MIN_USERS`` such
    destructors share (``unsized dealloc=``).  The function must occur in no
    other vtable slot of the image: identical-code folding shares one body
    between classes (Starfield does that for thousands), and such a body
    belongs to none of them -- its size still holds for each of them.

``C::ctor`` (evidence ``alloc_ctor``)
    A function called on a fresh allocation whose OWN body makes the last
    store to ``[this]``, and that store is ``V`` (a derived constructor first
    calls the base constructor, so the last store wins).  The allocations it
    is credited with are those where it is the only vtable-setting event on
    the object, each exactly ``sizeof(C)`` as a sized deleting destructor
    states it (a larger object only embeds ``C``; without a size there is no
    ctor).  Refused are functions that delegate the store to a callee, occur
    in any vtable, look like a deleting destructor, run after another
    constructor on the same object, or are reached from an allocation that
    ends up as a class not derived from ``C`` (a derived class's inlined
    constructor calling the base constructor first is the only accepted
    other use).  Allocations are calls to the Address Library allocator,
    its verified one-argument wrappers, and allocators learnt from the
    binary itself (``discover_allocators``: functions whose immediate
    argument is, again and again, ``sizeof`` of the class constructed in the
    returned memory).

``C::CreateClone`` (evidence ``clone``)
    NiObject's virtual factory.  Its slot is not taken from a header: it is
    the one NiObject vtable slot whose implementations allocate exactly one
    object of their own class; it must explain ``_CLONE_MIN_CLASSES``
    classes and win ``_CLONE_MARGIN`` times over every other slot (Skyrim
    23, Fallout 4 26, Fallout 4 VR 28, Starfield 41).  A class's slot
    function is named only when it is that class's own function (other
    vtables may hold it only in the same slot of derived classes that do
    not override it) and its single allocation resolves to ``V``.

One executable address receives one name; an address two roles claim is
dropped.  Anything unclear yields no row, never a guess.

An incrementally linked build (the Fallout 76 profile build) reaches every
function through a table of ``jmp`` stubs; when ``layout_binary_check``
finds such a table, slots and direct calls are followed through it in memory
first (``resolve_incremental_links``), so the rows name the function bodies.

Naming convention
-----------------
``Class::dtor`` / ``Class::ctor`` / ``Class::CreateClone``.  ``dtor`` is what
the largest table already in the importers calls the slot-0 deleting
destructor (skyrimae.rename in the 1.6.640 / 1.7.104 FALLBACK_SYMBOLS: about
2,750 slot-0 functions per executable), and ``ctor`` its counterpart there
and in CommonLibF4/CommonLibSSE relocations (``Class::ctor``).
``Class::~Class`` is deliberately not used for slot 0: the Fallout 4
community PDB names the COMPLETE destructor -- the deleting destructor's
callee -- ``~Class`` and slot 0 `` `scalar_deleting_destructor' ``, so a
``~Class`` at slot 0 would contradict it, and MSVC's own spelling is no
usable identifier.  Several constructors of one class all carry
``Class::ctor``.

Class names are the undecorated RTTI names, outermost scope first and
without CommonLib's ``RE::``.  Ghidra symbol names cannot contain spaces, so
template arguments are rendered the way the importers' Ghidra-derived names
(the Fallout 4 community PDB symbols) render them: no ``class``/``struct``/
``enum`` keywords and no cv-qualifiers, ``,`` without a space, ``T*``,
``T&``, ``uint``/``ushort``/``uchar``/``ulong``, any remaining space as ``_``
(``unsigned___int64``), `` `anonymous_namespace' `` and ``_lambda_<hash>_``:
``BSTEventSink<MenuOpenCloseEvent>``,
``BSScript::NativeFunction1<TESObjectREFR,float,BSFixedString&>``.  A name
that two primary vtables would share (two TypeDescriptors that print alike,
for instance after dropping ``const``) is not used for either.

Output (``bgs-name-table v1``, read by ``apply_name_table.py``)::

    build/name_tables/<exe_sha256[:12]>/binary_roles.csv

    # bgs-name-table v1
    # exe_sha256=<64 hex>
    # source=binary_roles
    # generator=binary_roles.py <description>
    rva,name,kind,evidence
    0x00617660,Actor::dtor,func,deleting_dtor vtbl=0x1655640 size=0x2B0
    0x0128F900,BSFadeNode::ctor,func,alloc_ctor vtbl=0x184CB50 size=0x158 sites=9 alloc=0x16C70C;...
    0x0128F6D0,BSFadeNode::CreateClone,func,clone vtbl=0x184CB50 slot=23 size=0x158 alloc=0x128F71D

(Skyrim SE 1.5.97 rows.)

The audit (``--no-audit`` skips it) compares every row with the names the
generated importer of that executable places at the same RVA (read without
executing it; ``<sha12>.audit.csv``) and with the other name tables already
written for the executable (``<sha12>.<source>.audit.csv``), under
``build/evidence/binary_roles/``.  Verdicts: same, compatible (same class and
role in another spelling: ``Class::Class``, ``uint32``, a dropped
namespace ...), truncated (a cut-off name that is a prefix of ours),
placeholder (``Func0``/``sub``), conflict (noted when the binary refutes the
other name: its class has its own vtable and slot 0 elsewhere), unnamed.

Command line::

    py scripts/core/binary_roles.py                       # every staged exe
    py scripts/core/binary_roles.py exes/skyrim/se/SkyrimSE.exe
"""
from __future__ import annotations

import argparse
import ast
import csv
import gc
import importlib.util
import json
import os
import re
import struct
import sys
import time
from collections import Counter, defaultdict, namedtuple
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

import layout_binary_check as L  # noqa: E402
from vtable_label_check import UnsupportedName  # noqa: E402

REPO_DIR = L.REPO_DIR
TABLE_DIR = os.path.join(REPO_DIR, 'build', 'name_tables')
EVIDENCE_DIR = os.path.join(REPO_DIR, 'build', 'evidence', 'binary_roles')
IMPORTER_DIR = os.path.join(REPO_DIR, 'ghidrascripts')

MAGIC = '# bgs-name-table v1'
SOURCE = 'binary_roles'
TABLE_NAME = 'binary_roles.csv'
GENERATOR = ('binary_roles.py RTTI slot-0 deleting destructors, allocation-site '
             'constructors and NiObject CreateClone')

DTOR, CTOR, CLONE = 'dtor', 'ctor', 'CreateClone'
EVIDENCE_KIND = {DTOR: 'deleting_dtor', CTOR: 'alloc_ctor', CLONE: 'clone'}

# Executables named by default: (game, version) under ``exes/``.  Fallout 76
# and ESO have no runtime in ``layout_binary_check`` (no headers, no Address
# Library): their allocators are learnt from the binary alone
# (``discover_allocators``).
STAGED = (('skyrim', 'se'), ('skyrim', 'ae'), ('skyrim', '16640'),
          ('skyrim', '17104'), ('skyrim', 'vr'), ('f4', '240'), ('f4', 'ng'),
          ('f4', 'vr'), ('starfield', '244'), ('starfield', 'sf'),
          ('fo76', 'profile'), ('eso', 'live'))

# Slots read per vtable when looking for functions shared between vtables.
_VTABLE_SLOT_LIMIT = 2048
# Allocation sites listed per evidence string (the count is always given).
_SITES_SHOWN = 6
# CreateClone: share of NiObject classes the winning slot must explain.
_CLONE_MIN_CLASSES = 20
_CLONE_MARGIN = 10
# Unsized deleting destructors: deleting destructors sharing the deallocator.
_UNSIZED_MIN_USERS = 10

Role = namedtuple('Role', 'rva name role vtable size evidence')


# ---------------------------------------------------------------------------
# RTTI decorated name -> qualified C++ name
# ---------------------------------------------------------------------------

_IDENT = re.compile(r'[A-Za-z_]\w*\Z')
_LAMBDA = re.compile(r'<lambda_(\w+)>\Z')
_PRIMITIVE_NAMES = {
    'X': 'void', 'D': 'char', 'C': 'signed_char', 'E': 'uchar', 'F': 'short',
    'G': 'ushort', 'H': 'int', 'I': 'uint', 'J': 'long', 'K': 'ulong',
    'M': 'float', 'N': 'double', 'O': 'long_double',
}
_EXTENDED_NAMES = {
    '_N': 'bool', '_J': '__int64', '_K': 'unsigned___int64', '_W': 'wchar_t',
    '_S': 'char16_t', '_U': 'char32_t', '_Q': 'char8_t', '_D': '__int8',
    '_E': 'unsigned___int8', '_F': '__int16', '_G': 'unsigned___int16',
    '_H': '__int32', '_I': 'unsigned___int32',
}
ANONYMOUS_NAMESPACE = "`anonymous_namespace'"


class _Renderer:
    """Recursive-descent reader of an MSVC class TypeDescriptor name that
    renders it as a space-free qualified name (see the module docstring).

    Only the subset RTTI class names use is accepted; function types, member
    pointers, arrays and address template arguments raise
    ``UnsupportedName`` so the caller skips the class instead of guessing.
    """

    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.names: List[str] = []

    def _peek(self, n: int = 1) -> str:
        return self.s[self.i:self.i + n]

    def _starts(self, prefix: str) -> bool:
        return self.s.startswith(prefix, self.i)

    def _until_at(self) -> str:
        end = self.s.find('@', self.i)
        if end < 0:
            raise UnsupportedName('unterminated name')
        text = self.s[self.i:end]
        self.i = end + 1
        return text

    def _memorize(self, name: str) -> None:
        if len(self.names) < 10 and name not in self.names:
            self.names.append(name)

    def descriptor(self) -> str:
        if self._peek(4) not in ('.?AV', '.?AU'):
            raise UnsupportedName('not a class/struct type descriptor')
        self.i = 4
        name = self.qualified_name()
        if self.i != len(self.s):
            raise UnsupportedName('trailing characters')
        return name

    def qualified_name(self) -> str:
        pieces = []
        while True:
            if self.i >= len(self.s):
                raise UnsupportedName('unterminated qualified name')
            if self._peek() == '@':
                self.i += 1
                break
            pieces.append(self.name_piece())
        if not pieces:
            raise UnsupportedName('empty qualified name')
        return '::'.join(reversed(pieces))

    def name_piece(self) -> str:
        char = self._peek()
        if char.isdigit():
            self.i += 1
            if int(char) >= len(self.names):
                raise UnsupportedName('dangling name back-reference')
            return self.names[int(char)]
        if self._starts('?$'):
            return self.template()
        if self._starts('?A'):
            self._until_at()                    # ``?A0x<hash>``: per-TU key
            self._memorize(ANONYMOUS_NAMESPACE)
            return ANONYMOUS_NAMESPACE
        if char == '?':
            raise UnsupportedName('locally scoped or special name')
        ident = self._until_at()
        lam = _LAMBDA.match(ident)
        if lam:
            ident = '_lambda_{}_'.format(lam.group(1))
        elif not _IDENT.match(ident):
            raise UnsupportedName('non-identifier name piece')
        self._memorize(ident)
        return ident

    def template(self) -> str:
        self.i += 2
        outer = self.names
        self.names = []
        try:
            if self._peek() == '?':
                raise UnsupportedName('operator template name')
            ident = self._until_at()
            if not _IDENT.match(ident):
                raise UnsupportedName('non-identifier template name')
            self._memorize(ident)
            arguments = []
            while True:
                if self.i >= len(self.s):
                    raise UnsupportedName('unterminated template arguments')
                if self._peek() == '@':
                    self.i += 1
                    break
                argument = self.template_argument()
                if argument is not None:
                    arguments.append(argument)
        finally:
            self.names = outer
        rendered = '{}<{}>'.format(ident, ','.join(arguments))
        self._memorize(rendered)
        return rendered

    def template_argument(self) -> Optional[str]:
        for marker in ('$$$V', '$$V', '$$Z', '$S'):
            if self._starts(marker):            # empty parameter packs
                self.i += len(marker)
                return None
        if self._starts('$0'):
            self.i += 2
            return str(self.number())
        if self._peek() == '$' and not self._starts('$$'):
            raise UnsupportedName('non-type template argument')
        return self.type()

    def number(self) -> int:
        negative = self._peek() == '?'
        if negative:
            self.i += 1
        char = self._peek()
        if char.isdigit():
            self.i += 1
            value = int(char) + 1
        else:
            digits = self._until_at()
            if not digits or any(c < 'A' or c > 'P' for c in digits):
                raise UnsupportedName('malformed number')
            value = 0
            for c in digits:
                value = value * 16 + (ord(c) - ord('A'))
        return -value if negative else value

    def type(self) -> str:
        if self._starts('$$Q'):
            self.i += 3
            return self.pointee() + '&&'
        if self._starts('$$C'):
            self.i += 3
            if self._peek() not in 'ABCD' or not self._peek():
                raise UnsupportedName('unsupported cv-qualifier')
            self.i += 1
            return self.type()
        if self._starts('$$T'):
            self.i += 3
            return 'std::nullptr_t'
        if self._starts('$$Y'):                 # template template argument
            self.i += 3
            return self.qualified_name()
        if self._starts('$'):
            raise UnsupportedName('unsupported $ type')
        char = self._peek()
        if char in ('V', 'U', 'T'):
            self.i += 1
            return self.qualified_name()
        if char == 'W':
            if not self._peek(2)[1:].isdigit():
                raise UnsupportedName('malformed enum type')
            self.i += 2
            return self.qualified_name()
        if char in ('P', 'Q', 'R', 'S'):
            self.i += 1
            return self.pointee() + '*'
        if char in ('A', 'B'):
            self.i += 1
            return self.pointee() + '&'
        if char == '_':
            name = _EXTENDED_NAMES.get(self._peek(2))
            if name is None:
                raise UnsupportedName('unknown extended primitive')
            self.i += 2
            return name
        if char and char in _PRIMITIVE_NAMES:
            self.i += 1
            return _PRIMITIVE_NAMES[char]
        raise UnsupportedName('unsupported type code {!r}'.format(char))

    def pointee(self) -> str:
        if self._peek() in ('6', '8'):
            raise UnsupportedName('function or member pointer')
        while self._peek() in ('E', 'I', 'F') and self._peek():
            self.i += 1
        if not self._peek() or self._peek() not in 'ABCD':
            raise UnsupportedName('unsupported pointer qualifier')
        self.i += 1                             # cv of the pointee: dropped
        return self.type()


def render_class_name(decorated: str) -> str:
    """``'.?AV?$BSTEventSink@VMenuOpenCloseEvent@@@@'`` ->
    ``'BSTEventSink<MenuOpenCloseEvent>'``; raises ``UnsupportedName``."""
    return _Renderer(decorated).descriptor()


def class_names(vtables: Dict[int, L.RttiVtable]
                ) -> Tuple[Dict[int, str], Counter]:
    """``{primary vtable RVA: class name}`` for names that render and that
    exactly one primary vtable carries, plus the skip reasons."""
    names: Dict[int, str] = {}
    skipped: Counter = Counter()
    for rva, vt in vtables.items():
        if vt.subobject_offset != 0:
            continue
        try:
            names[rva] = render_class_name(vt.decorated)
        except UnsupportedName:
            skipped['class name not renderable'] += 1
    claims = Counter(names.values())
    for rva in [rva for rva, name in names.items() if claims[name] > 1]:
        del names[rva]
        skipped['class name on several primary vtables'] += 1
    return names, skipped


def base_class_names(image: L.CodeImage, vtable_rva: int) -> List[str]:
    """Decorated names of the class's RTTI base classes (itself excluded).

    COL ``+16`` is the ClassHierarchyDescriptor ``{signature, attributes,
    numBaseClasses, pBaseClassArray}``; each BaseClassDescriptor starts with
    its TypeDescriptor RVA.  An unreadable hierarchy yields ``[]``.
    """
    raw = image.read(vtable_rva - 8, 8)
    if raw is None:
        return []
    locator = struct.unpack('<Q', raw)[0] - image.image_base
    raw = image.read(locator + 16, 4)
    hierarchy = struct.unpack('<I', raw)[0] if raw else 0
    raw = image.read(hierarchy + 8, 8) if hierarchy else None
    if raw is None:
        return []
    count, array = struct.unpack('<II', raw)
    out = []
    for index in range(1, min(count, 256)):
        raw = image.read(array + 4 * index, 4)
        descriptor = struct.unpack('<I', raw)[0] if raw else 0
        raw = image.read(descriptor, 4) if descriptor else None
        if raw is None:
            continue
        name = image.read_cstring(struct.unpack('<I', raw)[0] + 16)
        if name:
            out.append(name.decode('latin-1'))
    return out


# ---------------------------------------------------------------------------
# Vtable contents
# ---------------------------------------------------------------------------

def vtable_slots(image: L.CodeImage, vtables: Iterable[int],
                 limit: int = _VTABLE_SLOT_LIMIT) -> Dict[int, List[int]]:
    """``{vtable RVA: [function RVA per slot]}``: consecutive pointers into
    executable sections, up to the next vtable's locator pointer.  A vtable
    without RTTI that directly follows another is read as part of it, which
    only makes the sharing checks below more conservative."""
    starts = set(vtables)
    out: Dict[int, List[int]] = {}
    for rva in sorted(starts):
        section = next(((start, data) for start, data in image.sections
                        if start <= rva < start + len(data)), None)
        slots: List[int] = []
        if section is not None:
            start, data = section
            offset = rva - start
            while len(slots) < limit and offset + 8 <= len(data):
                if slots and rva + 8 * len(slots) + 8 in starts:
                    break
                target = struct.unpack_from('<Q', data, offset)[0] - image.image_base
                if not (0 < target < image.image_size) or not image.is_code(target):
                    break
                slots.append(target)
                offset += 8
        out[rva] = slots
    return out


def slot_users(slots: Dict[int, List[int]]) -> Dict[int, List[Tuple[int, int]]]:
    """``{function: [(vtable, slot index)]}`` over every vtable."""
    users: Dict[int, List[Tuple[int, int]]] = defaultdict(list)
    for vt, functions in slots.items():
        for index, function in enumerate(functions):
            users[function].append((vt, index))
    return users


# ---------------------------------------------------------------------------
# Deleting destructors that free without a size
# ---------------------------------------------------------------------------

def unsized_deleting_dtor(image: L.CodeImage, function: int, cache: dict) -> Optional[int]:
    """The deallocator of a scalar deleting destructor that frees ``this``
    without a size (``if (flags & 1) Deallocate(heap, this, ...)`` --
    Fallout 4 VR's ``MemoryManager::Deallocate``), else None.

    After the flags bit-0 test exactly one direct call may receive ``this``
    (in ``rcx`` or ``rdx``); it is the deallocator.
    """
    tested = False
    targets = set()
    for insn, regs, _slots in L.walk(L.function_insns(image, function, cache),
                                     {'rcx': ('this',), 'rdx': ('flags',)}):
        m, ops = insn.mnemonic, insn.ops
        if m in ('test', 'and', 'bt') and len(ops) == 2 and ops[0] in L._GPR and \
                regs.get(L._GPR[ops[0]][0]) == ('flags',):
            value = L._imm(ops[1])
            if value is not None and ((m == 'bt' and value == 0) or (m != 'bt' and value & 1)):
                tested = True
        elif m == 'call' and tested and len(ops) == 1:
            target = L._imm(ops[0])
            if target is not None and ('this',) in (regs.get('rcx'), regs.get('rdx')):
                targets.add(target)
    return next(iter(targets)) if len(targets) == 1 else None


# ---------------------------------------------------------------------------
# Allocators found from the binary
# ---------------------------------------------------------------------------

def direct_calls(image: L.CodeImage):
    """``(targets, sites)``: every ``call rel32`` byte pattern in executable
    sections as two numpy arrays sorted by target (callers verify a site by
    decoding its function: an ``E8`` inside another instruction is no call)."""
    import numpy as np

    targets, sites = [], []
    for rva, data, executable in image.section_bytes():
        if not executable or len(data) < 5:
            continue
        raw = np.frombuffer(data, dtype=np.uint8)
        index = np.nonzero(raw[:-4] == 0xE8)[0]
        rel = (raw[index + 1].astype(np.int64) | (raw[index + 2].astype(np.int64) << 8) |
               (raw[index + 3].astype(np.int64) << 16) |
               (raw[index + 4].astype(np.int64) << 24))
        rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
        targets.append(rva + index + 5 + rel)
        sites.append(rva + index)
    if not targets:
        return np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64)
    targets, sites = np.concatenate(targets), np.concatenate(sites)
    order = np.argsort(targets, kind='stable')
    return targets[order], sites[order]


def vtable_references(image: L.CodeImage, wanted: Iterable[int]) -> Dict[int, set]:
    """``{function start: {vtable}}`` for every ``lea r64, [rip+disp32]`` of
    a ``wanted`` vtable inside a ``.pdata`` function."""
    import numpy as np

    wanted_array = np.array(sorted(wanted), dtype=np.int64)
    out: Dict[int, set] = defaultdict(set)
    for rva, data, executable in image.section_bytes():
        if not executable or len(data) < 7:
            continue
        raw = np.frombuffer(data, dtype=np.uint8)
        index = np.nonzero(((raw[:-6] == 0x48) | (raw[:-6] == 0x4C)) & (raw[1:-5] == 0x8D) &
                           ((raw[2:-4] & 0xC7) == 0x05))[0]
        disp = (raw[index + 3].astype(np.int64) | (raw[index + 4].astype(np.int64) << 8) |
                (raw[index + 5].astype(np.int64) << 16) |
                (raw[index + 6].astype(np.int64) << 24))
        disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
        target = rva + index + 7 + disp
        hit = np.isin(target, wanted_array)
        for position, vtable in zip(index[hit], target[hit]):
            span = image.containing_range(int(rva + position))
            if span:
                out[span[0]].add(int(vtable))
    return out


_ARGUMENT_REGISTERS = ('rcx', 'rdx', 'r8')
# An allocator must explain this many constructions, and this share of them.
_ALLOCATOR_MIN_SAMPLES = 8
_ALLOCATOR_MIN_SHARE = 0.5
_SITES_PER_CONSTRUCTOR = 40


def discover_allocators(image: L.CodeImage, sizes: Dict[int, int], known: Dict[int, str],
                        ctors: L.CtorAnalyzer, users, cache: dict
                        ) -> Tuple[Dict[int, str], Counter]:
    """Allocators the Address Library does not name, found from the binary.

    A function ``T`` is an allocator with size register ``R`` when its return
    value is, again and again, the ``this`` of a constructor (a function
    whose last ``[this]`` store is a vtable whose deleting destructor states
    the class size) and the immediate ``T`` received in ``R`` equals that
    size: at least ``_ALLOCATOR_MIN_SAMPLES`` constructions, and
    ``_ALLOCATOR_MIN_SHARE`` of everything ``T`` was seen constructing.
    Only where an allocation happens is learnt here; every site still has to
    pass the exact per-site rules.
    """
    import numpy as np

    targets, sites = direct_calls(image)
    candidates = {}
    for function, stored in vtable_references(image, sizes).items():
        if function in users or function in known:
            continue
        vt = ctors.final_vtable(function)
        if vt in stored and vt in sizes:
            candidates[function] = sizes[vt]
    by_caller: Dict[int, set] = defaultdict(set)
    for function in candidates:
        lo, hi = np.searchsorted(targets, [function, function + 1])
        for site in sites[lo:min(hi, lo + _SITES_PER_CONSTRUCTOR)]:
            span = image.containing_range(int(site))
            if span:
                by_caller[span[0]].add(int(site))

    samples: Dict[int, Counter] = defaultdict(Counter)
    seen: Counter = Counter()
    for caller in sorted(by_caller):
        wanted = by_caller[caller]

        def call_result(insn, regs):
            target = L._imm(insn.ops[0]) if len(insn.ops) == 1 else None
            if target is None:
                return None
            values = tuple(regs.get(name, ('',))[1] if regs.get(name, ('',))[0] == 'imm'
                           else None for name in _ARGUMENT_REGISTERS)
            return ('ret', target, values)

        for insn, regs, _slots in L.walk(L.function_insns(image, caller, cache), {},
                                         call_result):
            if insn.addr not in wanted or insn.mnemonic != 'call':
                continue
            tag = regs.get('rcx')
            if not tag or tag[0] != 'ret':
                continue
            _kind, allocator, values = tag
            size = candidates.get(L._imm(insn.ops[0]))
            if size is None or allocator in known or allocator in users:
                continue
            seen[allocator] += 1
            for register, value in zip(_ARGUMENT_REGISTERS, values):
                if value == size:
                    samples[allocator][register] += 1
    found: Dict[int, str] = {}
    stats: Counter = Counter()
    for allocator, by_register in samples.items():
        register, count = by_register.most_common(1)[0]
        if count >= _ALLOCATOR_MIN_SAMPLES and count >= _ALLOCATOR_MIN_SHARE * seen[allocator] \
                and allocator in image.function_end:
            found[allocator] = register
            stats['allocator 0x{:X} ({}): {} of {} constructions'.format(
                allocator, register, count, seen[allocator])] += 1
    return found, stats


# ---------------------------------------------------------------------------
# Constructor evidence helpers
# ---------------------------------------------------------------------------

Site = namedtuple('Site', 'rva size function resolved setters')
Use = namedtuple('Use', 'site size resolved position setters')

_WIDE_STORES = ('movup', 'movap', 'movdq', 'vmovup', 'vmovap', 'vmovdq')


def _overwrites_vtable_slot(insn: L.Insn, regs: dict) -> bool:
    """Does ``insn`` write anything to bytes 0..7 of ``this``?"""
    if not insn.ops or insn.mnemonic in L._NO_WRITE or insn.mnemonic.startswith('j'):
        return False
    mem = L._parse_mem(insn.ops[0])
    if mem is None or mem.index is not None or mem.base not in L._GPR:
        return False
    if regs.get(L._GPR[mem.base][0]) != ('this',):
        return False
    width = (mem.width or 64) // 8
    if insn.mnemonic.startswith(_WIDE_STORES):
        width = max(width, 16)
    return mem.disp < 8 and mem.disp + width > 0


def own_final_store(image: L.CodeImage, function: int, vtables: Dict[int, L.RttiVtable],
                    ctors: L.CtorAnalyzer, cache: dict) -> Optional[str]:
    """Who makes the LAST write to ``[this]`` in ``function``.

    ``'own'``: a vtable store in its own body; ``'callee'``: a constructor
    it calls (or tail-jumps to) with ``this``; ``'other'``: any other write
    to the vtable pointer; None: no write at all.  The walk is the one
    ``CtorAnalyzer`` uses, so both agree on which store is last.
    """
    insns = L.function_insns(image, function, cache)
    end = image.function_end.get(function)
    last = None

    def call_result(insn, regs):
        target = L._imm(insn.ops[0]) if len(insn.ops) == 1 else None
        if target is None or regs.get('rcx') != ('this',):
            return None
        result = ctors.final_vtable(target)
        return ('this',) if result not in (None, L.AMBIGUOUS) else None

    for insn, regs, _slots in L.walk(insns, {'rcx': ('this',)}, call_result):
        store = L._vtable_store(insn, regs)
        if store is not None and store[1] in vtables:
            if store[0] == ('this',):
                last = 'own'
            continue
        if _overwrites_vtable_slot(insn, regs):
            last = 'other'
            continue
        target = L._imm(insn.ops[0]) if len(insn.ops) == 1 else None
        if target is None or regs.get('rcx') != ('this',):
            continue
        tail = insn.mnemonic == 'jmp' and not function <= target < (end or insn.addr + 1)
        if (insn.mnemonic == 'call' or tail) and ctors.final_vtable(target) is not None:
            last = 'callee'
    return last


def find_allocators(image: L.CodeImage, allocator: Optional[int], cache: dict
                    ) -> Dict[int, str]:
    """``{function: size register}``: the engine allocator plus its verified
    one-argument wrappers (``layout_binary_check.find_allocator_wrappers``)."""
    if allocator is None:
        return {}
    allocators = {allocator: 'rdx'}
    direct = L.allocation_sites(image, allocators)
    allocators.update(L.find_allocator_wrappers(
        image, allocator, direct, L._tail_jump_sites(image, allocator), cache))
    return allocators


def allocation_site_facts(image: L.CodeImage, vtables: Dict[int, L.RttiVtable],
                          allocators: Dict[int, str], ctors: L.CtorAnalyzer,
                          cache: dict) -> List[Site]:
    """Every allocation site with what it resolves to and the ordered
    vtable-setting events on its object: ``('store', vtable)`` for an inline
    store, ``('call'|'call_maybe', function)`` for a constructor call."""
    sites = L.allocation_sites(image, allocators)
    functions = sorted({span[0] for span in map(image.containing_range, sites) if span})
    out: List[Site] = []
    for start in functions:
        for site in L._function_allocations(image, start, vtables, allocators, ctors, cache):
            setters = []
            for kind, value in site.events:
                if kind == 'store':
                    setters.append(('store', value))
                elif kind in ('call', 'call_maybe') and \
                        ctors.final_vtable(value) not in (None, L.AMBIGUOUS):
                    setters.append((kind, value))
            out.append(Site(site.rva, site.size, start, L._resolve_site(site, ctors),
                            tuple(setters)))
    return out


# ---------------------------------------------------------------------------
# The analysis of one executable
# ---------------------------------------------------------------------------

class RoleAnalysis:
    """All roles of one image; ``run()`` fills ``roles``, ``skipped``,
    ``stats``."""

    def __init__(self, image: L.CodeImage, allocator: Optional[int] = None, log=None):
        self.image = image
        self.allocator = allocator
        self.log = log or (lambda _text: None)
        self.cache: dict = {}
        self.vtables: Dict[int, L.RttiVtable] = {}
        self.names: Dict[int, str] = {}
        self.slots: Dict[int, List[int]] = {}
        self.users: Dict[int, List[Tuple[int, int]]] = {}
        # {vtable: (function, size or None, deallocator when unsized)}
        self.dtors: Dict[int, Tuple[int, Optional[int], Optional[int]]] = {}
        # {vtable: sizeof(class)} from every sized deleting destructor, also
        # one that identical-code folding shares (same code, same size).
        self.sizes: Dict[int, int] = {}
        self.ctors: Dict[int, Tuple[int, List[Use]]] = {}
        self.clones: Dict[int, Tuple[int, Site]] = {}
        self.clone_slot: Optional[int] = None
        self.sites: List[Site] = []
        self.roles: List[Role] = []
        self.skipped: Counter = Counter()
        self.stats: Counter = Counter()
        self._bases: Dict[int, frozenset] = {}

    # -- facts --------------------------------------------------------------

    def bases(self, vt: int) -> frozenset:
        """Decorated names of the RTTI base classes of vtable ``vt``'s class."""
        if vt not in self._bases:
            self._bases[vt] = frozenset(base_class_names(self.image, vt))
        return self._bases[vt]

    def derives(self, derived_vt: int, base_vt: int) -> bool:
        return self.vtables[base_vt].decorated in self.bases(derived_vt)

    # -- passes -------------------------------------------------------------

    def run(self) -> 'RoleAnalysis':
        started = time.time()
        self.vtables = L.scan_rtti_vtables(self.image)
        self.names, skipped = class_names(self.vtables)
        self.skipped.update(skipped)
        self.slots = vtable_slots(self.image, self.vtables)
        self.users = slot_users(self.slots)
        self.stats['vtables'] = len(self.vtables)
        self.stats['classes'] = sum(1 for vt in self.vtables.values()
                                    if vt.subobject_offset == 0)
        self.stats['classes named'] = len(self.names)
        self.log('  {} RTTI vtables, {} classes ({} with a usable name) [{:.0f}s]'.format(
            len(self.vtables), self.stats['classes'], len(self.names),
            time.time() - started))
        self._find_dtors()
        self.log('  deleting destructors: {} ({} without a size) [{:.0f}s]'.format(
            len(self.dtors), sum(1 for d in self.dtors.values() if d[1] is None),
            time.time() - started))
        analyzer = L.CtorAnalyzer(self.image, self.vtables, self.cache)
        allocators = find_allocators(self.image, self.allocator, self.cache)
        found, notes = discover_allocators(self.image, self.sizes, allocators, analyzer,
                                           self.users, self.cache)
        self.stats.update(notes)
        self.stats['allocators from the address library'] = len(allocators)
        self.stats['allocators found in the binary'] = len(found)
        allocators.update(found)
        self.log('  allocators: {} from the address library (with wrappers), {} found '
                 'in the binary [{:.0f}s]'.format(
                     self.stats['allocators from the address library'], len(found),
                     time.time() - started))
        if allocators:
            self.sites = allocation_site_facts(self.image, self.vtables, allocators,
                                               analyzer, self.cache)
            self.stats['allocation sites'] = len(self.sites)
            self._find_ctors(analyzer)
            self.log('  allocation sites: {}, constructors: {} [{:.0f}s]'.format(
                len(self.sites), len(self.ctors), time.time() - started))
            self._find_clones()
        else:
            self.skipped['no allocator: constructors not searched'] += 1
        self._collect()
        return self

    def _find_dtors(self) -> None:
        """Sized deleting destructors (``layout_binary_check``), and as a
        fallback ones that free without a size through a deallocator at
        least ``_UNSIZED_MIN_USERS`` such destructors share."""
        evidence = L.deleting_dtor_evidence(
            self.image, self.vtables, {vt: None for vt in self.names}, self.cache)
        unsized: Dict[int, Tuple[int, int]] = {}
        for vt in self.names:
            rows = evidence.get(vt, ())
            slots = self.slots.get(vt) or [None]
            if len(rows) == 1:
                candidate = (rows[0].rva, rows[0].size, None)
                self.sizes[vt] = rows[0].size
            elif slots[0] is not None and self.image.is_code(slots[0]):
                deallocator = unsized_deleting_dtor(self.image, slots[0], self.cache)
                if deallocator is not None:
                    unsized[vt] = (slots[0], deallocator)
                else:
                    self.skipped['dtor: slot 0 is not a deleting destructor'] += 1
                continue
            else:
                self.skipped['dtor: slot 0 is not a deleting destructor'] += 1
                continue
            if self.users.get(candidate[0]) != [(vt, 0)]:
                self.skipped['dtor: slot 0 function also in another vtable'] += 1
                continue
            self.dtors[vt] = candidate
        users = Counter(deallocator for _f, deallocator in set(unsized.values()))
        for vt, (function, deallocator) in unsized.items():
            if users[deallocator] < _UNSIZED_MIN_USERS:
                self.skipped['dtor: slot 0 is not a deleting destructor'] += 1
            elif self.users.get(function) != [(vt, 0)]:
                self.skipped['dtor: slot 0 function also in another vtable'] += 1
            else:
                self.dtors[vt] = (function, None, deallocator)

    def _find_ctors(self, analyzer: L.CtorAnalyzer) -> None:
        uses: Dict[int, List[Use]] = defaultdict(list)
        for site in self.sites:
            if site.resolved is None:
                self.stats['sites without a vtable'] += 1
            elif site.resolved == L.AMBIGUOUS:
                self.stats['sites ambiguous'] += 1
            else:
                self.stats['sites resolved'] += 1
            for position, (kind, value) in enumerate(site.setters):
                if kind == 'call':
                    uses[value].append(Use(site.rva, site.size, site.resolved,
                                           position, len(site.setters)))
        for function, rows in sorted(uses.items()):
            reason = self._ctor_refusal(function, rows, analyzer)
            if reason:
                self.skipped['ctor: ' + reason] += 1
                continue
            vt = analyzer.final_vtable(function)
            self.ctors[function] = (vt, [r for r in rows if r.setters == 1 and r.resolved == vt])
            if any(r.resolved not in (vt, None, L.AMBIGUOUS) for r in rows):
                self.stats['ctors also called as a base constructor'] += 1

    def _ctor_refusal(self, function: int, rows: Sequence[Use],
                      analyzer: L.CtorAnalyzer) -> Optional[str]:
        vt = analyzer.final_vtable(function)
        if vt in (None, L.AMBIGUOUS) or self.vtables[vt].subobject_offset != 0:
            return 'final vtable is not a primary vtable'
        if vt not in self.names:
            return 'class name unusable'
        if function in self.users:
            return 'function is a vtable slot'
        if L.deleting_dtor_size(self.image, function, self.cache):
            return 'deleting-destructor shape'
        exact = []
        for row in rows:
            if row.resolved in (None, L.AMBIGUOUS):
                continue                    # the site proves nothing either way
            if row.setters == 1 and row.resolved == vt:
                exact.append(row)
            elif not (row.position == 0 and row.resolved != vt and
                      self.derives(row.resolved, vt)):
                # Only a base constructor that a derived class's inlined
                # constructor calls first may end up under another vtable.
                return 'reached by allocations of another class'
        if not exact:
            return 'constructs no allocation on its own'
        size = self.sizes.get(vt)
        if size is None:
            return 'no deleting-destructor size to confirm'
        if any(row.size != size for row in exact):
            return 'allocation size differs from sizeof(class)'
        if own_final_store(self.image, function, self.vtables, analyzer, self.cache) != 'own':
            return 'last [this] store is not its own vtable store'
        return None

    def _find_clones(self) -> None:
        """NiObject's CreateClone slot, found from the binary (see module doc)."""
        niobject = [vt for vt in self.names if (
            self.vtables[vt].decorated == '.?AVNiObject@@' or
            '.?AVNiObject@@' in self.bases(vt))]
        by_function: Dict[int, List[Site]] = defaultdict(list)
        for site in self.sites:
            by_function[site.function].append(site)
        votes: Counter = Counter()
        candidates: Dict[int, Dict[int, Site]] = defaultdict(dict)
        for vt in niobject:
            for index, function in enumerate(self.slots.get(vt, ())):
                if index == 0:
                    continue
                rows = by_function.get(function, ())
                if len(rows) == 1 and rows[0].resolved == vt:
                    votes[index] += 1
                    candidates[index][vt] = rows[0]
        if not votes:
            return
        ranked = votes.most_common(2)
        slot, count = ranked[0]
        runner_up = ranked[1][1] if len(ranked) > 1 else 0
        self.stats['CreateClone slot votes'] = count
        if count < _CLONE_MIN_CLASSES or count < _CLONE_MARGIN * runner_up:
            self.skipped['clone: no NiObject slot wins clearly'] += 1
            return
        self.clone_slot = slot
        for vt, site in candidates[slot].items():
            function = self.slots[vt][slot]
            others = [(other, index) for other, index in self.users.get(function, ())
                      if other != vt]
            # An inherited (not overridden) CreateClone sits in the same slot
            # of derived classes' vtables: still this class's function.
            if any(index != slot or not self.derives(other, vt) for other, index in others):
                self.skipped['clone: function also used by an unrelated vtable'] += 1
                continue
            self.clones[function] = (vt, site)

    def _collect(self) -> None:
        roles: List[Role] = []
        for vt, (function, size, deallocator) in self.dtors.items():
            if size is not None:
                detail = 'size=0x{:X}'.format(size)
            else:
                detail = 'unsized dealloc=0x{:X}'.format(deallocator)
            roles.append(Role(function, '{}::{}'.format(self.names[vt], DTOR), DTOR, vt, size,
                              '{} vtbl=0x{:X} {}'.format(EVIDENCE_KIND[DTOR], vt, detail)))
        for function, (vt, exact) in self.ctors.items():
            size = self.sizes[vt]
            shown = sorted({row.site for row in exact})
            text = ';'.join('0x{:X}'.format(rva) for rva in shown[:_SITES_SHOWN])
            if len(shown) > _SITES_SHOWN:
                text += ';+{}'.format(len(shown) - _SITES_SHOWN)
            roles.append(Role(function, '{}::{}'.format(self.names[vt], CTOR), CTOR, vt, size,
                              '{} vtbl=0x{:X} size=0x{:X} sites={} alloc={}'.format(
                                  EVIDENCE_KIND[CTOR], vt, size, len(shown), text)))
        for function, (vt, site) in self.clones.items():
            roles.append(Role(function, '{}::{}'.format(self.names[vt], CLONE), CLONE, vt,
                              site.size, '{} vtbl=0x{:X} slot={} size=0x{:X} alloc=0x{:X}'.format(
                                  EVIDENCE_KIND[CLONE], vt, self.clone_slot, site.size,
                                  site.rva)))
        claims: Dict[int, set] = defaultdict(set)
        for role in roles:
            claims[role.rva].add(role.name)
        self.roles = []
        for role in sorted(roles):
            if len(claims[role.rva]) > 1:
                self.skipped['address claimed by two roles'] += 1
                continue
            self.roles.append(role)

    # -- reporting ----------------------------------------------------------

    def class_map(self) -> Dict[str, List[Tuple[int, Optional[int]]]]:
        """``{class_key: [(primary vtable, slot-0 function)]}`` for the audit."""
        out: Dict[str, List[Tuple[int, Optional[int]]]] = defaultdict(list)
        for vt, record in self.vtables.items():
            if record.subobject_offset != 0:
                continue
            try:
                name = self.names.get(vt) or render_class_name(record.decorated)
            except UnsupportedName:
                continue
            slots = self.slots.get(vt) or [None]
            out[class_key(name)].append((vt, slots[0]))
        return out

    def counts(self) -> Dict[str, int]:
        named = Counter(role.role for role in self.roles)
        return {'classes': self.stats['classes'],
                'classes with a usable name': self.stats['classes named'],
                'dtors named': named[DTOR], 'ctors named': named[CTOR],
                'CreateClone named': named[CLONE],
                'classes with a ctor': len({r.vtable for r in self.roles if r.role == CTOR}),
                'allocation sites': self.stats['allocation sites'],
                'rows': len(self.roles)}


def analyze_image(image: L.CodeImage, allocator: Optional[int] = None,
                  log=None) -> RoleAnalysis:
    return RoleAnalysis(image, allocator, log).run()


def resolve_incremental_links(image: L.CodeImage, stubs: Dict[int, int]
                              ) -> Tuple[L.CodeImage, Counter]:
    """An in-memory view of ``image`` with its incremental-linking stubs
    followed: every 8-byte data pointer to a stub (a vtable slot) and every
    ``call``/``jmp rel32`` inside a ``.pdata`` function that reaches a stub
    reaches the stub's target instead.  Through the stubs every slot 0 is a
    one-instruction jump and no allocation reaches a constructor, so without
    this the analysis sees almost nothing (Fallout 76 profile: 1,541
    destructors and no constructors, 16,986 and 1,237 with it).  Instruction
    lengths are unchanged and the file is never touched; the rows keep the
    real RVAs of the function bodies (Ghidra shows a stub as their thunk).
    """
    import numpy as np

    if not stubs:
        return image, Counter()
    sources = np.array(sorted(stubs), dtype=np.int64)
    targets = np.array([stubs[s] for s in sources.tolist()], dtype=np.int64)
    begins = np.asarray(image.range_begins, dtype=np.int64)
    ends = np.asarray(image.range_ends, dtype=np.int64)

    def lookup(values):
        index = np.minimum(np.searchsorted(sources, values), len(sources) - 1)
        return index, sources[index] == values

    stats: Counter = Counter()
    sections = []
    for rva, data in image.sections:
        if image.is_code(rva):
            raw = np.frombuffer(data, dtype=np.uint8).copy()
            if len(raw) < 5:
                sections.append((rva, data))
                continue
            index = np.nonzero((raw[:-4] == 0xE8) | (raw[:-4] == 0xE9))[0]
            source = rva + index
            slot = np.searchsorted(begins, source, side='right') - 1
            inside = (slot >= 0) & (source < ends[np.maximum(slot, 0)])
            where, hit = lookup(source + 5 + L._rel32(raw, index))
            hit &= inside
            rel = (targets[where[hit]] - (source[hit] + 5)) & 0xFFFFFFFF
            for byte in range(4):
                raw[index[hit] + 1 + byte] = ((rel >> (8 * byte)) & 0xFF).astype(np.uint8)
            stats['calls and jumps followed through a stub'] += int(hit.sum())
            sections.append((rva, raw.tobytes()))
        else:
            usable = len(data) // 8 * 8
            words = np.frombuffer(data[:usable], dtype='<u8').astype(np.int64)
            where, hit = lookup(words - image.image_base)
            if hit.any():
                words = words.copy()
                words[hit] = targets[where[hit]] + image.image_base
            stats['data pointers followed through a stub'] += int(hit.sum())
            sections.append((rva, words.astype('<u8').tobytes() + bytes(data[usable:])))
    resolved = L.CodeImage(image.image_base, image.image_size, sections, image.executable,
                           list(zip(image.range_begins, image.range_ends)), image.sha256,
                           image.path)
    return resolved, stats


# ---------------------------------------------------------------------------
# Name table output
# ---------------------------------------------------------------------------

def table_path(sha256: str, out_dir: str = TABLE_DIR) -> str:
    return os.path.join(out_dir, sha256[:12], TABLE_NAME)


def write_table(path: str, sha256: str, roles: Sequence[Role],
                generator: str = GENERATOR) -> None:
    """Write a ``bgs-name-table v1`` CSV (UTF-8, LF), atomically."""
    if not re.match(r'[0-9a-f]{64}\Z', sha256 or ''):
        raise ValueError('exe_sha256 must be 64 lowercase hex digits')
    import tempfile
    parent = os.path.dirname(os.path.abspath(path)) or '.'
    os.makedirs(parent, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=os.path.basename(path) + '.',
                                suffix='.tmp', dir=parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as handle:
            handle.write('{}\n# exe_sha256={}\n# source={}\n# generator={}\n'.format(
                MAGIC, sha256, SOURCE, generator))
            writer = csv.writer(handle, lineterminator='\n')
            writer.writerow(['rva', 'name', 'kind', 'evidence'])
            for role in sorted(roles):
                writer.writerow(['0x{:08X}'.format(role.rva), role.name, 'func', role.evidence])
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


# ---------------------------------------------------------------------------
# Precision audit against the generated importers
# ---------------------------------------------------------------------------

SAME, COMPATIBLE, TRUNCATED, PLACEHOLDER, CONFLICT, UNNAMED = (
    'same', 'compatible', 'truncated', 'placeholder', 'conflict', 'unnamed')
VERDICTS = (SAME, COMPATIBLE, TRUNCATED, PLACEHOLDER, CONFLICT, UNNAMED)
# The Fallout 4 community PDB names are cut off near 100 characters.
_TRUNCATED_MIN = 90
_DTOR_LEAVES = re.compile(
    r"(?:dtor|Dtor|dtor_deleting|__vecDelDtor|DeletingDestructor|"
    r"`?(?:scalar|vector)[ _]deleting[ _]destructor'?)\Z")
_CTOR_LEAVES = re.compile(r'(?:ctor|Ctor|Constructor|Construct|Impl_ctor)(?:_?\d+)?\Z')
# Slot / address placeholders some tables carry instead of a name.
_PLACEHOLDER_LEAVES = re.compile(
    r'(?:(?:FUN|sub|thunk_FUN|LAB|nullsub)_[0-9A-Fa-f]+|sub|Func\d+(?:_v\d+)?|'
    r'Unk_?[0-9A-Fa-f]+|unk\d*)\Z')
def _word(pattern: str) -> 're.Pattern':
    """``pattern`` as a whole word, where ``_`` separates words too
    (``NiTMap_uint32_bool_``)."""
    return re.compile(r'(?<![A-Za-z0-9])(?:{})(?![A-Za-z0-9])'.format(pattern))


_SPELLINGS = (
    (_word(r'unsigned[\s_]+__int64|uint64(?:_t)?|ulonglong'), 'ulonglong'),
    (_word(r'__int64|int64(?:_t)?|longlong'), 'longlong'),
    (_word(r'unsigned[\s_]+int|uint32(?:_t)?'), 'uint'),
    (_word(r'int32(?:_t)?'), 'int'),
    (_word(r'unsigned[\s_]+short|uint16(?:_t)?'), 'ushort'),
    (_word(r'int16(?:_t)?'), 'short'),
    (_word(r'unsigned[\s_]+char|uint8(?:_t)?'), 'uchar'),
    (_word(r'unsigned[\s_]+long'), 'ulong'),
    (_word(r'class|struct|enum|const|volatile|__ptr64'), ''),
    # Tables disagree on spelling the anonymous namespace at all.
    (re.compile(r"`?anonymous[\s_]namespace'?|_anonymous_namespace_|\??A0x[0-9a-f]{8}"), ''),
)


def _split_name(name: str) -> List[str]:
    from vtable_name_reconciler import split_qualified
    return split_qualified(name)


def class_key(text: str) -> str:
    """Spelling-independent class key: ``ConcreteFormFactory<AlchemyItem,46>``,
    ``ConcreteFormFactory_AlchemyItem_46_`` and ``RE::ConcreteFormFactory<RE::
    AlchemyItem, 46>`` all map to the same key (``uint``/``uint32``/
    ``unsigned int`` alike; anonymous namespaces ignored)."""
    text = re.sub(r'(?<![A-Za-z0-9_])RE::', '', text)
    for pattern, replacement in _SPELLINGS:
        text = pattern.sub(replacement, text)
    return re.sub(r'[^A-Za-z0-9]', '', text).lower()


def _full_spellings(ours: Role) -> List[str]:
    """Our name plus the other tables' spellings of the same role."""
    our_class = ours.name[:-len(ours.role) - 2]
    simple = re.sub(r'<.*', '', _split_name(our_class)[-1])
    if ours.role == DTOR:
        leaves = ["`scalar_deleting_destructor'", "`vector_deleting_destructor'",
                  '~' + simple]
    elif ours.role == CTOR:
        leaves = [simple]
    else:
        leaves = []
    return [ours.name] + ['{}::{}'.format(our_class, leaf) for leaf in leaves]


def compare_name(ours: Role, theirs: str) -> str:
    """``same`` / ``compatible`` (same class and role, other spelling) /
    ``truncated`` (a cut-off importer name that is a prefix of ours) /
    ``placeholder`` (the importer has no real name there) / ``conflict``
    for one importer name at our row's address."""
    if theirs == ours.name:
        return SAME
    parts = _split_name(theirs)
    leaf = parts[-1].lstrip(':')
    if _PLACEHOLDER_LEAVES.match(leaf):
        return PLACEHOLDER
    if len(theirs) >= _TRUNCATED_MIN and any(
            full.startswith(theirs) for full in _full_spellings(ours)):
        return TRUNCATED
    if len(parts) < 2:
        return CONFLICT
    their_class = '::'.join(parts[:-1])
    our_scopes = _split_name(ours.name)[:-1]
    # CommonLib often drops enclosing namespaces (``LooseFileStream`` for
    # ``BSResource::`anonymous_namespace'::LooseFileStream``).
    if class_key(their_class) not in {class_key('::'.join(our_scopes[index:]))
                                      for index in range(len(our_scopes))}:
        return CONFLICT
    simple = re.sub(r'<.*', '', our_scopes[-1])
    if ours.role == DTOR:
        # ``Class::~Base``: PDB-derived tables name the slot by the class
        # that introduced the virtual destructor.
        ok = bool(_DTOR_LEAVES.match(leaf)) or leaf.startswith('~')
    elif ours.role == CTOR:
        ok = bool(_CTOR_LEAVES.match(leaf)) or re.sub(r'<.*', '', leaf) == simple
    else:
        ok = leaf == CLONE
    return COMPATIBLE if ok else CONFLICT


def judge_row(role: Role, theirs: Iterable[str]) -> str:
    """The best verdict over every importer name at the row's address."""
    found = {compare_name(role, name) for name in theirs}
    for verdict in (SAME, COMPATIBLE, TRUNCATED, CONFLICT, PLACEHOLDER):
        if verdict in found:
            return verdict
    return UNNAMED


def _generated_symbols():
    path = os.path.join(os.path.dirname(_CORE_DIR), 'commonlibvr', 'generated_symbols.py')
    spec = importlib.util.spec_from_file_location('_bgs_roles_generated_symbols', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def importer_function_names(importer_path: str, rva_key: str, sha256: str
                            ) -> Dict[int, set]:
    """``{rva: {name}}`` of the importer's function symbols bound to this
    executable (``target_sha256[rva_key]`` must match when recorded).  The
    importer is parsed, never executed; names are cut like the importer
    cuts them (``sanitize_symbol_name``)."""
    from ghidra_import_gen import sanitize_symbol_name
    loader = _generated_symbols()
    out: Dict[int, set] = defaultdict(set)
    with open(importer_path, encoding='utf-8') as handle:
        for line in handle:
            if not line.startswith(('SYMBOLS = ', 'FALLBACK_SYMBOLS = ')):
                continue
            for symbol in loader.assignment_value(line):
                rva = symbol.get(rva_key)
                if symbol.get('t') != 'func' or not isinstance(rva, int):
                    continue
                bound = symbol.get('target_sha256')
                if isinstance(bound, dict):     # per version key; a str binds them all
                    bound = bound.get(rva_key)
                if bound and str(bound).lower() != sha256:
                    continue
                name = sanitize_symbol_name(symbol.get('n'))
                if name:
                    out[rva].add(name)
    return out


def _importer_version_keys(importer_path: str) -> Dict[str, tuple]:
    with open(importer_path, encoding='utf-8') as handle:
        for line in handle:
            if line.startswith('VERSION_KEYS = '):
                return ast.literal_eval(line.split('=', 1)[1].strip())
            if line.startswith('SYMBOLS = '):
                break
    return {}


def audit_sources(runtime: Optional[L.Runtime], importer_dir: str = IMPORTER_DIR
                  ) -> List[Tuple[str, str]]:
    """``[(importer path, rva key)]`` to audit an executable of ``runtime``
    against: its own importer(s), else one of the same ID space that also
    carries this version's addresses (the Skyrim importers carry 1.6.1170)."""
    if runtime is None:
        return []
    own = [r for r in L.RUNTIMES if r.exe_dir == runtime.exe_dir]
    related = [r for r in L.RUNTIMES if r.id_space == runtime.id_space and r not in own]
    for group in (own, related):
        found = []
        for candidate in group:
            path = os.path.join(importer_dir, candidate.importer + '.py')
            if not os.path.isfile(path):
                continue
            key = _importer_version_keys(path).get(runtime.version, (None,))[0]
            if key:
                found.append((path, key))
        if found:
            return found[:1]
    return []


def conflict_note(role: Role, theirs: Iterable[str],
                  classes: Optional[Dict[str, List[Tuple[int, Optional[int]]]]]) -> str:
    """Why the binary contradicts a conflicting importer name, when it can
    tell: the importer's class is another RTTI class of this image, with its
    own vtable (and, for a destructor, its own slot-0 function)."""
    if not classes:
        return ''
    notes = []
    for name in theirs:
        parts = _split_name(name)
        if len(parts) < 2:
            continue
        for vt, slot0 in classes.get(class_key('::'.join(parts[:-1])), ()):
            if vt == role.vtable:
                continue
            if role.role == DTOR and slot0 is not None and slot0 != role.rva:
                notes.append('{} has its own vtable 0x{:X} with slot 0 at 0x{:X}'.format(
                    '::'.join(parts[:-1]), vt, slot0))
            elif role.role != DTOR:
                notes.append('{} has its own vtable 0x{:X}; this function builds '
                             'vtable 0x{:X}'.format('::'.join(parts[:-1]), vt, role.vtable))
    return '; '.join(notes)


def audit(roles: Sequence[Role], names_at: Dict[int, set],
          classes: Optional[Dict[str, List[Tuple[int, Optional[int]]]]] = None) -> dict:
    """Agreement of ``roles`` with the importer names at the same RVAs.

    ``classes`` (``{class_key: [(primary vtable, slot-0 function)]}``) lets
    a conflict be marked as refuted by the binary."""
    verdicts: Counter = Counter()
    per_role: Dict[str, Counter] = defaultdict(Counter)
    conflicts: List[Tuple[Role, str, str]] = []
    rows = []
    for role in sorted(roles):
        theirs = sorted(names_at.get(role.rva, ()))
        verdict = judge_row(role, theirs)
        note = conflict_note(role, theirs, classes) if verdict == CONFLICT else ''
        if verdict == CONFLICT:
            conflicts.append((role, ' | '.join(theirs), note))
        verdicts[verdict] += 1
        per_role[role.role][verdict] += 1
        rows.append((role, verdict, ' | '.join(theirs), note))
    # Recall: role names the importer gives RTTI classes of this image at
    # addresses we leave unnamed.
    ours = {role.rva for role in roles}
    missed: Counter = Counter()
    for rva, theirs in names_at.items():
        if rva in ours:
            continue
        for name in theirs:
            parts = _split_name(name)
            if len(parts) < 2:
                continue
            owner, leaf = '::'.join(parts[:-1]), parts[-1].lstrip(':')
            if classes is not None and class_key(owner) not in classes:
                continue
            if _DTOR_LEAVES.match(leaf):
                missed[DTOR] += 1
            elif leaf == CLONE:
                missed[CLONE] += 1
            elif _CTOR_LEAVES.match(leaf) or \
                    re.sub(r'<.*', '', leaf) == re.sub(r'<.*', '', parts[-2]):
                missed[CTOR] += 1
    return {'verdicts': verdicts, 'per_role': per_role, 'conflicts': conflicts,
            'refuted': sum(1 for _r, _t, note in conflicts if note),
            'importer_role_names_not_ours': missed, 'rows': rows}


def agreement(verdicts: Counter) -> Tuple[int, int]:
    """``(agreeing, judged)``: rows the importer names with a real name, and
    how many of those agree (same, compatible, or a cut-off prefix of ours)."""
    agree = verdicts[SAME] + verdicts[COMPATIBLE] + verdicts[TRUNCATED]
    return agree, agree + verdicts[CONFLICT]


def write_audit(path: str, result: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(['rva', 'name', 'role', 'verdict', 'importer_names', 'note',
                         'evidence'])
        for role, verdict, theirs, note in result['rows']:
            writer.writerow(['0x{:08X}'.format(role.rva), role.name, role.role, verdict,
                             theirs, note, role.evidence])


# ---------------------------------------------------------------------------
# Executables and the command line
# ---------------------------------------------------------------------------

def runtime_for_exe(exe_path: str, repo_dir: str = REPO_DIR) -> Optional[L.Runtime]:
    """The ``layout_binary_check`` runtime staged in the exe's directory."""
    directory = os.path.normcase(os.path.dirname(os.path.abspath(exe_path)))
    for runtime in L.RUNTIMES:
        if os.path.normcase(os.path.join(repo_dir, 'exes', *runtime.exe_dir)) == directory:
            return runtime
    return None


def staged_executables(repo_dir: str = REPO_DIR) -> List[str]:
    out = []
    for exe_dir in STAGED:
        path = L.staged_executable_in(exe_dir, repo_dir)
        if path:
            out.append(path)
        else:
            print('exes/{}: no staged executable; skipped'.format('/'.join(exe_dir)))
    return out


def _hex(value: Optional[int]) -> str:
    return '' if value is None else '0x{:X}'.format(value)


def sibling_table_names(table: str, sha256: str) -> Dict[str, Dict[int, set]]:
    """``{source: {rva: {name}}}`` of the other name tables written for the
    same executable next to ``table`` (functions only)."""
    out: Dict[str, Dict[int, set]] = {}
    directory = os.path.dirname(os.path.abspath(table))
    for entry in sorted(os.listdir(directory)) if os.path.isdir(directory) else ():
        path = os.path.join(directory, entry)
        if entry == TABLE_NAME or not entry.endswith('.csv'):
            continue
        with open(path, encoding='utf-8-sig') as handle:
            lines = handle.read().splitlines()
        if not lines or lines[0].strip() != MAGIC:
            continue
        meta = dict(line[1:].strip().partition('=')[::2] for line in lines
                    if line.startswith('#') and '=' in line)
        if meta.get('exe_sha256', '').lower() != sha256:
            continue
        names: Dict[int, set] = defaultdict(set)
        for row in csv.DictReader(line for line in lines if not line.startswith('#')):
            if (row.get('kind') or '').strip() == 'func' and row.get('name'):
                names[int(row['rva'], 16)].add(row['name'].strip())
        out[meta.get('source') or os.path.splitext(entry)[0]] = names
    return out


def _audit_report(label: str, roles: Sequence[Role], names_at: Dict[int, set], classes,
                  audit_path: str, log, examples: int = 10) -> dict:
    """Audit ``roles`` against one reference, write its CSV, log it."""
    result = audit(roles, names_at, classes)
    write_audit(audit_path, result)
    verdicts = result['verdicts']
    agree, judged = agreement(verdicts)
    log('  audit vs {}: {} same, {} compatible, {} truncated-prefix, {} conflict '
        '({} refuted by the binary), {} placeholder, {} unnamed ({:.2%} agreement of '
        '{} judged)'.format(
            label, verdicts[SAME], verdicts[COMPATIBLE], verdicts[TRUNCATED],
            verdicts[CONFLICT], result['refuted'], verdicts[PLACEHOLDER], verdicts[UNNAMED],
            agree / judged if judged else 1.0, judged))
    for role_name, counts in sorted(result['per_role'].items()):
        log('    {:<12} {}'.format(role_name, ', '.join(
            '{} {}'.format(counts[v], v) for v in VERDICTS if counts[v])))
    for role, theirs, note in result['conflicts'][:examples]:
        log('    conflict 0x{:X} {} <> {}{}'.format(
            role.rva, role.name, theirs, ' [{}]'.format(note) if note else ''))
    log('    -> {}'.format(audit_path))
    return {'reference': label, 'reference_function_rvas': len(names_at),
            'verdicts': dict(verdicts), 'refuted_conflicts': result['refuted'],
            'per_role': {k: dict(v) for k, v in result['per_role'].items()},
            'reference_role_names_not_ours': dict(result['importer_role_names_not_ours']),
            'conflict_examples': [[_hex(r.rva), r.name, theirs, note]
                                  for r, theirs, note in result['conflicts'][:40]],
            'audit_csv': audit_path}


def process(exe_path: str, out_dir: str = TABLE_DIR, evidence_dir: str = EVIDENCE_DIR,
            importer_dir: str = IMPORTER_DIR, allocator: Optional[int] = None,
            run_audit: bool = True, repo_dir: str = REPO_DIR, log=print) -> dict:
    """Analyse one executable, write its table (and audit); a summary dict."""
    runtime = runtime_for_exe(exe_path, repo_dir)
    image = L.CodeImage.from_file(exe_path)
    log('{} (sha256 {}):'.format(exe_path, image.sha256[:12]))
    stubs = L.incremental_link_stubs(
        ((rva, data) for rva, data, code in image.section_bytes() if code),
        image.range_begins, image.range_ends)
    image, followed = resolve_incremental_links(image, stubs)
    if stubs:
        log('  incremental-linking table: {} jmp stubs followed ({})'.format(
            len(stubs), ', '.join('{} {}'.format(v, k) for k, v in sorted(followed.items()))))
    if allocator is None and runtime is not None:
        allocator = L.allocator_rva(runtime, repo_dir)
        if allocator is not None and allocator not in image.function_end:
            log('  allocator ID {} -> 0x{:X} is not a .pdata function start; only '
                'allocators found in the binary are used'.format(runtime.allocator_id, allocator))
            allocator = None
    analysis = analyze_image(image, allocator, log=log)
    path = table_path(image.sha256, out_dir)
    write_table(path, image.sha256, analysis.roles)
    summary = dict(analysis.counts(), exe=exe_path, sha256=image.sha256,
                   allocator=_hex(allocator), clone_slot=analysis.clone_slot,
                   table=path, skipped=dict(analysis.skipped),
                   site_stats={k: v for k, v in analysis.stats.items() if k.startswith('sites')},
                   allocators={k: v for k, v in analysis.stats.items() if 'allocator' in k},
                   ctors_also_base=analysis.stats['ctors also called as a base constructor'])
    if stubs:
        summary['incremental_link'] = dict(followed, stubs=len(stubs))
    log('  ' + ', '.join('{} {}'.format(v, k) for k, v in analysis.counts().items()))
    for reason, count in sorted(analysis.skipped.items()):
        log('    skipped {:>6}  {}'.format(count, reason))
    log('  table: {}'.format(path))
    if run_audit:
        sources = audit_sources(runtime, importer_dir)
        if not sources:
            log('  audit: no generated importer for this executable')
        classes = analysis.class_map()
        for importer_path, key in sources:
            names_at = importer_function_names(importer_path, key, image.sha256)
            summary['audit'] = _audit_report(
                '{} [{}]'.format(os.path.basename(importer_path), key), analysis.roles,
                names_at, classes,
                os.path.join(evidence_dir, '{}.audit.csv'.format(image.sha256[:12])), log)
            del names_at
        summary['table_audits'] = {}
        for source, names_at in sibling_table_names(path, image.sha256).items():
            summary['table_audits'][source] = _audit_report(
                '{} table'.format(source), analysis.roles, names_at, classes,
                os.path.join(evidence_dir, '{}.{}.audit.csv'.format(image.sha256[:12], source)),
                log, examples=5)
    del analysis, image
    gc.collect()
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('exes', nargs='*', help='executables (default: every staged one)')
    ap.add_argument('--out-dir', default=TABLE_DIR)
    ap.add_argument('--evidence-dir', default=EVIDENCE_DIR)
    ap.add_argument('--importer-dir', default=IMPORTER_DIR)
    ap.add_argument('--allocator-rva', type=lambda text: int(text, 16),
                    help='engine allocator RVA (hex) for an exe outside exes/')
    ap.add_argument('--no-audit', action='store_true')
    args = ap.parse_args(argv)
    targets = args.exes or staged_executables()
    summaries = []
    for exe in targets:
        summaries.append(process(exe, args.out_dir, args.evidence_dir, args.importer_dir,
                                 args.allocator_rva, not args.no_audit,
                                 log=lambda text: print(text, flush=True)))
    if summaries:
        os.makedirs(args.evidence_dir, exist_ok=True)
        with open(os.path.join(args.evidence_dir, 'summary.json'), 'w',
                  encoding='utf-8', newline='\n') as handle:
            json.dump(summaries, handle, indent=1, sort_keys=True)
            handle.write('\n')
        print('\n{:<44} {:>8} {:>7} {:>7} {:>6} {:>9} {:>9}'.format(
            'executable', 'classes', 'dtors', 'ctors', 'clone', 'conflict', 'agree'))
        for row in summaries:
            verdicts = Counter(row.get('audit', {}).get('verdicts', {}))
            agree, judged = agreement(verdicts)
            print('{:<44} {:>8} {:>7} {:>7} {:>6} {:>9} {:>9}'.format(
                _shown(row['exe']), row['classes'], row['dtors named'], row['ctors named'],
                row['CreateClone named'], verdicts[CONFLICT] if 'audit' in row else '-',
                '{:.2%}'.format(agree / judged) if judged else '-'))
    return 0


def _shown(path: str) -> str:
    try:
        return os.path.relpath(path, REPO_DIR)
    except ValueError:              # another drive
        return path


if __name__ == '__main__':
    sys.exit(main())
