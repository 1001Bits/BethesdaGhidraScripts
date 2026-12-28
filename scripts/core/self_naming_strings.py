"""Name functions from the qualified names they print about themselves.

Engine code names itself in strings: ``__FUNCTION__`` literals handed to
asserts and profilers (``"bhkWorld::Update"``), Havok timer markers
(``"TthkbClipGenerator::update"`` -- ``Tt``/``Lt`` + the timed function) and
log messages that open with their own name (``"Sprite::AddDisplayObject():
unknown cid = %d"``).  A string that only one function references names that
function.  Everything here reads the PC executable itself: no PDB, no Ghidra.

Rules (precision first; every skipped string or function is counted by reason):

* The string lives in read-only initialized data and starts with a qualified
  name ``A::B[::C...]`` -- plain identifiers, an optional ``~`` on the last
  part, no templates or operators.  A leaf spelled like data (``m_x``,
  ``s_x``, ``kX``) is refused.
* The rest of the string makes it SELF-identifying: nothing (``bare``), a
  parameter list ``(...)`` alone, or a message opened by ``:``, ``(...):``,
  `` - `` or ``(...) - ``.  A message that mentions a second qualified name
  or a call (``call``/``called``/``calling``/``from``/``via``/``invoke``)
  may be naming a callee and is skipped.
* The owner (``A::B`` of ``A::B::C``) is a real class of this executable: an
  RTTI TypeDescriptor class name first, else a struct/class record of the
  generated importers of the same game.  An owner spelled without its
  namespaces is expanded when exactly one known class ends with it.  A name
  that is itself a type (``"BSConnectPoint::Parents"`` is an NiRTTI type
  name) is no function.
* A bare name without a Havok timer prefix is as often a type, job or
  stream label as a ``__FUNCTION__`` (Starfield's reflection registers
  ``"BGSActorValueActivity::ComparisonTargetType"``): it is accepted only
  when the function is a slot of the owner's own RTTI vtable and the leaf
  does not end in ``Stream``/``Job``.
* Code references are RIP-relative operands (``lea``/``mov``/``movups`` ...),
  found by a byte scan and each confirmed by capstone in its ``.pdata``
  range.  Every reference must lie in ONE function (chained unwind fragments
  are resolved to the function they belong to); a reference outside
  ``.pdata``, an unconfirmed one, or a pointer to the string stored in data
  skips the string.
* A function that references self-naming strings with DIFFERENT plain names
  (an inlined callee's timer, a timer around a callee) is skipped, and so is
  a name that would land on more than one function.  Template/operator
  strings (inlined ``hkArrayBase<T>::operator []`` asserts) never name a
  function here and do not count against one.

Evidence is ``string 0x<rva> "<text>"``; ``vtable=<Class> slot <n>`` is added
when the function also sits in its owner's vtable.

Output (the shared name-table contract), one CSV per executable at
``build/name_tables/<sha256[:12]>/self_naming.csv``; per-string verdicts and
the comparison with the names the generated importers place at the same RVA
go to ``build/evidence/self_naming/``.

Command line::

    py -3.12 scripts/core/self_naming_strings.py            # every staged x64 exe
    py -3.12 scripts/core/self_naming_strings.py exes/f4/240/Fallout4.exe
"""
from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter, defaultdict, namedtuple
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from pe_unwind import UNW_FLAG_CHAININFO, parse_unwind_info  # noqa: E402
from vtable_label_check import (  # noqa: E402
    UnsupportedName, parse_type_descriptor_name)

REPO_DIR = os.path.dirname(os.path.dirname(_CORE_DIR))
OUT_DIR = os.path.join(REPO_DIR, 'build', 'name_tables')
REPORT_DIR = os.path.join(REPO_DIR, 'build', 'evidence', 'self_naming')
IMPORTER_DIR = os.path.join(REPO_DIR, 'ghidrascripts')

SOURCE = 'self_naming'
TABLE_NAME = 'self_naming.csv'
MAGIC = '# bgs-name-table v1'
GENERATOR = ('self_naming_strings.py functions named by the qualified name '
             'they print (__FUNCTION__ markers, Havok timers, Class::Method '
             'messages)')
_SHA256 = re.compile(r'[0-9a-f]{64}\Z')

# The x64 runtimes whose staged executable is analysed by default.
STAGED = (('skyrim', 'se'), ('skyrim', 'ae'), ('skyrim', '16640'),
          ('skyrim', '17104'), ('skyrim', 'vr'), ('f4', '240'), ('f4', 'ng'),
          ('f4', 'vr'), ('starfield', '244'), ('starfield', 'sf'),
          ('fo76', 'profile'), ('eso', 'live'))
# Game of every generated importer: its records are the "known classes".
# Fallout 76 and ESO have no headers and so no importer: their owners are RTTI
# classes only (another game's records are no evidence for this executable).
IMPORTER_GAMES = {
    'skyrim': ('CommonLibImport_SE', 'CommonLibImport_AE',
               'CommonLibImport_AE_1_6_640', 'CommonLibImport_AE_1_7_104',
               'CommonLibImport_VR', 'CommonLibImport_CLVR_VR'),
    'f4': ('CommonLibImport_F4_240', 'CommonLibImport_F4_221',
           'CommonLibImport_F4_NG', 'CommonLibImport_CLF4VR_VR'),
    'starfield': ('CommonLibImport_SF', 'CommonLibImport_SF_236'),
}

EVIDENCE_TEXT = 96          # characters of the string quoted in evidence
_STRING_LIMIT = 1024        # longest string read at a referenced address
_HAVOK_TIMER_PREFIXES = ('Tt', 'Lt')

# String verdicts (one per referenced string) and function verdicts.
NAMED = 'named'
NOT_QUALIFIED = 'not_a_qualified_name'
NOT_SELF = 'not_self_identifying'
OTHER_SYMBOL = 'names_another_symbol'
MENTIONS_CALL = 'mentions_a_call'
TEMPLATE = 'template_or_operator'
NAMES_TYPE = 'names_a_type'
NAMES_MEMBER = 'names_a_member'
BARE_NOT_VIRTUAL = 'bare_name_not_in_owner_vtable'
BARE_LABEL = 'bare_name_reads_as_label'
OWNER_UNKNOWN = 'owner_not_a_class'
OWNER_AMBIGUOUS = 'owner_ambiguous'
DATA_REF = 'pointer_in_data'
OUTSIDE_PDATA = 'reference_outside_pdata'
UNCONFIRMED = 'unconfirmed_reference'
SEVERAL_FUNCTIONS = 'several_functions'
FUNCTION_CONFLICT = 'function_has_other_self_names'
NAME_REPEATED = 'name_on_several_functions'

Section = namedtuple('Section', 'name rva data executable writable')
Claim = namedtuple('Claim', 'qname form prefix verdict')
Reference = namedtuple('Reference', 'site insn function')
StringRow = namedtuple(
    'StringRow', 'rva text qname form name owner_kind functions refs verdict')
NameRow = namedtuple('NameRow', 'rva name kind evidence strings')


# ---------------------------------------------------------------------------
# PE image: file-backed sections and .pdata functions
# ---------------------------------------------------------------------------

class PEImage:
    """File-backed sections of one PE32+ plus its ``.pdata`` ranges.

    ``runtime_functions`` are ``(begin, end, function)`` triples: ``function``
    is the entry the range belongs to -- ``begin`` itself, or for a chained
    unwind fragment the start of the function it continues (None when that
    chain does not resolve).
    """

    def __init__(self, image_base: int, sections: Iterable[Section],
                 runtime_functions: Iterable[Tuple[int, int, Optional[int]]] = (),
                 sha256: str = '', path: str = ''):
        self.image_base = int(image_base)
        self.sections = sorted(sections, key=lambda s: s.rva)
        self._starts = [s.rva for s in self.sections]
        self.sha256 = sha256
        self.path = path
        self.set_runtime_functions(runtime_functions)

    @classmethod
    def from_file(cls, path: str) -> 'PEImage':
        with open(path, 'rb') as stream:
            data = stream.read()
        manifest = _pe_manifest(data)
        if manifest['machine'] != 0x8664 or manifest['magic'] != 0x20B:
            raise ValueError('self-naming scan requires an AMD64 PE32+: {}'.format(path))
        view = memoryview(data)
        sections = []
        for name, rva, vsize, raw_off, raw_size, chars in manifest['sections']:
            size = min(raw_size, vsize) if vsize else raw_size
            if not raw_size or not size:
                continue
            sections.append(Section(name, rva, view[raw_off:raw_off + size],
                                    bool(chars & 0x20000000), bool(chars & 0x80000000)))
        image = cls(manifest['image_base'], sections, (),
                    hashlib.sha256(data).hexdigest(), path)
        image.set_runtime_functions(read_runtime_functions(image, *manifest['exception']))
        return image

    def set_runtime_functions(self, triples: Iterable[Tuple[int, int, Optional[int]]]):
        ranges = sorted((int(b), int(e), f) for b, e, f in triples if b < e)
        self.range_begins = [b for b, _e, _f in ranges]
        self.range_ends = [e for _b, e, _f in ranges]
        self.range_functions = [f for _b, _e, f in ranges]

    def section_at(self, rva: int) -> Optional[Section]:
        index = bisect.bisect_right(self._starts, rva) - 1
        if index >= 0:
            section = self.sections[index]
            if rva < section.rva + len(section.data):
                return section
        return None

    def read(self, rva: int, size: int) -> Optional[bytes]:
        section = self.section_at(rva)
        if section is None or size <= 0:
            return None
        chunk = bytes(section.data[rva - section.rva:rva - section.rva + size])
        return chunk if len(chunk) == size else None

    def cstring(self, rva: int, limit: int = _STRING_LIMIT) -> Optional[bytes]:
        section = self.section_at(rva)
        if section is None:
            return None
        begin = rva - section.rva
        chunk = bytes(section.data[begin:begin + limit])
        end = chunk.find(b'\0')
        return chunk[:end] if end >= 0 else None

    def range_at(self, rva: int) -> Optional[Tuple[int, int, Optional[int]]]:
        """``(begin, end, function)`` of the ``.pdata`` range holding ``rva``."""
        index = bisect.bisect_right(self.range_begins, rva) - 1
        if index >= 0 and rva < self.range_ends[index]:
            return (self.range_begins[index], self.range_ends[index],
                    self.range_functions[index])
        return None


def _pe_manifest(data: bytes) -> dict:
    """Headers of an in-memory PE: sections and the exception directory."""
    if data[:2] != b'MZ':
        raise ValueError('missing DOS MZ signature')
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('missing PE signature')
    machine, count, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from(
        '<HHIIIHH', data, pe + 4)
    opt = pe + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    image_base = struct.unpack_from('<Q', data, opt + 24)[0] if magic == 0x20B else 0
    exception = (0, 0)
    if magic == 0x20B and struct.unpack_from('<I', data, opt + 108)[0] > 3:
        exception = struct.unpack_from('<II', data, opt + 112 + 3 * 8)
    sections = []
    table = opt + opt_size
    for index in range(count):
        raw_name, vsize, rva, raw_size, raw_off = struct.unpack_from(
            '<8sIIII', data, table + index * 40)
        chars = struct.unpack_from('<I', data, table + index * 40 + 36)[0]
        if raw_off + raw_size > len(data):
            raise ValueError('section extends beyond the file')
        sections.append((raw_name.split(b'\0', 1)[0].decode('ascii', 'replace'),
                         rva, vsize, raw_off, raw_size, chars))
    return {'machine': machine, 'magic': magic, 'image_base': image_base,
            'sections': sections, 'exception': exception}


def read_runtime_functions(image: PEImage, directory_rva: int, size: int
                           ) -> List[Tuple[int, int, Optional[int]]]:
    """``(begin, end, function)`` for every well-formed ``.pdata`` record.

    A record whose UNWIND_INFO carries ``UNW_FLAG_CHAININFO`` is a fragment
    (a split-off cold block) of another function; it is followed through
    ``pe_unwind.parse_unwind_info`` to the record that starts the function.
    """
    blob = image.read(directory_rva, size - size % 12) if directory_rva and size >= 12 else None
    if blob is None:
        return []
    records = {}
    for begin, end, unwind in struct.iter_unpack('<III', blob):
        section = image.section_at(begin)
        if not (0 < begin < end) or section is None or not section.executable:
            continue
        head = image.read(unwind, 4)
        if head is None or image.section_at(unwind).executable:
            continue
        parent = None
        if (head[0] >> 3) & UNW_FLAG_CHAININFO:
            unwind_section = image.section_at(unwind)
            tail = bytes(unwind_section.data[unwind - unwind_section.rva:
                                             unwind - unwind_section.rva + 4 + 2 * 256 + 12])
            try:
                parent = parse_unwind_info(tail)['chained']['begin_rva']
            except (ValueError, KeyError, struct.error):
                continue
        records[begin] = (end, parent)

    def owner(begin):
        for _depth in range(32):
            record = records.get(begin)
            if record is None:
                return None
            if record[1] is None:
                return begin
            begin = record[1]
        return None

    return [(begin, end, owner(begin)) for begin, (end, _parent) in records.items()]


# ---------------------------------------------------------------------------
# Known classes: RTTI of the executable, records of the generated importers
# ---------------------------------------------------------------------------

_TYPE_DESCRIPTOR_RE = re.compile(rb'\.\?A[UV][\x21-\x7e]{1,2048}?\x00')


def rtti_class_names(image: PEImage) -> Set[str]:
    """Every plain (non-template) class an MSVC TypeDescriptor names."""
    names = set()
    for section in image.sections:
        if section.executable:
            continue
        for match in _TYPE_DESCRIPTOR_RE.finditer(section.data):
            name = plain_class_name(match.group()[:-1].decode('latin-1'))
            if name:
                names.add(name)
    return names


def plain_class_name(decorated: str) -> Optional[str]:
    """``.?AVB@A@@`` -> ``A::B``; None for templates and unsupported names."""
    if '?$' in decorated:
        return None
    try:
        tokens = parse_type_descriptor_name(decorated)
    except UnsupportedName:
        return None
    if tokens and all(kind == 'id' for kind, _text in tokens):
        return '::'.join(text for _kind, text in tokens)
    return None


def vtable_slots(image: PEImage, max_slots: int = 4096) -> Dict[int, Dict[str, int]]:
    """``{function: {class: first slot}}`` over every RTTI vtable.

    Vtables come from ``layout_binary_check.scan_rtti_vtables`` (COL ->
    TypeDescriptor); slots are read until the first qword that is not a
    pointer into code or the start of the next vtable.  In an incrementally
    linked build a slot holds a ``jmp`` stub; it is followed to the function
    body, the function a string reference lies in.
    """
    from layout_binary_check import incremental_link_stubs, scan_rtti_vtables
    from vtable_label_check import SectionImage

    data = [(s.rva, bytes(s.data)) for s in image.sections if not s.executable]
    size = max((s.rva + len(s.data) for s in image.sections), default=0)
    found = scan_rtti_vtables(SectionImage(image.image_base, size, data))
    stubs = incremental_link_stubs(
        ((s.rva, s.data) for s in image.sections if s.executable),
        image.range_begins, image.range_ends)
    out: Dict[int, Dict[str, int]] = defaultdict(dict)
    for vtable in sorted(found):
        name = plain_class_name(found[vtable].decorated)
        if name is None:
            continue
        for slot in range(max_slots):
            rva = vtable + slot * 8
            if slot and rva in found:
                break
            raw = image.read(rva, 8)
            if raw is None:
                break
            target = struct.unpack('<Q', raw)[0] - image.image_base
            section = image.section_at(target) if 0 <= target < size else None
            if section is None or not section.executable:
                break
            out[stubs.get(target, target)].setdefault(name, slot)
    return dict(out)


_RECORD_ROW = re.compile(r"\s*\('(?:[^'\\]|\\.)*', '((?:[^'\\]|\\.)*)', '(\w+)', ")
_ENUM_ROW = re.compile(r"\s*\('(?:[^'\\]|\\.)*', '((?:[^'\\]|\\.)*)', \d")
_RE_ROOT = re.compile(r'^(?:RE::)+')


def importer_types(path: str) -> Tuple[Set[str], Set[str]]:
    """``(classes, types)`` a generated importer declares, without ``RE::``.

    ``classes`` are its struct/class records; ``types`` adds unions and
    enums.  The file is read line by line, never executed.
    """
    classes, types = set(), set()
    section = None
    with open(path, encoding='utf-8') as handle:
        for line in handle:
            if section is None:
                if line.startswith('STRUCTS = ['):
                    section = 'STRUCTS'
                elif line.startswith('ENUMS = ['):
                    section = 'ENUMS'
                elif line.startswith('SYMBOLS = '):
                    break
                continue
            if line.startswith(']'):
                section = None
                continue
            if section == 'STRUCTS':
                match = _RECORD_ROW.match(line)
                if match and match.group(2) != 'namespace':
                    name = _RE_ROOT.sub('', match.group(1))
                    types.add(name)
                    if match.group(2) in ('struct', 'class'):
                        classes.add(name)
            else:
                match = _ENUM_ROW.match(line)
                if match:
                    types.add(_RE_ROOT.sub('', match.group(1)))
    return classes, types


class ClassIndex:
    """Exact and namespace-suffix lookup over the known class names.

    The executable's own RTTI spelling wins: an owner is looked up there
    first (exactly, then as the unique class ending in ``::owner``) and only
    then among the importer records, which spell CommonLib's view.
    """

    def __init__(self, rtti: Iterable[str], classes: Iterable[str] = (),
                 types: Iterable[str] = ()):
        self.rtti = {c for c in rtti if c}
        self.classes = {c for c in classes if c} - self.rtti
        self.types = self.rtti | self.classes | {t for t in types if t}
        self._rtti_suffix = self._suffixes(self.rtti)
        self._class_suffix = self._suffixes(self.classes)
        self._type_suffix = self._suffixes(self.types)

    @staticmethod
    def _suffixes(names):
        out = defaultdict(set)
        for name in names:
            if '<' in name:
                continue
            parts = name.split('::')
            for start in range(1, len(parts)):
                out['::'.join(parts[start:])].add(name)
        return out

    def owner(self, owner: str) -> Tuple[Optional[str], str]:
        """``(full class, kind)`` for an owner spelling; kind is ``rtti``,
        ``rtti_expanded``, ``importer``, ``importer_expanded``, ``ambiguous``
        or ``unknown``."""
        for exact, suffix, kind in ((self.rtti, self._rtti_suffix, 'rtti'),
                                    (self.classes, self._class_suffix, 'importer')):
            if owner in exact:
                return owner, kind
            matches = suffix.get(owner, ())
            if len(matches) == 1:
                return next(iter(matches)), kind + '_expanded'
            if matches:
                return None, 'ambiguous'
        return None, 'unknown'

    def is_type(self, qname: str) -> bool:
        return qname in self.types or qname in self._type_suffix


# ---------------------------------------------------------------------------
# String classification
# ---------------------------------------------------------------------------

_IDENT = r'[A-Za-z_][A-Za-z0-9_]*'
# The leading qualified name, lenient: templates and operators are matched so
# that they can be refused (and still count as a self-name of the function).
_SEGMENT = r'(?:%s(?:<[^\x00]*?>)?)' % _IDENT
_LEADING_QNAME = re.compile(
    r'(%s(?:::%s)*::(?:operator\b\s*(?:\(\)|\[\]|[^\sA-Za-z0-9_()\[\]]{1,3})|'
    r'operator\s+[a-z]+\b|~?%s))' % (_SEGMENT, _SEGMENT, _IDENT))
_PLAIN_QNAME = re.compile(r'%s(?:::%s)*::~?%s\Z' % (_IDENT, _IDENT, _IDENT))
_ANY_QNAME = re.compile(r'[A-Za-z_]\w*(?:<[^>]*>)?::~?[A-Za-z_]')
_CALL_WORDS = re.compile(r'\b(?:call|calls|called|calling|from|via|invoke|invokes|'
                         r'invoked|invoking)\b', re.IGNORECASE)


def _matching_paren(text: str, start: int) -> int:
    depth = 0
    for index in range(start, len(text)):
        if text[index] == '(':
            depth += 1
        elif text[index] == ')':
            depth -= 1
            if depth == 0:
                return index
    return -1


def self_name_form(text: str) -> Tuple[Optional[str], Optional[str], str]:
    """``(qname, form, verdict)`` of the qualified name ``text`` opens with.

    ``form`` is ``bare`` (the whole string, optionally with a parameter
    list) or ``message`` (followed by ``:``, `` - `` or ``(...)`` and one of
    those).  ``verdict`` is ``''`` for a self-identifying string, else the
    reason it is not.
    """
    match = _LEADING_QNAME.match(text)
    if not match:
        return None, None, NOT_QUALIFIED
    qname = match.group(1)
    rest = text[match.end():]
    params = ''
    if rest.startswith('('):
        close = _matching_paren(rest, 0)
        if close < 0:
            return qname, None, NOT_SELF
        params, rest = rest[:close + 1], rest[close + 1:]
    if not rest:
        form = 'bare'
    elif rest.startswith(':') or rest.startswith(' - '):
        form = 'message'
    else:
        return qname, None, NOT_SELF
    if _ANY_QNAME.search(params + rest):
        return qname, form, OTHER_SYMBOL
    if _CALL_WORDS.search(params + rest):
        return qname, form, MENTIONS_CALL
    return qname, form, ''


def classify(text: str, classes: ClassIndex) -> Claim:
    """The self-name a string claims, with a Havok timer prefix removed.

    ``Tt``/``Lt`` + name is a Havok monitor-stream timer; the prefix is
    dropped when the remaining name has a known owner or the raw one has not.
    """
    raw = self_name_form(text)
    candidates = [(raw, '')]
    if text[:2] in _HAVOK_TIMER_PREFIXES:
        stripped = self_name_form(text[2:])
        if stripped[0] is not None and (_owner_known(stripped[0], classes) or
                                        not _owner_known(raw[0], classes)):
            candidates.insert(0, (stripped, text[:2]))
    (qname, form, verdict), prefix = candidates[0]
    return Claim(qname, form, prefix, verdict)


def _owner_known(qname: Optional[str], classes: ClassIndex) -> bool:
    if not qname or not _PLAIN_QNAME.match(qname):
        return False
    return classes.owner(qname.rsplit('::', 1)[0])[0] is not None


# A leaf spelled like a data member or constant labels data, not code
# (Havok names block streams and allocations ``Class::m_member``).
_MEMBER_LEAF = re.compile(r'(?:m|s|ms|g|sm)_|k[A-Z]')
# A bare ``Class::<noun>`` ending like this labels a block stream or a job
# (``hknpSingleThreadedSimulation::newPairsStream``) even inside a virtual.
_LABEL_LEAF = re.compile(r'.*(?:Stream|Job)\Z')


def resolve_name(claim: Claim, classes: ClassIndex) -> Tuple[Optional[str], str]:
    """``(function name, owner kind or skip verdict)`` for a self-naming claim."""
    qname = claim.qname
    if not _PLAIN_QNAME.match(qname):
        return None, TEMPLATE
    if classes.is_type(qname):
        return None, NAMES_TYPE
    owner, leaf = qname.rsplit('::', 1)
    if _MEMBER_LEAF.match(leaf):
        return None, NAMES_MEMBER
    full, kind = classes.owner(owner)
    if kind == 'unknown':
        return None, OWNER_UNKNOWN
    if kind == 'ambiguous':
        return None, OWNER_AMBIGUOUS
    name = '{}::{}'.format(full, leaf)
    if name != qname and classes.is_type(name):
        return None, NAMES_TYPE
    return name, kind


# ---------------------------------------------------------------------------
# Code references
# ---------------------------------------------------------------------------

_RIP_OPERAND = re.compile(r'\[rip ([+-]) (0x[0-9a-fA-F]+|\d+)\]')
_DISASSEMBLER = None


def _disassembler():
    global _DISASSEMBLER
    if _DISASSEMBLER is None:
        import capstone
        _DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return _DISASSEMBLER


def rip_relative_sites(image: PEImage, wanted=None, chunk: int = 1 << 24
                       ) -> Dict[int, List[int]]:
    """``{target: [ModRM RVA, ...]}`` of every RIP-relative operand candidate.

    A byte with ``ModRM & 0xC7 == 0x05`` followed by a disp32 addresses
    ``ModRM + 5 + disp32`` when no immediate follows -- every ``lea``/``mov``
    /``movups`` of a string.  Targets are kept when they are read-only data
    and pass ``wanted(target)`` (called once per distinct target).  Random
    bytes rarely hit an exact string start; each site is confirmed later.
    """
    import numpy as np

    read_only = [(s.rva, s.rva + len(s.data)) for s in image.sections
                 if not s.executable and not s.writable]
    verdicts: Dict[int, bool] = {}
    out: Dict[int, List[int]] = defaultdict(list)
    for section in image.sections:
        if not section.executable:
            continue
        raw_all = np.frombuffer(section.data, dtype=np.uint8)
        for start in range(0, len(raw_all), chunk):
            raw = raw_all[start:start + chunk + 4]
            if len(raw) < 5:
                continue
            index = np.nonzero((raw[:-4] & 0xC7) == 0x05)[0]
            index = index[index < chunk]
            disp = (raw[index + 1].astype(np.int64) |
                    (raw[index + 2].astype(np.int64) << 8) |
                    (raw[index + 3].astype(np.int64) << 16) |
                    (raw[index + 4].astype(np.int64) << 24))
            disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
            site = section.rva + start + index
            target = site + 5 + disp
            keep = np.zeros(len(index), dtype=bool)
            for low, high in read_only:
                keep |= (target >= low) & (target < high)
            site, target = site[keep], target[keep]
            for value in np.unique(target).tolist():
                if value not in verdicts:
                    verdicts[value] = wanted is None or bool(wanted(value))
            accepted = np.array([t for t, ok in verdicts.items() if ok], dtype=np.int64)
            mask = np.isin(target, accepted)
            for s, t in zip(site[mask].tolist(), target[mask].tolist()):
                out[t].append(s)
    return dict(out)


def pointers_in_data(image: PEImage, targets: Iterable[int]) -> Set[int]:
    """Targets an aligned absolute pointer in any data section points at."""
    import numpy as np

    wanted = np.array(sorted({image.image_base + t for t in targets}), dtype=np.uint64)
    found = set()
    if not len(wanted):
        return found
    for section in image.sections:
        if section.executable or section.rva % 8:
            continue
        words = np.frombuffer(section.data[:len(section.data) // 8 * 8], dtype='<u8')
        hits = np.unique(words[np.isin(words, wanted)])
        found.update(int(v) - image.image_base for v in hits.tolist())
    return found


class RangeDecoder:
    """Linear-sweep capstone decode of ``.pdata`` ranges, cached per range.

    Undecodable bytes are skipped one at a time so a single bad byte does not
    end the sweep.  Only RIP-relative operands are kept: ``{insn: (end,
    target)}``.
    """

    def __init__(self, image: PEImage):
        self.image = image
        self._cache: Dict[int, Dict[int, Tuple[int, int]]] = {}

    def rip_operands(self, begin: int, end: int) -> Dict[int, Tuple[int, int]]:
        if begin in self._cache:
            return self._cache[begin]
        data = self.image.read(begin, end - begin) or b''
        out = {}
        position = 0
        while position < len(data):
            reached = position
            for address, size, _mnemonic, operands in _disassembler().disasm_lite(
                    data[position:], begin + position):
                reached = address + size - begin
                if 'rip' in operands:
                    match = _RIP_OPERAND.search(operands)
                    if match:
                        disp = int(match.group(2), 0)
                        disp = -disp if match.group(1) == '-' else disp
                        out[address] = (address + size, address + size + disp)
            if reached >= len(data):
                break
            position = reached + 1
        self._cache[begin] = out
        return out

    def confirm(self, site: int, target: int, begin: int, end: int) -> Optional[int]:
        """The decoded instruction whose ModRM is ``site`` (disp32 last, so
        it ends at ``site + 5``) and whose operand reaches ``target``."""
        operands = self.rip_operands(begin, end)
        for insn in range(site - 1, max(begin, site - 14) - 1, -1):
            hit = operands.get(insn)
            if hit and hit[0] == site + 5 and hit[1] == target:
                return insn
        return None


def string_references(image: PEImage, sites: Dict[int, List[int]],
                      decoder: Optional[RangeDecoder] = None
                      ) -> Dict[int, List[Reference]]:
    """``{string: [Reference]}``; ``function`` is None outside ``.pdata``
    and ``insn`` None when decoding does not confirm the operand."""
    decoder = decoder or RangeDecoder(image)
    out = {}
    for target, rows in sites.items():
        refs = []
        for site in rows:
            span = image.range_at(site)
            if span is None:
                refs.append(Reference(site, None, None))
                continue
            begin, end, function = span
            refs.append(Reference(site, decoder.confirm(site, target, begin, end),
                                  function))
        out[target] = refs
    return out


# ---------------------------------------------------------------------------
# The analysis
# ---------------------------------------------------------------------------

def _decode_text(raw: Optional[bytes]) -> Optional[str]:
    if not raw or any(b < 0x20 and b not in (9, 10, 13) or b > 0x7E for b in raw):
        return None
    return raw.decode('ascii')


def _qualified_prefix(image: PEImage):
    """Cheap pre-filter: an identifier start and ``::`` before the NUL."""
    def wanted(rva):
        raw = image.cstring(rva)
        return bool(raw) and (raw[:1].isalpha() or raw[:1] == b'_') and b'::' in raw
    return wanted


class Analysis:
    """Every referenced qualified-name string of one image and its verdict.

    ``vtables`` is ``vtable_slots(image)``; it is computed when not given.
    """

    def __init__(self, image: PEImage, classes: ClassIndex,
                 vtables: Optional[Dict[int, Dict[str, int]]] = None):
        self.image = image
        self.classes = classes
        self.vtables = vtables
        self.strings: List[StringRow] = []
        self.names: List[NameRow] = []
        self.function_skips: Counter = Counter()

    def run(self) -> 'Analysis':
        image, classes = self.image, self.classes
        if self.vtables is None:
            self.vtables = vtable_slots(image)
        sites = rip_relative_sites(image, _qualified_prefix(image))
        texts = {rva: _decode_text(image.cstring(rva)) for rva in sites}
        sites = {rva: rows for rva, rows in sites.items() if texts[rva]}
        refs = string_references(image, sites)
        in_data = pointers_in_data(image, sites)

        claims: Dict[int, Claim] = {}
        resolved: Dict[int, Tuple[Optional[str], str]] = {}
        function_claims: Dict[int, Set[str]] = defaultdict(set)
        for rva in sorted(sites):
            claim = classify(texts[rva], classes)
            claims[rva] = claim
            resolution = resolve_name(claim, classes) if claim.form else (None, '')
            resolved[rva] = resolution if claim.verdict == '' else (None, claim.verdict)
            if claim.form is not None and _PLAIN_QNAME.match(claim.qname):
                # Any self-shaped claim -- even one refused below -- shows
                # what else a function says it is.  Template and operator
                # claims (inlined ``hkArrayBase<T>::operator []`` asserts)
                # can never be a function's own name here and do not count.
                for ref in refs[rva]:
                    if ref.function is not None:
                        function_claims[ref.function].add(resolution[0] or claim.qname)

        by_function: Dict[int, List[Tuple[int, str]]] = defaultdict(list)
        verdicts: Dict[int, str] = {}
        for rva in sorted(sites):
            name, kind = resolved[rva]
            functions = {ref.function for ref in refs[rva]}
            verdict = kind if name is None else ''
            if not verdict:
                if rva in in_data:
                    verdict = DATA_REF
                elif None in functions:
                    verdict = OUTSIDE_PDATA
                elif any(ref.insn is None for ref in refs[rva]):
                    verdict = UNCONFIRMED
                elif len(functions) != 1:
                    verdict = SEVERAL_FUNCTIONS
                elif claims[rva].form == 'bare' and not claims[rva].prefix:
                    # A bare ``A::B`` is as often a type, member or job
                    # label as a ``__FUNCTION__``: the function must be a
                    # virtual of ``A`` and ``B`` must not read as a label.
                    if self._slot(next(iter(functions)), name) is None:
                        verdict = BARE_NOT_VIRTUAL
                    elif _LABEL_LEAF.match(name.rsplit('::', 1)[1]):
                        verdict = BARE_LABEL
            verdicts[rva] = verdict
            if not verdict:
                by_function[next(iter(functions))].append((rva, name))

        chosen: Dict[int, Tuple[str, List[int]]] = {}
        for function, rows in by_function.items():
            names = {name for _rva, name in rows}
            if len(function_claims[function]) > 1 or len(names) > 1:
                self.function_skips[FUNCTION_CONFLICT] += 1
                for rva, _name in rows:
                    verdicts[rva] = FUNCTION_CONFLICT
                continue
            chosen[function] = (rows[0][1], sorted(rva for rva, _n in rows))
        owners = Counter(name for name, _rows in chosen.values())
        for function, (name, rows) in sorted(chosen.items()):
            if owners[name] > 1:
                self.function_skips[NAME_REPEATED] += 1
                for rva in rows:
                    verdicts[rva] = NAME_REPEATED
                continue
            for rva in rows:
                verdicts[rva] = NAMED
            evidence = _evidence(rows, texts)
            slot = self._slot(function, name)
            if slot is not None:
                evidence += '; vtable={} slot {}'.format(name.rsplit('::', 1)[0], slot)
            self.names.append(NameRow(function, name, 'func', evidence, tuple(rows)))

        for rva in sorted(sites):
            claim = claims[rva]
            name, kind = resolved[rva]
            functions = sorted({r.function for r in refs[rva] if r.function is not None})
            self.strings.append(StringRow(
                rva, texts[rva], claim.qname, claim.form, name,
                kind if name else '', functions, len(refs[rva]), verdicts[rva]))
        return self

    def _slot(self, function: int, name: str) -> Optional[int]:
        """The slot of ``function`` in the vtable of ``name``'s owner."""
        return (self.vtables or {}).get(function, {}).get(name.rsplit('::', 1)[0])

    def counts(self) -> Counter:
        counts = Counter(row.verdict for row in self.strings)
        counts['strings'] = len(self.strings)
        counts['self_shaped'] = sum(1 for row in self.strings if row.form)
        counts['functions_named'] = len(self.names)
        counts.update({'function_skip:' + k: v for k, v in self.function_skips.items()})
        return counts


def _escape(text: str) -> str:
    return (text.replace('\\', '\\\\').replace('\n', '\\n').replace('\r', '\\r')
            .replace('\t', '\\t'))


def _evidence(rows: Sequence[int], texts: Dict[int, str]) -> str:
    first = rows[0]
    text = _escape(texts[first])
    if len(text) > EVIDENCE_TEXT:
        text = text[:EVIDENCE_TEXT] + '...'
    evidence = 'string 0x{:X} "{}"'.format(first, text)
    if len(rows) > 1:
        evidence += ' +{} more'.format(len(rows) - 1)
    return evidence


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def write_table(path: str, sha256: str, rows: Sequence[NameRow]) -> None:
    """Write one ``bgs-name-table v1`` CSV (UTF-8, LF), atomically."""
    if not _SHA256.match(sha256 or ''):
        raise ValueError('exe_sha256 must be 64 lowercase hex digits')
    import tempfile
    parent = os.path.dirname(os.path.abspath(path)) or '.'
    os.makedirs(parent, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=os.path.basename(path) + '.',
                                suffix='.tmp', dir=parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as handle:
            handle.write('{}\n# exe_sha256={}\n# source={}\n# generator={}\n'.format(
                MAGIC, sha256, SOURCE, GENERATOR))
            writer = csv.writer(handle, lineterminator='\n')
            writer.writerow(('rva', 'name', 'kind', 'evidence'))
            for row in sorted(rows):
                writer.writerow(('0x{:08X}'.format(row.rva), row.name, row.kind, row.evidence))
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def table_path(sha256: str, out_dir: str = OUT_DIR) -> str:
    return os.path.join(out_dir, sha256[:12], TABLE_NAME)


def write_string_report(path: str, analysis: Analysis) -> None:
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(('string_rva', 'verdict', 'name', 'owner', 'form',
                         'references', 'functions', 'text'))
        for row in analysis.strings:
            writer.writerow((
                '0x{:08X}'.format(row.rva), row.verdict or '-', row.name or '',
                row.owner_kind, row.form or '', row.refs,
                ' '.join('0x{:X}'.format(f) for f in row.functions[:8]),
                _escape(row.text)[:200]))


# ---------------------------------------------------------------------------
# Precision audit: names the generated importers place at the same RVA
# ---------------------------------------------------------------------------

AGREE = 'agree'
AGREE_NAMESPACE = 'agree_other_namespace'
PLACEHOLDER_SAME_CLASS = 'placeholder_same_class'
PLACEHOLDER_OTHER_CLASS = 'placeholder_other_class'
CONFLICT = 'conflict'
CONFLICT_ELSEWHERE = 'name_elsewhere'
NO_NAME = 'no_importer_name'
# Precedence when several importers name one RVA: a real name (agreeing or
# not) outranks a placeholder.
AUDIT_VERDICTS = (AGREE, AGREE_NAMESPACE, CONFLICT, PLACEHOLDER_SAME_CLASS,
                  PLACEHOLDER_OTHER_CLASS, CONFLICT_ELSEWHERE, NO_NAME)
# Slot/unknown placeholders of the vtable walk, CommonLib and rename lists.
_SLOT_PLACEHOLDER = re.compile(r'^(?:Func\d+(?:_v\d+)?|Unk_[0-9A-Fa-f]+|sub|'
                               r'(?:FUN|sub)_[0-9A-Fa-f]+)$')
_DECORATION_WORDS = frozenset((
    'public:', 'private:', 'protected:', 'virtual', 'static', '__cdecl',
    '__stdcall', '__fastcall', '__thiscall', '__vectorcall', 'const'))


def plain_name(name: str) -> str:
    """``public: virtual void __cdecl RE::A::B(int) const`` -> ``A::B``."""
    depth = 0
    cut = len(name)
    for index, char in enumerate(name):
        if char == '<':
            depth += 1
        elif char == '>':
            depth = max(0, depth - 1)
        elif char == '(' and depth == 0 and not name[:index].endswith('operator'):
            cut = index
            break
    head = name[:cut].strip()
    words, depth, start = [], 0, 0
    for index, char in enumerate(head + ' '):
        if char == '<':
            depth += 1
        elif char == '>':
            depth = max(0, depth - 1)
        elif char == ' ' and depth == 0:
            if head[start:index]:
                words.append(head[start:index])
            start = index + 1
    words = [w for w in words if w not in _DECORATION_WORDS]
    return _RE_ROOT.sub('', words[-1]) if words else ''


_GENERATED_SYMBOLS = None


def _assignment_value(line: str):
    """Value of a generated ``NAME = ...`` line, parsed by
    ``commonlibvr/generated_symbols.py`` (never executed)."""
    global _GENERATED_SYMBOLS
    if _GENERATED_SYMBOLS is None:
        import importlib.util
        path = os.path.join(os.path.dirname(_CORE_DIR), 'commonlibvr',
                            'generated_symbols.py')
        spec = importlib.util.spec_from_file_location('_bgs_generated_symbols', path)
        _GENERATED_SYMBOLS = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_GENERATED_SYMBOLS)
    return _GENERATED_SYMBOLS.assignment_value(line)


def importer_names(paths: Iterable[str], shas: Iterable[str]
                   ) -> Dict[str, Dict[int, Set[str]]]:
    """``{sha: {rva: {plain names}}}`` from SYMBOLS/FALLBACK_SYMBOLS.

    A symbol's RVA key counts for an executable when its ``target_sha256``
    names that executable; a symbol without one is bound through its
    importer's own version key and ``TARGET_MANIFESTS``.
    """
    shas = {s.lower() for s in shas}
    out: Dict[str, Dict[int, Set[str]]] = {s: defaultdict(set) for s in shas}
    for path in paths:
        version = keys = None
        manifests: Set[str] = set()
        with open(path, encoding='utf-8') as handle:
            for line in handle:
                if line.startswith('VERSION = '):
                    version = _assignment_value(line)
                elif line.startswith('VERSION_KEYS = '):
                    keys = _assignment_value(line)
                elif line.startswith('TARGET_MANIFESTS = '):
                    manifests = set(re.findall(r'"sha256":"([0-9a-f]{64})"', line))
                elif line.startswith(('SYMBOLS = ', 'FALLBACK_SYMBOLS = ')):
                    own = (keys or {}).get(version, (None,))[0]
                    for symbol in _assignment_value(line):
                        _bind_symbol(symbol, own, manifests, out)
    return {sha: dict(rows) for sha, rows in out.items()}


def _bind_symbol(symbol: dict, own: Optional[str], manifests: Set[str], out) -> None:
    targets = symbol.get('target_sha256')
    if isinstance(targets, str):
        targets = {own: targets} if own else {}
    elif not targets:
        targets = {own: sha for sha in manifests} if own else {}
    name = plain_name(str(symbol.get('n') or ''))
    if not name:
        return
    for key, sha in targets.items():
        rva = symbol.get(key)
        if isinstance(rva, int) and not isinstance(rva, bool) and sha in out:
            out[sha][rva].add(name)


def _leaf(name: str) -> str:
    return name.rsplit('::', 1)[-1]


def _class_of(name: str) -> str:
    """Innermost class of ``A::B::f``; CommonLib's ``A__B`` spells ``A::B``."""
    parts = name.split('::')
    return parts[-2].split('__')[-1] if len(parts) > 1 else ''


def audit_verdict(ours: str, theirs: str) -> str:
    if theirs == ours:
        return AGREE
    if _leaf(theirs) == _leaf(ours) and (
            theirs.endswith('::' + ours) or ours.endswith('::' + theirs) or
            _class_of(theirs) == _class_of(ours)):
        return AGREE_NAMESPACE
    if _SLOT_PLACEHOLDER.match(_leaf(theirs)):
        return (PLACEHOLDER_SAME_CLASS if _class_of(theirs) == _class_of(ours)
                else PLACEHOLDER_OTHER_CLASS)
    return CONFLICT


def audit(rows: Sequence[NameRow], names_at: Dict[int, Set[str]]
          ) -> List[Tuple[NameRow, str, str]]:
    """``(row, verdict, importer name)`` for every named function.

    The best verdict over the importer names at the row's RVA wins; a row
    without a real importer name there whose name the importers place at
    another RVA is ``name_elsewhere``.
    """
    where: Dict[str, Set[int]] = defaultdict(set)
    for rva, names in names_at.items():
        for name in names:
            where[name].add(rva)
    out = []
    for row in rows:
        best = (NO_NAME, '')
        for name in sorted(names_at.get(row.rva, ())):
            verdict = audit_verdict(row.name, name)
            if AUDIT_VERDICTS.index(verdict) < AUDIT_VERDICTS.index(best[0]):
                best = (verdict, name)
        if (best[0] in (NO_NAME, PLACEHOLDER_SAME_CLASS, PLACEHOLDER_OTHER_CLASS)
                and where.get(row.name)):
            best = (CONFLICT_ELSEWHERE, ' '.join(
                '0x{:X}'.format(r) for r in sorted(where[row.name])[:4]))
        out.append((row,) + best)
    return out


def write_audit(path: str, results) -> None:
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(('rva', 'name', 'verdict', 'importer', 'evidence'))
        for row, verdict, theirs in results:
            writer.writerow(('0x{:08X}'.format(row.rva), row.name, verdict, theirs,
                             row.evidence))


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def staged_executables(repo_dir: str = REPO_DIR) -> List[str]:
    """The analysed exe of every staged x64 runtime: the Steamless
    ``.unpacked.exe`` beside a packed source when present, else the source."""
    out = []
    for parts in STAGED:
        directory = os.path.join(repo_dir, 'exes', *parts)
        if not os.path.isdir(directory):
            continue
        names = sorted(os.listdir(directory))
        unpacked = [n for n in names if n.lower().endswith('.unpacked.exe')]
        sources = [n for n in names if n.lower().endswith('.exe') and n not in unpacked]
        if len(unpacked) == 1:
            out.append(os.path.join(directory, unpacked[0]))
        elif len(sources) == 1 and not unpacked:
            out.append(os.path.join(directory, sources[0]))
    return out


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 22), b''):
            digest.update(block)
    return digest.hexdigest()


def game_of(path: str) -> Optional[str]:
    base = os.path.basename(path).lower()
    if base.startswith('skyrim'):
        return 'skyrim'
    if base.startswith('fallout4'):
        return 'f4'
    if base.startswith('starfield'):
        return 'starfield'
    if base.startswith(('fallout76', 'project76')):
        return 'fo76'
    if base.startswith('eso'):
        return 'eso'
    return None


def known_classes(image: PEImage, game: Optional[str],
                  importer_dir: str = IMPORTER_DIR, cache=None) -> ClassIndex:
    cache = {} if cache is None else cache
    classes, types = set(), set()
    stems = IMPORTER_GAMES.get(game, ()) if game else tuple(
        stem for group in IMPORTER_GAMES.values() for stem in group)
    for stem in stems:
        path = os.path.join(importer_dir, stem + '.py')
        if not os.path.isfile(path):
            continue
        if path not in cache:
            cache[path] = importer_types(path)
        classes |= cache[path][0]
        types |= cache[path][1]
    return ClassIndex(rtti_class_names(image), classes, types)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('exe', nargs='*',
                        help='x64 executables (default: every staged runtime)')
    parser.add_argument('--out-dir', default=OUT_DIR)
    parser.add_argument('--report-dir', default=REPORT_DIR)
    parser.add_argument('--importer-dir', default=IMPORTER_DIR)
    parser.add_argument('--no-audit', action='store_true',
                        help='skip the comparison with the generated importers')
    args = parser.parse_args(argv)

    exes = args.exe or staged_executables()
    if not exes:
        print('ERROR: no executable given and none staged under exes/')
        return 1
    importers = sorted(
        os.path.join(args.importer_dir, n) for n in os.listdir(args.importer_dir)
        if n.startswith('CommonLibImport_') and n.endswith('.py')
    ) if os.path.isdir(args.importer_dir) else []
    named_at = {}
    if not args.no_audit and importers:
        # One pass over the (large) importers for every executable.
        named_at = importer_names(importers, [file_sha256(exe) for exe in exes])
    type_cache: dict = {}
    summary = []
    for exe in exes:
        image = PEImage.from_file(exe)
        classes = known_classes(image, game_of(exe), args.importer_dir, type_cache)
        analysis = Analysis(image, classes).run()
        out = table_path(image.sha256, args.out_dir)
        write_table(out, image.sha256, analysis.names)
        stem = image.sha256[:12]
        write_string_report(os.path.join(args.report_dir, stem + '.strings.csv'), analysis)
        counts = analysis.counts()
        audit_counts: Counter = Counter()
        if image.sha256 in named_at:
            results = audit(analysis.names, named_at[image.sha256])
            write_audit(os.path.join(args.report_dir, stem + '.audit.csv'), results)
            audit_counts = Counter(verdict for _row, verdict, _theirs in results)
        summary.append({'exe': exe, 'sha256': image.sha256, 'table': out,
                        'counts': dict(counts), 'audit': dict(audit_counts)})
        skipped = {k: v for k, v in counts.items()
                   if k not in ('strings', 'self_shaped', 'functions_named', NAMED)}
        print('{} {}: {} strings, {} self-shaped, {} functions named; skipped {}{}'.format(
            stem, os.path.basename(exe), counts['strings'], counts['self_shaped'],
            counts['functions_named'], dict(sorted(skipped.items())),
            '; audit {}'.format(dict(sorted(audit_counts.items()))) if audit_counts else ''))
        print('    -> {}'.format(out))
        del image, analysis
    os.makedirs(args.report_dir, exist_ok=True)
    with open(os.path.join(args.report_dir, 'summary.json'), 'w', encoding='utf-8',
              newline='\n') as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write('\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
