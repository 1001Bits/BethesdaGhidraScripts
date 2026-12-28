"""Port Fallout 4 OG 1.10.163 names onto Fallout 4 VR 1.2.72 addresses.

Inputs come from alandtse/fallout_vr_address_library (MIT), fetched at a pinned
commit, e.g. ``https://raw.githubusercontent.com/alandtse/
fallout_vr_address_library/<commit>/fo4_database.csv``:

``fo4_database.csv``  ``id,fo4,vr,status,name``.  ``fo4``/``vr`` are absolute
    VAs (``0x14...``, image base 0x140000000).  ``id`` is a legacy
    address-library ID (< 1.6M, shared by OG/NG/AE/VR) or, per the upstream
    README, the integer OG VA itself.  IDs >= 2M are NG+ only and never
    resolve in VR.  Status 4 = bit-identical, 3 = manual + tool-verified,
    2 = manual.  Only status >= 3 rows are a name source; every row still
    vetoes conflicting mappings.
``fo4_vr.csv``  ``fo4_addr,vr_addr`` -- bare-hex *RVAs* (no ``0x``, no image
    base, despite the upstream README), meh321's IDADiffCalculator pairing.
    It is streamed; only the addresses in play are kept.

Name sources:

a) the database's own names (status >= 3);
b) an OG name list ``rva,name`` (``--og-names``; ``0x`` hex RVA or VA,
   ``#`` comment lines, extra columns ignored) exported from the PDB-named OG
   program and mapped through the pair list.  ``--og-names-from-db`` feeds the
   database's OG names through this path so it is testable before that
   export exists.

A row is emitted only when the OG<->VR mapping is one-to-one in the database
and the pair list together, the legacy ID agrees with the OG and shipped VR
address libraries, and the VR address is a ``.pdata`` function start (kind
``func``) or an MSVC-RTTI-proven vtable / TypeDescriptor in a non-executable
section (kind ``label``, named ``VTABLE_X[_k+1]`` / ``RTTI_X`` like the
generated CommonLib importer).  With ``--og-exe`` the OG address must be a
``.pdata`` start too and both function sizes must agree within +-25%.

Output (contract shared with other name sources)::

    build/name_tables/<vr_sha256[:12]>/f4vr_port.csv
    # bgs-name-table v1
    # exe_sha256=<sha256 of Fallout4VR.exe>
    # source=f4vr_port
    # generator=scripts/f4vr_names/port_og_names_to_vr.py alandtse/...@<commit>
    rva,name,kind,evidence

Rejects, a precision audit against the generated VR importer and a summary
go to ``build/f4vr_names/``.
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import html
import json
import mmap
import os
import re
import struct
import sys
from typing import (Any, Callable, Dict, Iterable, List, NamedTuple, Optional,
                    Set, Tuple)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts', 'core'))
from binary_identity import inspect_pe  # noqa: E402
from pe_unwind import (UNW_FLAG_CHAININFO, rva_to_offset,  # noqa: E402
                       section_for_rva, validated_runtime_function_starts)

IMAGE_BASE = 0x140000000
LEGACY_ID_LIMIT = 1600000
NG_ID_FLOOR = 2000000
MIN_STATUS = 3
SIZE_TOLERANCE = 0.25
MAX_COMPONENT = 2000
UPSTREAM = 'alandtse/fallout_vr_address_library'
GENERATOR = 'scripts/f4vr_names/port_og_names_to_vr.py'
SOURCE_NAME = 'f4vr_port'
OG_VERSION = (1, 10, 163, 0)
VR_VERSION = (1, 2, 72, 0)
DB_HEADER = ['id', 'fo4', 'vr', 'status', 'name']
PAIR_HEADER = ['fo4_addr', 'vr_addr']
TABLE_HEADER = ['rva', 'name', 'kind', 'evidence']
PINNED_INPUTS = {
    'b8a70d7e5741a53fefb5b2643cd502675f0a5929': {
        'fo4_database.csv':
            '319b1bbe7eb9adb8d43ac4aa55aa672df3bf1193794dc7cb53311b7cea355b9c',
        'fo4_vr.csv':
            '83687711749875d5c88daff94d44bc4d8d0d08c9708529e5fafeaefcdf64749c',
    },
}

DB = 'db'
OG_NAMES = 'og-names'


# --------------------------------------------------------------------------
# Name normalisation
# --------------------------------------------------------------------------

_MASK = re.compile('(\\d+)')
# `anonymous namespace', `vector_deleting_destructor',
# `dynamic_initializer_for_'gFoo'' -- but not `Func(void)'::`2' scopes.
_BACKTICK_SPAN = re.compile(r"`[A-Za-z0-9_ ]+(?:'[A-Za-z0-9_:<>,*& ]*')?'")
_OPERATOR = re.compile(
    r"(?<![A-Za-z0-9_])operator(?:\s*|_)(?:new\s*\[\]|delete\s*\[\]|new\b|"
    r"delete\b)|(?<![A-Za-z0-9_])operator\s*(?:\(\)|\[\]|->\*|->|<=>|<<=|"
    r">>=|<<|>>|&&|\|\||\+\+|--|[-+*/%^&|~!=<>,]=?)")
_TRAILING_QUALIFIERS = re.compile(
    r"(?:\s*(?:\bconst\b|\bvolatile\b|\bnoexcept\b|\boverride\b|\b__ptr64\b|"
    r"&&|&))+\s*$")
_RE_NAMESPACE = re.compile(r"(?<![A-Za-z0-9_:])RE::")
_EH_FUNCLET = re.compile(r"(?:Unwind|Catch|Catch_All)@|^\$|__imp_")
_PLACEHOLDERS = (
    re.compile(r"^(?:FUN|SUB|sub|thunk_FUN|LAB|switchD|caseD|nullsub|j_sub|"
               r"loc|locret|off|unk|byte|word|dword|qword|stru|flt|dbl|EXT|"
               r"Ordinal)_[0-9A-Fa-f]+$"),
    re.compile(r"^(?:PTR|DAT|joined_r0x|switchD|caseD)_"),
    re.compile(r"^[su]_.*_[0-9A-Fa-f]{8,9}$"),
    re.compile(r"^(?:Func|func)(?=[0-9A-Fa-f]*[0-9])[0-9A-Fa-f]+$"),
    re.compile(r"^(?:Unk|unk|UNK)_?(?=[0-9A-Fa-f]*[0-9])[0-9A-Fa-f]+$"),
    re.compile(r"^[0-9]"),
)
_ADDRESS_SUFFIX = re.compile(r"_(14[0-9A-Fa-f]{7})$")
_EMBEDDED_ADDRESS = re.compile(r"_14[0-9A-Fa-f]{7}(?![0-9A-Za-z])")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VTABLE_ROW = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)_(\d+)$")
_TYPE_DESCRIPTOR = re.compile(r"^\.\?A[VU](?:\?\$)?<?([A-Za-z_][A-Za-z0-9_]*)")


def _mask(text: str, pattern, store: List[str],
          transform: Callable[[str], str]) -> str:
    def replace(match):
        store.append(transform(match.group(0)))
        return '{}'.format(len(store) - 1)
    return pattern.sub(replace, text)


def _unmask(text: str, store: List[str]) -> str:
    return _MASK.sub(lambda match: store[int(match.group(1))], text)


def _clean_operator(text: str) -> str:
    text = re.sub(r"^operator\s+(?=[A-Za-z])", 'operator_', text)
    return re.sub(r"\s+", '', text)


def _balanced(text: str) -> bool:
    depth = {'<': 0, '(': 0}
    for char in text:
        if char in '<(':
            depth[char] += 1
        elif char in '>)':
            key = '<' if char == '>' else '('
            depth[key] -= 1
            if depth[key] < 0:
                return False
    return not any(depth.values())


def _strip_parameter_list(text: str) -> Optional[str]:
    """``text`` minus its trailing ``(...)``; None when unbalanced."""
    depth = 0
    for index in range(len(text) - 1, -1, -1):
        char = text[index]
        if char == ')':
            depth += 1
        elif char == '(':
            depth -= 1
            if depth == 0:
                return text[:index]
    return None


def _top_level_tokens(text: str) -> Optional[List[str]]:
    """Split on whitespace outside ``<>``/``()``; None when unbalanced."""
    tokens: List[str] = []
    current: List[str] = []
    angle = paren = 0
    for char in text:
        if char == '<':
            angle += 1
        elif char == '>':
            angle -= 1
        elif char == '(':
            paren += 1
        elif char == ')':
            paren -= 1
        if angle < 0 or paren < 0:
            return None
        if char.isspace() and not angle and not paren:
            if current:
                tokens.append(''.join(current))
                current = []
            continue
        current.append(char)
    if angle or paren:
        return None
    if current:
        tokens.append(''.join(current))
    return tokens


def _scope_parts(text: str) -> List[str]:
    """Split on ``::`` outside template arguments and parentheses."""
    parts: List[str] = []
    start = index = angle = paren = 0
    while index < len(text):
        char = text[index]
        if char == '<':
            angle += 1
        elif char == '>':
            angle -= 1
        elif char == '(':
            paren += 1
        elif char == ')':
            paren -= 1
        elif text.startswith('::', index) and not angle and not paren:
            parts.append(text[start:index])
            index += 2
            start = index
            continue
        index += 1
    parts.append(text[start:])
    return parts


def _has_top_level(text: str, chars: str) -> bool:
    angle = 0
    for char in text:
        if char == '<':
            angle += 1
        elif char == '>':
            angle -= 1
        elif not angle and char in chars:
            return True
    return False


def is_placeholder(component: str) -> bool:
    return any(pattern.search(component) for pattern in _PLACEHOLDERS)


def normalize_name(raw: str) -> Tuple[Optional[str], Optional[str]]:
    """Qualified function name from a database/PDB name, or (None, reason).

    Drops the return type, parameter list, cv/ref qualifiers and ``RE::``;
    keeps namespaces, template arguments, operators and the
    ``anonymous_namespace``/deleting-destructor special names Ghidra uses.
    """
    text = (raw or '').strip()
    if '&' in text and ';' in text:
        text = html.unescape(text)
    if not text:
        return None, 'empty name'
    if _EH_FUNCLET.search(text):
        return None, 'placeholder name'
    store: List[str] = []
    text = _mask(text, _BACKTICK_SPAN, store,
                 lambda span: re.sub(r"\s+", '_', span))
    text = _mask(text, _OPERATOR, store, _clean_operator)
    if '`' in text or "'" in text:
        return None, 'unsupported backtick-quoted scope'
    if not _balanced(text):
        return None, 'truncated or unbalanced name'
    if re.search(r"(?<![A-Za-z0-9_])operator\s+(?=[A-Za-z_])", text):
        return None, 'conversion operator'
    text = _TRAILING_QUALIFIERS.sub('', text)
    if text.endswith(')'):
        head = _strip_parameter_list(text)
        if head is None:
            return None, 'unbalanced parentheses'
        text = head.rstrip()
    tokens = _top_level_tokens(text)
    if not tokens:
        return None, 'malformed name'
    text = tokens[-1].lstrip('*&')
    text = re.sub(r",\s+", ',', text)
    text = re.sub(r"\s+", '_', text)
    text = _RE_NAMESPACE.sub('', text)
    components = []
    for part in _scope_parts(text):
        if not part or _has_top_level(part, '()[]{},@*&'):
            return None, 'malformed name'
        components.append(_unmask(part, store))
    if re.search(r"(?:^|_)operator$", components[-1]):
        return None, 'conversion operator'
    if any(is_placeholder(part) for part in components):
        return None, 'placeholder name'
    if any(len(part) > MAX_COMPONENT for part in components):
        return None, 'name component too long'
    name = '::'.join(components)
    if any(char.isspace() or not char.isprintable() for char in name):
        return None, 'invalid characters'
    return name, None


def retarget_address_suffix(name: str, og_rva: int,
                            vr_rva: int) -> Tuple[Optional[str], Optional[str]]:
    """Rewrite a ``Name_14xxxxxxx`` OG-VA suffix to the VR VA.

    A suffix that is not the row's own OG address cannot be retargeted, so
    the name is rejected rather than ported with a stale address in it.
    """
    match = _ADDRESS_SUFFIX.search(name)
    head = name[:match.start()] if match else name
    if _EMBEDDED_ADDRESS.search(head):
        return None, 'address-suffixed name component'
    if not match:
        return name, None
    if int(match.group(1), 16) != og_rva + IMAGE_BASE:
        return None, 'address suffix is not the OG address'
    digits = '{:x}'.format(vr_rva + IMAGE_BASE)
    if any(char in 'ABCDEF' for char in match.group(1)):
        digits = digits.upper()
    return name[:match.start(1)] + digits, None


def rtti_matches(type_descriptor: str, name: str) -> bool:
    """True when the TypeDescriptor's leaf class appears in ``name``."""
    match = _TYPE_DESCRIPTOR.match(type_descriptor or '')
    if not match:
        return False
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(match.group(1)) +
                     r"(?![A-Za-z0-9])", name) is not None


def data_label_name(raw: str, vr_rva: int,
                    image) -> Tuple[Optional[str], Optional[str]]:
    """``(label, rtti-kind)`` for an RTTI-proven data row, else (None, reason).

    The database names CommonLib's ``VTABLE_X[k]`` rows ``X_k`` and its
    ``RTTI_X`` rows ``X``; the generated importer spells the same labels
    ``VTABLE_X`` (k == 0) / ``VTABLE_X_<k+1>`` and ``RTTI_X``.
    """
    name = (raw or '').strip()
    vtable = _VTABLE_ROW.match(name)
    if vtable:
        type_name = image.vtable_type_name(vr_rva)
        if type_name and rtti_matches(type_name, vtable.group(1)):
            index = int(vtable.group(2))
            suffix = '' if index == 0 else '_{}'.format(index + 1)
            return 'VTABLE_' + vtable.group(1) + suffix, 'vtable'
    if _IDENTIFIER.match(name):
        type_name = image.type_descriptor_name(vr_rva)
        if type_name and rtti_matches(type_name, name):
            return 'RTTI_' + name, 'typedesc'
    if is_placeholder(name):
        return None, 'placeholder name'
    return None, 'data row is not an RTTI-proven vtable or TypeDescriptor'


def id_namespace(ident: int, og_rva: int) -> Optional[str]:
    """``legacy`` / ``address`` for IDs usable in VR, else None.

    Legacy IDs (< 1.6M) are shared by OG/NG/AE/VR; the upstream README lets
    an OG address without an ID use its integer VA.  Anything else -- above
    all NG+ IDs >= 2M -- never resolves in VR.
    """
    if 0 < ident < LEGACY_ID_LIMIT:
        return 'legacy'
    if ident == og_rva + IMAGE_BASE:
        return 'address'
    return None


# --------------------------------------------------------------------------
# PE views
# --------------------------------------------------------------------------

def pdata_function_sizes(manifest: Dict[str, Any], blob,
                         starts: Set[int]) -> Dict[int, int]:
    """Function size per ``.pdata`` start, chained fragments included."""
    exception = next((entry for entry in manifest.get('data_directories', [])
                      if entry.get('name') == 'exception'), None)
    if not exception or not int(exception.get('rva', 0)):
        return {}
    size = int(exception['size'])
    start = rva_to_offset(manifest, int(exception['rva']), size)
    fragment: Dict[int, int] = {}
    parent: Dict[int, int] = {}
    for begin, end, unwind in struct.iter_unpack(
            '<III', bytes(blob[start:start + size - size % 12])):
        if end <= begin:
            continue
        fragment[begin] = end - begin
        try:
            offset = rva_to_offset(manifest, unwind, 4)
        except ValueError:
            continue
        if (blob[offset] >> 3) & UNW_FLAG_CHAININFO:
            tail = offset + 4 + ((blob[offset + 2] + 1) & ~1) * 2
            parent[begin] = struct.unpack_from('<I', blob, tail)[0]
    totals: Dict[int, int] = {}
    for begin, length in fragment.items():
        root, hops = begin, 0
        while root in parent and hops < 64:
            root, hops = parent[root], hops + 1
        if root in starts:
            totals[root] = totals.get(root, 0) + length
    return totals


class ImageView:
    """Section, ``.pdata`` and MSVC-RTTI facts for one exact executable."""

    def __init__(self, manifest: Dict[str, Any], blob, starts: Set[int]):
        self.manifest = manifest
        self.blob = blob
        self.starts = starts
        self.sha256 = manifest.get('sha256')
        self.image_base = int(manifest.get('image_base', IMAGE_BASE))
        self.image_size = int(manifest.get('image_size', 0))
        self._sizes: Optional[Dict[int, int]] = None

    @classmethod
    def open(cls, path: str) -> 'ImageView':
        manifest = inspect_pe(path)
        starts = validated_runtime_function_starts(path)
        with open(path, 'rb') as handle:
            blob = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        return cls(manifest, blob, starts)

    def close(self) -> None:
        if hasattr(self.blob, 'close'):
            self.blob.close()

    def __enter__(self) -> 'ImageView':
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    @property
    def version(self) -> Optional[Tuple[int, ...]]:
        version = self.manifest.get('file_version')
        return tuple(version) if version else None

    def section_name(self, rva: int) -> Optional[str]:
        section = section_for_rva(self.manifest, rva)
        return section['name'] if section else None

    def is_executable(self, rva: int) -> bool:
        section = section_for_rva(self.manifest, rva)
        return bool(section and section['executable'])

    def _is_data(self, rva: int) -> bool:
        section = section_for_rva(self.manifest, rva)
        return bool(section and not section['executable'])

    def is_function_start(self, rva: int) -> bool:
        return rva in self.starts

    def function_size(self, rva: int) -> Optional[int]:
        if self._sizes is None:
            self._sizes = pdata_function_sizes(self.manifest, self.blob,
                                               self.starts)
        return self._sizes.get(rva)

    def _u32(self, rva: int) -> int:
        return struct.unpack_from(
            '<I', self.blob, rva_to_offset(self.manifest, rva, 4))[0]

    def _u64(self, rva: int) -> int:
        return struct.unpack_from(
            '<Q', self.blob, rva_to_offset(self.manifest, rva, 8))[0]

    def type_descriptor_name(self, rva: int) -> Optional[str]:
        """Mangled name of the TypeDescriptor at ``rva`` (``.?AV...``)."""
        try:
            if not self._is_data(rva) or self._u64(rva + 8) != 0:
                return None
            if not self._is_data(self._u64(rva) - self.image_base):
                return None
            offset = rva_to_offset(self.manifest, rva + 16, 4)
            end = self.blob.find(b'\0', offset, offset + 4096)
            if end < 0:
                return None
            raw = bytes(self.blob[offset:end])
            return raw.decode('ascii') if raw.startswith(b'.?A') else None
        except (ValueError, struct.error, UnicodeDecodeError):
            return None

    def vtable_type_name(self, rva: int) -> Optional[str]:
        """TypeDescriptor name reached through the vtable's x64 COL."""
        try:
            if not self._is_data(rva) or not self._is_data(rva - 8):
                return None
            if not self.is_executable(self._u64(rva) - self.image_base):
                return None
            col = self._u64(rva - 8) - self.image_base
            if (not self._is_data(col) or self._u32(col) != 1
                    or self._u32(col + 20) != col):
                return None
            return self.type_descriptor_name(self._u32(col + 12))
        except (ValueError, struct.error):
            return None


# --------------------------------------------------------------------------
# Input readers
# --------------------------------------------------------------------------

class DbRow(NamedTuple):
    line: int
    id: int
    og: int
    vr: int
    status: int
    name: str


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _va(text: str) -> int:
    text = text.strip()
    if not text.lower().startswith('0x'):
        raise ValueError('expected 0x-prefixed hex')
    value = int(text, 16)
    if value < IMAGE_BASE:
        raise ValueError('expected an absolute VA')
    return value - IMAGE_BASE


def read_database(path: str) -> Tuple[List[DbRow], List[Tuple[int, List[str]]]]:
    rows: List[DbRow] = []
    malformed: List[Tuple[int, List[str]]] = []
    with open(path, encoding='utf-8', newline='') as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header != DB_HEADER:
            raise ValueError('unexpected database header {!r} in {}'.format(
                header, path))
        for line, record in enumerate(reader, 2):
            try:
                if len(record) != len(DB_HEADER):
                    raise ValueError('column count')
                rows.append(DbRow(line, int(record[0], 10), _va(record[1]),
                                  _va(record[2]), int(record[3], 10),
                                  record[4]))
            except ValueError:
                malformed.append((line, record))
    return rows, malformed


def scan_pairs(path: str, want_og: Set[int], want_vr: Set[int]
               ) -> Tuple[Dict[int, Set[int]], Dict[int, Set[int]], int]:
    """Stream the pair list, keeping only pairs that touch wanted addresses."""
    og_to_vr: Dict[int, Set[int]] = collections.defaultdict(set)
    vr_to_og: Dict[int, Set[int]] = collections.defaultdict(set)
    total = 0
    with open(path, encoding='utf-8', newline='') as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header != PAIR_HEADER:
            raise ValueError('unexpected pair-list header {!r} in {}'.format(
                header, path))
        for line, record in enumerate(reader, 2):
            if len(record) != 2:
                raise ValueError('malformed pair-list row {}'.format(line))
            og, vr = int(record[0], 16), int(record[1], 16)
            if og >= IMAGE_BASE or vr >= IMAGE_BASE:
                raise ValueError('pair-list row {} is not an RVA pair'.format(line))
            total += 1
            if og in want_og:
                og_to_vr[og].add(vr)
            if vr in want_vr:
                vr_to_og[vr].add(og)
    return dict(og_to_vr), dict(vr_to_og), total


def read_og_names(path: str) -> Tuple[List[Tuple[int, str]], int,
                                       Optional[str]]:
    """``rva,name`` rows (``0x`` RVA or VA).

    Returns (rows, malformed count, ``# exe_sha256=`` comment value or None).
    """
    rows: List[Tuple[int, str]] = []
    malformed = 0
    exe_sha256 = None

    def content(handle):
        nonlocal exe_sha256
        for line in handle:
            if line.startswith('#'):
                match = re.match(r"#\s*exe_sha256=([0-9A-Fa-f]{64})\s*$", line)
                if match:
                    exe_sha256 = match.group(1).lower()
                continue
            yield line

    with open(path, encoding='utf-8', newline='') as handle:
        reader = csv.reader(content(handle))
        header = next(reader, None)
        if not header or [cell.strip().lower() for cell in header[:2]] != [
                'rva', 'name']:
            raise ValueError('OG name list {} needs an rva,name header'.format(
                path))
        for record in reader:
            try:
                if (len(record) < 2 or
                        not record[0].strip().lower().startswith('0x')):
                    raise ValueError('expected 0x-hex rva and a name')
                value = int(record[0], 16)
            except ValueError:
                malformed += 1
                continue
            rows.append((value - IMAGE_BASE if value >= IMAGE_BASE else value,
                         record[1]))
    return rows, malformed, exe_sha256


def og_names_from_db(rows: Iterable[DbRow]) -> List[Tuple[int, str]]:
    return [(row.og, row.name) for row in rows]


def read_og_addrlib(path: str,
                    wanted: Optional[Set[int]] = None) -> Dict[int, int]:
    """meh321 ``version-1-10-163-0.bin``: u64 count, then (u64 id, u64 rva).

    Only ``wanted`` IDs are kept; the full OG table has ~1.58M entries.
    """
    with open(path, 'rb') as handle:
        data = handle.read()
    count = struct.unpack_from('<Q', data, 0)[0]
    if len(data) != 8 + count * 16:
        raise ValueError('bad address-library length: {}'.format(path))
    return {ident: rva for ident, rva in struct.iter_unpack('<QQ', data[8:])
            if wanted is None or ident in wanted}


def read_vr_addrlib(path: str) -> Dict[int, int]:
    """Community ``version-1-2-72-0.csv``: ``id,offset`` + metadata row."""
    result: Dict[int, int] = {}
    with open(path, encoding='utf-8', newline='') as handle:
        reader = csv.reader(handle)
        if next(reader, None) != ['id', 'offset']:
            raise ValueError('bad VR address-library header: {}'.format(path))
        next(reader, None)
        for record in reader:
            result[int(record[0], 10)] = int(record[1], 16)
    return result


# --------------------------------------------------------------------------
# Porting
# --------------------------------------------------------------------------

class Candidate(NamedTuple):
    source: str
    og: int
    vr: int
    name: str
    kind: str
    status: Optional[int]
    id: Optional[int]
    detail: str


class TableRow(NamedTuple):
    rva: int
    name: str
    kind: str
    evidence: str
    group: str
    og: int
    id: Optional[int]


class PortResult(NamedTuple):
    rows: List[TableRow]
    rejects: List[Dict[str, Any]]
    stats: Dict[str, Any]


def _mapping_problem(og: int, vr: int, db_og: Dict[int, Set[int]],
                     db_vr: Dict[int, Set[int]], pair_og: Dict[int, Set[int]],
                     pair_vr: Dict[int, Set[int]]) -> Optional[str]:
    if len(pair_og.get(og, ())) > 1 or len(pair_vr.get(vr, ())) > 1:
        return 'pair list is not one-to-one at this address'
    if len(db_og.get(og, ())) > 1:
        return 'database maps the OG address to several VR addresses'
    if len(db_vr.get(vr, ())) > 1:
        return 'database maps several OG addresses to the VR address'
    if len(db_og.get(og, set()) | pair_og.get(og, set()) | {vr}) > 1:
        return 'database and pair list disagree on the VR address'
    if len(db_vr.get(vr, set()) | pair_vr.get(vr, set()) | {og}) > 1:
        return 'database and pair list disagree on the OG address'
    return None


def _size_problem(og_image, vr_image, og: int, vr: int,
                  tolerance: float) -> Tuple[Optional[str], str]:
    og_size, vr_size = og_image.function_size(og), vr_image.function_size(vr)
    if og_size is None or vr_size is None:
        return 'function size unknown', ''
    detail = ' size=0x{:X}/0x{:X}'.format(og_size, vr_size)
    if not og_size * (1 - tolerance) <= vr_size <= og_size * (1 + tolerance):
        return 'OG and VR function sizes differ by more than {:.0%}'.format(
            tolerance), detail
    return None, detail


def _function_target(name_raw: str, og: int, vr: int, vr_image, og_image,
                     tolerance: float) -> Tuple[Optional[Tuple[str, str]], str]:
    """((name, detail), '') for a valid function target, else (None, reason)."""
    if not vr_image.is_function_start(vr):
        return None, 'VR address is not a .pdata function start'
    detail = ''
    if og_image is not None:
        if not og_image.is_function_start(og):
            return None, 'OG address is not a .pdata function start'
        problem, detail = _size_problem(og_image, vr_image, og, vr, tolerance)
        if problem:
            return None, problem
    name, why = normalize_name(name_raw)
    if name is None:
        return None, why
    retargeted, why = retarget_address_suffix(name, og, vr)
    if retargeted is None:
        return None, why
    if retargeted != name:
        detail += ' suffix-retargeted'
    return (retargeted, detail), ''


def port_names(db_rows: List[DbRow], pairs_path: str,
               og_names: List[Tuple[int, str]], vr_image, og_image=None,
               og_addrlib: Optional[Dict[int, int]] = None,
               vr_addrlib: Optional[Dict[int, int]] = None,
               tolerance: float = SIZE_TOLERANCE) -> PortResult:
    stats: Dict[str, Any] = {'excluded': collections.Counter(),
                             'rejected': collections.Counter(),
                             'emitted': collections.Counter()}
    rejects: List[Dict[str, Any]] = []

    def reject(source, reason, og=None, vr=None, ident=None, status=None,
               name=''):
        rejects.append({'source': source, 'id': ident, 'status': status,
                        'og': og, 'vr': vr, 'reason': reason, 'name': name})
        stats['rejected'][(source, status, reason)] += 1

    usable: List[DbRow] = []
    for row in db_rows:
        if id_namespace(row.id, row.og) is None:
            reject(DB, 'NG+ ID (>= {}) never resolves in VR'.format(NG_ID_FLOOR)
                   if row.id >= NG_ID_FLOOR else
                   'ID outside the legacy namespace', row.og, row.vr, row.id,
                   row.status, row.name)
        else:
            usable.append(row)
    db_og: Dict[int, Set[int]] = collections.defaultdict(set)
    db_vr: Dict[int, Set[int]] = collections.defaultdict(set)
    db_support: Dict[Tuple[int, int], DbRow] = {}
    for row in usable:
        db_og[row.og].add(row.vr)
        db_vr[row.vr].add(row.og)
        best = db_support.get((row.og, row.vr))
        if best is None or (row.status, -row.id) > (best.status, -best.id):
            db_support[(row.og, row.vr)] = row

    list_names: Dict[int, Set[str]] = collections.defaultdict(set)
    for og, name in og_names:
        list_names[og].add(name)
    pair_og, pair_vr, pair_total = scan_pairs(
        pairs_path, set(db_og) | set(list_names), set(db_vr))
    list_vr = {next(iter(pair_og[og])) for og in list_names
               if len(pair_og.get(og, ())) == 1} - set(db_vr)
    if list_vr:
        _, extra, _ = scan_pairs(pairs_path, set(), list_vr)
        pair_vr.update(extra)
    stats['pair_rows'] = pair_total

    candidates: List[Candidate] = []
    for row in usable:
        if row.status < MIN_STATUS:
            stats['excluded'][(DB, row.status, 'status below {}'.format(
                MIN_STATUS))] += 1
            continue
        args = (row.og, row.vr, row.id, row.status, row.name)
        if id_namespace(row.id, row.og) == 'legacy':
            if og_addrlib is not None and og_addrlib.get(row.id) != row.og:
                reject(DB, 'OG address library disagrees with the database'
                       if row.id in og_addrlib else
                       'legacy ID missing from the OG address library', *args)
                continue
            if (vr_addrlib is not None and row.id in vr_addrlib
                    and vr_addrlib[row.id] != row.vr):
                reject(DB, 'shipped VR address library disagrees with the '
                       'database', *args)
                continue
        problem = _mapping_problem(row.og, row.vr, db_og, db_vr, pair_og,
                                   pair_vr)
        if problem:
            reject(DB, problem, *args)
            continue
        if vr_image.section_name(row.vr) is None:
            reject(DB, 'VR address outside the image', *args)
            continue
        pair_state = ' pair=agree' if row.og in pair_og else ' pair=absent'
        if vr_image.is_executable(row.vr):
            target, why = _function_target(row.name, row.og, row.vr, vr_image,
                                           og_image, tolerance)
            if target is None:
                reject(DB, why, *args)
                continue
            candidates.append(Candidate(DB, row.og, row.vr, target[0], 'func',
                                        row.status, row.id,
                                        pair_state + target[1]))
            continue
        if og_image is not None and og_image.is_executable(row.og):
            reject(DB, 'OG address is code but the VR address is data', *args)
            continue
        label, why = data_label_name(row.name, row.vr, vr_image)
        if label is None:
            reject(DB, why, *args)
            continue
        candidates.append(Candidate(DB, row.og, row.vr, label, 'label',
                                    row.status, row.id,
                                    pair_state + ' rtti=' + why))

    for og in sorted(list_names):
        raws = sorted(list_names[og])
        sample = raws[0]
        vrs = pair_og.get(og)
        if not vrs:
            reject(OG_NAMES, 'OG address not in the pair list', og,
                   name=sample)
            continue
        vr = next(iter(vrs))
        problem = _mapping_problem(og, vr, db_og, db_vr, pair_og, pair_vr)
        if problem:
            reject(OG_NAMES, problem, og, vr, name=sample)
            continue
        if not vr_image.is_executable(vr):
            reject(OG_NAMES, 'VR address is data (OG name lists port '
                   'functions only)', og, vr, name=sample)
            continue
        targets = {}
        reasons = []
        for raw in raws:
            target, why = _function_target(raw, og, vr, vr_image, og_image,
                                           tolerance)
            if target is None:
                reasons.append(why)
            else:
                targets[target[0]] = target[1]
        if len(targets) > 1:
            reject(OG_NAMES, 'OG name list has several names for the '
                   'address', og, vr, name=' | '.join(sorted(targets)))
            continue
        if not targets:
            reject(OG_NAMES, reasons[0], og, vr, name=sample)
            continue
        name, detail = next(iter(targets.items()))
        candidates.append(Candidate(OG_NAMES, og, vr, name, 'func', None, None,
                                    detail))

    by_vr: Dict[int, List[Candidate]] = collections.defaultdict(list)
    for candidate in candidates:
        by_vr[candidate.vr].append(candidate)
    rows: List[TableRow] = []
    for vr in sorted(by_vr):
        group = by_vr[vr]
        if len({candidate.og for candidate in group}) > 1:
            for candidate in group:
                reject(candidate.source, 'sources disagree on the OG address',
                       candidate.og, vr, candidate.id, candidate.status,
                       candidate.name)
            continue
        db_cands = [candidate for candidate in group if candidate.source == DB]
        listed = [candidate for candidate in group
                  if candidate.source == OG_NAMES]
        chosen = None
        if db_cands:
            top = max(candidate.status for candidate in db_cands)
            best = [candidate for candidate in db_cands
                    if candidate.status == top]
            if len({candidate.name for candidate in best}) > 1:
                for candidate in db_cands:
                    reject(DB, 'database has conflicting names for the '
                           'address', candidate.og, vr, candidate.id,
                           candidate.status, candidate.name)
            else:
                chosen = min(best, key=lambda candidate: candidate.id)
        og = group[0].og
        if listed:
            entry = listed[0]
            support = db_support.get((og, vr))
            evidence = 'og-names pair'
            group_name = OG_NAMES
            if support is not None:
                evidence += '+db status={} id={}'.format(support.status,
                                                        support.id)
                group_name = 'og-names+db'
            evidence += ' og=0x{:X}'.format(og + IMAGE_BASE) + entry.detail
            if chosen is not None and chosen.name != entry.name:
                evidence += ' db-name-differs'
            status = support.status if support is not None else None
            ident = support.id if support is not None else None
            rows.append(TableRow(vr, entry.name, entry.kind, evidence,
                                 group_name, og, ident))
            stats['emitted'][(group_name, status, entry.kind)] += 1
        elif chosen is not None:
            evidence = 'db status={} id={} og=0x{:X}{}'.format(
                chosen.status, chosen.id, og + IMAGE_BASE, chosen.detail)
            rows.append(TableRow(vr, chosen.name, chosen.kind, evidence, DB,
                                 og, chosen.id))
            stats['emitted'][(DB, chosen.status, chosen.kind)] += 1
    return PortResult(rows, rejects, stats)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _atomic_write(path: str, write: Callable[[Any], None]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    temp = path + '.tmp'
    with open(temp, 'w', encoding='utf-8', newline='') as handle:
        write(handle)
    os.replace(temp, path)


def write_name_table(path: str, rows: Iterable[TableRow], exe_sha256: str,
                     commit: str) -> None:
    def write(handle):
        handle.write('# bgs-name-table v1\n')
        handle.write('# exe_sha256={}\n'.format(exe_sha256))
        handle.write('# source={}\n'.format(SOURCE_NAME))
        handle.write('# generator={} {}@{}\n'.format(GENERATOR, UPSTREAM,
                                                    commit))
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(TABLE_HEADER)
        for row in sorted(rows, key=lambda row: row.rva):
            writer.writerow(['0x{:08X}'.format(row.rva), row.name, row.kind,
                             row.evidence])
    _atomic_write(path, write)


def write_rejects(path: str, rejects: Iterable[Dict[str, Any]]) -> None:
    def hexa(value):
        return '' if value is None else '0x{:08X}'.format(value)

    def write(handle):
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(['source', 'id', 'status', 'og_rva', 'vr_rva',
                         'reason', 'name'])
        for item in rejects:
            writer.writerow([item['source'], item['id'] or '',
                             '' if item['status'] is None else item['status'],
                             hexa(item['og']), hexa(item['vr']),
                             item['reason'], item['name']])
    _atomic_write(path, write)


# --------------------------------------------------------------------------
# Precision audit against the generated VR importer
# --------------------------------------------------------------------------

def load_importer_symbols(path: str) -> List[Dict[str, Any]]:
    """SYMBOLS + FALLBACK_SYMBOLS of a generated importer, never executed."""
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'commonlibvr'))
    from generated_symbols import assignment_value
    symbols: List[Dict[str, Any]] = []
    with open(path, encoding='utf-8') as handle:
        for line in handle:
            if line.startswith(('SYMBOLS = ', 'FALLBACK_SYMBOLS = ')):
                symbols.extend(assignment_value(line))
    return symbols


def _leaf(name: str) -> str:
    return _scope_parts(name)[-1]


def _scope(name: str) -> str:
    """Enclosing scope with template arguments dropped."""
    return '::'.join(part.split('<', 1)[0]
                     for part in _scope_parts(name)[:-1])


def audit_verdict(name: str, importer_names: Iterable[str]) -> str:
    names = sorted(set(importer_names))
    if not names:
        return 'no importer symbol'
    if name in names:
        return 'agree'
    if name.lower() in {other.lower() for other in names}:
        return 'agree ignoring case'
    if _leaf(name) in {_leaf(other) for other in names}:
        return 'same leaf, different scope'
    if _scope(name) in {_scope(other) for other in names}:
        return 'same scope, different leaf'
    return 'conflict'


def audit_against_importer(rows: Iterable[TableRow],
                           symbols: Iterable[Dict[str, Any]],
                           exe_sha256: str, key: str = 'v',
                           examples: int = 8) -> Dict[str, Any]:
    """Compare ported names with the names the importer places on VR."""
    by_rva: Dict[int, List[Dict[str, Any]]] = collections.defaultdict(list)
    by_og: Dict[int, Set[int]] = collections.defaultdict(set)
    rvas_by_name: Dict[str, Set[int]] = collections.defaultdict(set)
    skipped = 0
    for symbol in symbols:
        if key not in symbol:
            continue
        pinned = (symbol.get('target_sha256') or {}).get(key)
        if pinned and pinned != exe_sha256:
            skipped += 1
            continue
        rva = int(symbol[key])
        name = _RE_NAMESPACE.sub('', symbol['n'])
        by_rva[rva].append(dict(symbol, n=name))
        rvas_by_name[name].add(rva)
        if 'og' in symbol:
            by_og[int(symbol['og'])].add(rva)
    counts: Dict[str, collections.Counter] = collections.defaultdict(
        collections.Counter)
    samples: Dict[str, Dict[str, List[str]]] = collections.defaultdict(
        lambda: collections.defaultdict(list))
    details: List[List[str]] = []

    def note(group, verdict, row, other=''):
        counts[group][verdict] += 1
        if len(samples[group][verdict]) < examples:
            samples[group][verdict].append(
                '0x{:08X} {} | importer: {}'.format(row.rva, row.name, other))
        if verdict not in ('agree', 'no importer symbol'):
            details.append([group, verdict, '0x{:08X}'.format(row.rva),
                            row.name, other])

    for row in rows:
        group = '{} status={} {}'.format(
            row.group, re.search(r"status=(\d)", row.evidence).group(1)
            if 'status=' in row.evidence else '-', row.kind)
        hits = by_rva.get(row.rva, [])
        names = sorted({hit['n'] for hit in hits})
        note(group, audit_verdict(row.name, names), row, ' / '.join(names))
        for hit in hits:
            legacy = hit.get('og_id') or (hit['id'] if 0 < hit.get('id', 0)
                                          < LEGACY_ID_LIMIT else None)
            if row.id is not None and legacy is not None:
                counts[group]['legacy id ' + (
                    'agrees' if legacy == row.id else 'differs')] += 1
            if 'og' in hit:
                counts[group]['importer OG address ' + (
                    'agrees' if int(hit['og']) == row.og else 'differs')] += 1
        elsewhere = by_og.get(row.og, set()) - {row.rva}
        if elsewhere:
            note(group, 'importer maps the OG address elsewhere', row,
                 ', '.join('0x{:08X}'.format(rva) for rva in sorted(elsewhere)))
        moved = rvas_by_name.get(row.name, set()) - {row.rva}
        if moved and not hits:
            note(group, 'importer places this name elsewhere', row,
                 ', '.join('0x{:08X}'.format(rva) for rva in sorted(moved)))
    return {'counts': {group: dict(counter)
                       for group, counter in sorted(counts.items())},
            'examples': {group: dict(verdicts)
                         for group, verdicts in sorted(samples.items())},
            'skipped_other_exe': skipped,
            'details': details}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _counter_rows(counter) -> List[Dict[str, Any]]:
    return [{'source': key[0], 'status': key[1], 'what': key[2], 'count': value}
            for key, value in sorted(counter.items(), key=str)]


def _check_version(image, expected, label) -> Optional[str]:
    if image.version and image.version != expected:
        return '{} is version {}, expected {}'.format(
            label, '.'.join(map(str, image.version)),
            '.'.join(map(str, expected)))
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.split('\n\n', 1)[0],
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--database', required=True,
                        help='fo4_database.csv (id,fo4,vr,status,name)')
    parser.add_argument('--pairs', required=True,
                        help='fo4_vr.csv (fo4_addr,vr_addr RVAs)')
    parser.add_argument('--source-commit', required=True,
                        help='40-hex alandtse/fallout_vr_address_library commit')
    parser.add_argument('--vr-exe', default=os.path.join(
        REPO, 'exes', 'f4', 'vr', 'Fallout4VR.exe'))
    names = parser.add_mutually_exclusive_group()
    names.add_argument('--og-names', help='OG name list CSV (rva,name)')
    names.add_argument('--og-names-from-db', action='store_true',
                       help="feed the database's OG names through the "
                            'pair-list path')
    parser.add_argument('--og-exe', help='Fallout4.exe 1.10.163 for OG .pdata '
                        'starts and the +-25%% size check')
    parser.add_argument('--og-addrlib', default=os.path.join(
        REPO, 'addresslibrary', 'f4', 'version-1-10-163-0.bin'),
        help="OG address library ('' disables the check)")
    parser.add_argument('--vr-addrlib', default=os.path.join(
        REPO, 'addresslibrary', 'f4', 'version-1-2-72-0.csv'),
        help="shipped VR address library ('' disables the check)")
    parser.add_argument('--importer', default=os.path.join(
        REPO, 'ghidrascripts', 'CommonLibImport_CLF4VR_VR.py'),
        help="generated VR importer for the precision audit ('' skips it)")
    parser.add_argument('--out-root', default=os.path.join(
        REPO, 'build', 'name_tables'))
    parser.add_argument('--report-dir', default=os.path.join(
        REPO, 'build', 'f4vr_names'))
    parser.add_argument('--size-tolerance', type=float, default=SIZE_TOLERANCE)
    args = parser.parse_args(argv)

    commit = args.source_commit.lower()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        print('ERROR: --source-commit must be a full 40-hex commit')
        return 2
    inputs = {'fo4_database.csv': args.database, 'fo4_vr.csv': args.pairs}
    hashes = {label: sha256_file(path) for label, path in inputs.items()}
    pinned = PINNED_INPUTS.get(commit)
    if pinned is None:
        print('WARNING: commit {} has no pinned input hashes; recording '
              'them in the summary only'.format(commit))
    else:
        wrong = [label for label in inputs if hashes[label] != pinned[label]]
        if wrong:
            print('ERROR: {} do not match {}@{}'.format(', '.join(wrong),
                                                       UPSTREAM, commit))
            return 1

    vr_image = ImageView.open(args.vr_exe)
    og_image = ImageView.open(args.og_exe) if args.og_exe else None
    problems = [problem for problem in (
        _check_version(vr_image, VR_VERSION, args.vr_exe),
        og_image and _check_version(og_image, OG_VERSION, args.og_exe))
        if problem]
    for image, label in ((vr_image, args.vr_exe), (og_image, args.og_exe)):
        if image is not None and image.image_base != IMAGE_BASE:
            problems.append('{} has image base 0x{:X}'.format(
                label, image.image_base))
    if problems:
        print('ERROR: ' + '; '.join(problems))
        return 1

    db_rows, malformed = read_database(args.database)
    og_names: List[Tuple[int, str]] = []
    og_names_info: Dict[str, Any] = {'mode': 'none'}
    os.makedirs(args.report_dir, exist_ok=True)
    if args.og_names:
        og_names, bad, og_list_exe = read_og_names(args.og_names)
        if og_image is not None and og_list_exe not in (None, og_image.sha256):
            print('ERROR: {} was exported from exe {}, not {}'.format(
                args.og_names, og_list_exe, og_image.sha256))
            return 1
        og_names_info = {'mode': 'file', 'path': args.og_names,
                         'sha256': sha256_file(args.og_names),
                         'exe_sha256': og_list_exe,
                         'rows': len(og_names), 'malformed': bad}
    elif args.og_names_from_db:
        og_names = og_names_from_db(db_rows)
        derived = os.path.join(args.report_dir, 'og_names_from_db.csv')

        def write(handle):
            writer = csv.writer(handle, lineterminator='\n')
            writer.writerow(['rva', 'name'])
            for rva, name in og_names:
                writer.writerow(['0x{:08X}'.format(rva), name])
        _atomic_write(derived, write)
        og_names_info = {'mode': 'database', 'rows': len(og_names),
                         'written_to': derived}
    og_addrlib = (read_og_addrlib(args.og_addrlib,
                                  {row.id for row in db_rows})
                  if args.og_addrlib else None)
    vr_addrlib = read_vr_addrlib(args.vr_addrlib) if args.vr_addrlib else None

    result = port_names(db_rows, args.pairs, og_names, vr_image, og_image,
                        og_addrlib, vr_addrlib, args.size_tolerance)
    table = os.path.join(args.out_root, vr_image.sha256[:12],
                         SOURCE_NAME + '.csv')
    write_name_table(table, result.rows, vr_image.sha256, commit)
    write_rejects(os.path.join(args.report_dir, SOURCE_NAME + '.rejects.csv'),
                  result.rejects)

    audit = None
    if args.importer and os.path.isfile(args.importer):
        audit = audit_against_importer(
            result.rows, load_importer_symbols(args.importer), vr_image.sha256)

        def write_audit(handle):
            writer = csv.writer(handle, lineterminator='\n')
            writer.writerow(['group', 'verdict', 'vr_rva', 'ported_name',
                             'importer'])
            writer.writerows(audit['details'])
        _atomic_write(os.path.join(args.report_dir,
                                   SOURCE_NAME + '.audit.csv'), write_audit)

    summary = {
        'upstream': '{}@{}'.format(UPSTREAM, commit),
        'inputs': {label: {'path': os.path.abspath(path),
                           'sha256': hashes[label]}
                   for label, path in inputs.items()},
        'vr_exe': {'path': os.path.abspath(args.vr_exe),
                   'sha256': vr_image.sha256,
                   'version': list(vr_image.version or ())},
        'og_exe': None if og_image is None else {
            'path': os.path.abspath(args.og_exe), 'sha256': og_image.sha256,
            'version': list(og_image.version or ())},
        'og_names': og_names_info,
        'addrlib_checks': {'og': bool(og_addrlib), 'vr': bool(vr_addrlib)},
        'database_rows': len(db_rows),
        'database_malformed_rows': len(malformed),
        'pair_rows': result.stats['pair_rows'],
        'emitted_total': len(result.rows),
        'names_on_several_addresses': sum(
            1 for count in collections.Counter(
                row.name for row in result.rows).values() if count > 1),
        'emitted': _counter_rows(result.stats['emitted']),
        'excluded': _counter_rows(result.stats['excluded']),
        'rejected': _counter_rows(result.stats['rejected']),
        'table': table,
        'audit': None if audit is None else {
            key: audit[key] for key in ('counts', 'examples',
                                        'skipped_other_exe')},
    }
    _atomic_write(os.path.join(args.report_dir, SOURCE_NAME + '.summary.json'),
                  lambda handle: handle.write(
                      json.dumps(summary, indent=2, sort_keys=True) + '\n'))

    print('{} rows -> {}'.format(len(result.rows), table))
    for item in summary['emitted']:
        print('  emitted  {source:<12} status={status!s:<4} {what:<5} '
              '{count}'.format(**item))
    for item in summary['rejected']:
        print('  rejected {source:<12} status={status!s:<4} {count:>6}  '
              '{what}'.format(**item))
    if audit is not None:
        for group, counter in audit['counts'].items():
            print('  audit {}: {}'.format(group, ', '.join(
                '{}={}'.format(key, value)
                for key, value in sorted(counter.items()))))
    print('reports -> {}'.format(args.report_dir))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
