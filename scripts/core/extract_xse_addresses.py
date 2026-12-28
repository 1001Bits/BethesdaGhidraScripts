#!/usr/bin/env python3
r"""Name tables from the script extenders' exact-build engine addresses.

SKSE64, F4SE and SFSE (github.com/ianpatt) are built for ONE game runtime
each (``CURRENT_RELEASE_RUNTIME`` in ``<x>_common/<x>_version.h``) and
hand-maintain the engine addresses they call for that exact build::

    RelocAddr <_LookupFormByID> LookupFormByID(0x001E5860);   // function
    RelocPtr <DataHandler *> g_dataHandler(0x0219DED8);      // global
    DEFINE_MEMBER_FN(LockForRead, void, 0x00CE3250);          // in a class
    DEFINE_MEMBER_FN_1(Update, void, 0x016388A0, MenuActor*); // in a class
    DECLARE_EVENT_SOURCE(BGSActorDeathEvent, 0x013F8760)      // SFSE macro
    const void * RTTI_Actor = (void *)0x020DF628;             // RTTI table

Every value is an RVA: ``RelocAddr``/``RelocPtr``/``DEFINE_MEMBER_FN*`` add
``RelocationManager::s_baseAddr`` (``GetModuleHandle(NULL)``), and the RTTI /
NiRTTI tables are rebased the same way by ``Runtime_DynamicCast`` /
``DoNiRTTICast`` / ``RelocateNiRTTI``.  Only FACTS are taken from the
extender trees (address + the name they give it); none of their code is
copied.

Reading rules (a wrong name on a real entry is worse than no name):

  * only code a release ``RUNTIME`` build compiles: comments, ``#if 0``,
    ``_DEBUG``/``EDITOR`` branches and the extender's loaders are skipped
    (``strip_source``/``preprocess`` of the FNV wrapper extractor, read-only);
  * the address is one integer literal -- ``base + 0x97`` style hook sites
    and interior offsets are refused;
  * the kind follows the declared type: a function-pointer typedef,
    ``DEFINE_MEMBER_FN*`` or an event-source getter is a function; a
    ``RelocPtr``, a data pointer or an RTTI/NiRTTI entry is data;
    ``uintptr_t``/``void *`` constants are only kept when they address data
    (vtables), never as code (they name hook sites, not functions);
  * names keep the extender's own spelling, qualified by the enclosing
    namespaces/classes (``StringCache::Ref::ctor``); a function-local
    declaration keeps its variable name, and a generic local name
    (``addr``, ``singleton``) is scoped to its function for data and refused
    for code.

Against the staged executable whose PE file version equals the extender's
runtime exactly (``--exe``; a Steamless ``<exe>.unpacked.exe`` with a fresh
lineage sidecar is used for layout checks):

  * ``func`` must be a non-chained ``.pdata`` function start
    (``pe_unwind``); inside a runtime-function range it is dropped, in
    executable code without any ``.pdata`` record (a leaf) it is demoted to
    ``label`` with a note;
  * ``label`` must lie in a non-executable section;
  * ``RTTI_X`` must be the TypeDescriptor that spells X, ``NiRTTI_X`` must
    be loaded by code, and a vtable label must start an RTTI vtable
    (``vtable_label_check``);
  * a function declared as taking nothing (event-source getters, ``R (*)()``
    typedefs) must not read an argument register on entry (capstone);
  * two function names for one RVA, or one name at two RVAs, are refused
    (a bare alias of the same qualified name is merged into it).

A runtime without a staged executable still gets a table, bound to
``unverified-<version>`` (the applier refuses it until it is verified).

Output -- one ``bgs-name-table v1`` CSV per executable::

    build/name_tables/<exe_sha256[:12]>/xse.csv
    build/name_tables/unverified-<game>-<version>/xse.csv

with every refusal (``*.rejects.csv``) and, with ``--audit``, a precision
audit against the names the generated ``ghidrascripts/CommonLibImport_*.py``
importers place at the same RVAs (``*.audit.csv``) under
``build/evidence/xse/``.

Command line::

    py scripts/core/extract_xse_addresses.py <skse64> <f4se> <sfse> ... \
        --exe exes/skyrim/17104/SkyrimSE.exe --exe exes/f4/240/Fallout4.exe \
        [--audit] [--dry-run]
"""
from __future__ import annotations

import argparse
import ast
import bisect
import csv
import importlib.util
import io
import json
import os
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from binary_identity import inspect_pe, load_fresh_lineage  # noqa: E402
from pe_unwind import (rva_to_offset, section_for_rva,  # noqa: E402
                       validated_runtime_function_starts)
from vtable_label_check import (MATCH, MISMATCH, NO_COL,  # noqa: E402
                                SectionImage, check_nirtti_labels,
                                check_rtti_labels, read_vtable_col, ColError,
                                compare_label)

NAME_TABLE_DIR = REPO / 'build' / 'name_tables'
EVIDENCE_DIR = REPO / 'build' / 'evidence' / 'xse'
IMPORTER_DIR = REPO / 'ghidrascripts'
WRAPPER_HELPERS = REPO / 'scripts' / 'commonlibnvse' / 'extract_wrapper_targets.py'

MAGIC = '# bgs-name-table v1'
SOURCE_TAG = 'xse'
GENERATOR = 'extract_xse_addresses.py'


def _load_wrapper_helpers():
    """``extract_wrapper_targets`` (FNV) by path, without touching sys.path:
    its directory holds modules whose names would shadow ours."""
    name = 'bgs_fnv_extract_wrapper_targets'
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, WRAPPER_HELPERS)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module      # dataclasses resolve cls.__module__
    spec.loader.exec_module(module)
    return module


_W = _load_wrapper_helpers()
strip_source = _W.strip_source
preprocess = _W.preprocess
parse_scopes = _W.parse_scopes
innermost = _W.innermost
qualified_name = _W.qualified_name
match_close = _W.match_close
split_args = _W.split_args
peel = _W.peel


# ---------------------------------------------------------------------------
# Extender trees
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Extender:
    name: str               # skse64 | f4se | sfse
    game: str               # directory label of unverified tables
    exe_name: str           # the game executable the runtime build targets
    version_header: str     # relative to the checkout

    @property
    def source_dirs(self) -> Tuple[str, str]:
        # The runtime DLL and the code it links; loaders, installers and
        # xbyak never run inside the game.
        return self.name, self.name + '_common'


EXTENDERS = (
    Extender('skse64', 'skyrim', 'SkyrimSE.exe', 'skse64_common/skse_version.h'),
    Extender('f4se', 'fallout4', 'Fallout4.exe', 'f4se_common/f4se_version.h'),
    Extender('sfse', 'starfield', 'Starfield.exe', 'sfse_common/sfse_version.h'),
)

SOURCE_SUFFIXES = ('.h', '.hpp', '.hxx', '.inl', '.inc', '.c', '.cc', '.cpp',
                   '.cxx')


class XSEError(ValueError):
    """A checkout, executable or pairing that cannot yield a sound table."""


@dataclass
class SourceTree:
    root: Path
    extender: Extender
    runtime: Tuple[int, int, int]
    runtime_type: int = 0           # MAKE_EXE_VERSION_EX sub: 0 = Steam
    commit: str = ''
    describe: str = ''

    @property
    def version_text(self) -> str:
        return '.'.join(str(p) for p in self.runtime)


_DEFINE_LINE = re.compile(r'^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(.*?)\s*$', re.M)
_MAKE_VERSION = re.compile(r'MAKE_EXE_VERSION(_EX)?\s*\(([^()]*)\)')
_CMAKE_SET = re.compile(r'set\s*\(\s*(?:RUNTIME|F4)_VERSION_(MAJOR|MINOR|PATCH)\s+(\d+)\s*\)')


def _int(text: str) -> int:
    text = text.strip().rstrip('uUlL')
    return int(text, 16) if text[:2].lower() == '0x' else int(text, 10)


def runtime_version(root: Path, extender: Extender) -> Tuple[Tuple[int, int, int], int]:
    """``((major, minor, build), runtime_type)`` the checkout is built for.

    ``CURRENT_RELEASE_RUNTIME`` names a ``RUNTIME_VERSION_a_b_c`` macro whose
    ``MAKE_EXE_VERSION[_EX](a, b, c[, type])`` must agree with both its own
    name and ``cmake/versioning.cmake`` -- otherwise the tree is refused.
    """
    header = root / extender.version_header
    text = strip_source(header.read_text(encoding='utf-8', errors='replace'))
    defines = {m.group(1): m.group(2) for m in _DEFINE_LINE.finditer(text)}
    macro = defines.get('CURRENT_RELEASE_RUNTIME', '').strip()
    body = defines.get(macro, '')
    m = _MAKE_VERSION.search(body)
    if not macro or not m:
        raise XSEError('{}: CURRENT_RELEASE_RUNTIME is not a MAKE_EXE_VERSION '
                       'macro'.format(header))
    parts = [_int(p) for p in m.group(2).split(',')]
    if len(parts) not in (3, 4):
        raise XSEError('{}: malformed {}'.format(header, body))
    version = tuple(parts[:3])
    runtime_type = parts[3] if len(parts) == 4 else 0
    named = re.fullmatch(r'RUNTIME_VERSION_(\d+)_(\d+)_(\d+)(?:_\w+)?', macro)
    if not named or tuple(int(g) for g in named.groups()) != version:
        raise XSEError('{}: {} does not spell {}'.format(header, macro, version))
    cmake = root / 'cmake' / 'versioning.cmake'
    if cmake.is_file():
        found = dict((k, int(v)) for k, v in _CMAKE_SET.findall(
            cmake.read_text(encoding='utf-8', errors='replace')))
        if len(found) == 3 and (found['MAJOR'], found['MINOR'],
                                found['PATCH']) != version:
            raise XSEError('{}: cmake builds {}, the header says {}'.format(
                root, (found['MAJOR'], found['MINOR'], found['PATCH']), version))
    return version, runtime_type


def _git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(['git', '-C', str(root)] + list(args),
                              capture_output=True, text=True, timeout=60,
                              check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ''


def identify_tree(root: Path) -> SourceTree:
    root = Path(root)
    for extender in EXTENDERS:
        if (root / extender.version_header).is_file():
            version, runtime_type = runtime_version(root, extender)
            return SourceTree(root, extender, version, runtime_type,
                              _git(root, 'rev-parse', 'HEAD'),
                              _git(root, 'describe', '--tags', '--always'))
    raise XSEError('{}: not an skse64/f4se/sfse checkout'.format(root))


def release_defines(tree: SourceTree) -> Dict[str, str]:
    """Release configuration of the runtime DLL (``target_compile_definitions``
    RUNTIME + RUNTIME_VERSION, MSVC x64 Release); everything else is 0."""
    major, minor, build = tree.runtime
    packed = ((major & 0xFF) << 24) | ((minor & 0xFF) << 16) | \
        ((build & 0xFFF) << 4) | (tree.runtime_type & 0xF)
    return {
        'RUNTIME': '1', 'RUNTIME_VERSION': '0x%08X' % packed, 'NDEBUG': '1',
        'WIN32': '1', '_WIN32': '1', '_WIN64': '1', '_WINDOWS': '1',
        '_USRDLL': '1', '_M_X64': '100', '_M_AMD64': '100', '_MSC_VER': '1938',
        '__cplusplus': '199711',
    }


def source_files(tree: SourceTree) -> List[Path]:
    files = []
    for sub in tree.extender.source_dirs:
        base = tree.root / sub
        if base.is_dir():
            files.extend(p for p in base.rglob('*')
                         if p.suffix.lower() in SOURCE_SUFFIXES and p.is_file())
    return sorted(files)


# ---------------------------------------------------------------------------
# Declarations
# ---------------------------------------------------------------------------

@dataclass
class Decl:
    rva: int
    name: str
    hint: str               # func | data | untyped
    origin: str             # reloc-addr | reloc-ptr | member-fn | macro | rtti
    location: str           # <relative path>:<line>
    note: str = ''
    no_args: bool = False   # declared as a free function taking nothing


@dataclass
class Reject:
    rva: Optional[int]
    name: str
    hint: str
    reason: str
    location: str


@dataclass
class Extraction:
    tree: SourceTree
    decls: List[Decl] = field(default_factory=list)
    rejects: List[Reject] = field(default_factory=list)
    stats: Counter = field(default_factory=Counter)


@dataclass
class _File:
    rel: str
    stripped: str           # comment-free, directives kept
    code: str               # comment-free, dead branches and directives blanked
    define_lines: Set[int]  # 0-based lines of live #define directives
    root_scope: object
    line_starts: List[int]

    def line(self, pos: int) -> int:
        return bisect.bisect_right(self.line_starts, pos)

    def where(self, pos: int) -> str:
        return '{}:{}'.format(self.rel, self.line(pos))


_CALLCONV = r'(?:(?:__\w+|WINAPI|APIENTRY)\s+)?'
_MEMBER_PTR = r'(?:[A-Za-z_]\w*(?:\s*<[^;{}()]*>)?\s*::\s*)*'
_FNPTR_TYPEDEF = re.compile(
    r'\btypedef\b([^;{}]*?)\(\s*' + _CALLCONV + '(' + _MEMBER_PTR + ')' +
    r'\*\s*(?:const\s+)?([A-Za-z_]\w*)\s*\)\s*\(')
_FNPTR_USING = re.compile(
    r'\busing\s+([A-Za-z_]\w*)\s*=\s*(?:decltype\s*\(\s*&|'
    r'([^;{}]*?)\(\s*' + _CALLCONV + '(' + _MEMBER_PTR + r')\*\s*\)\s*\()')
# Return types that come back in rax/xmm0; anything else is returned through
# a hidden pointer argument, which a "takes nothing" check must not flag.
_SCALAR_RETURNS = frozenset((
    'void', 'bool', 'char', 'int', 'unsigned', 'unsignedint', 'float', 'double',
    'UInt8', 'UInt16', 'UInt32', 'UInt64', 'SInt8', 'SInt16', 'SInt32',
    'SInt64', 'u8', 'u16', 'u32', 'u64', 's8', 's16', 's32', 's64', 'uint8_t',
    'uint16_t', 'uint32_t', 'uint64_t', 'int32_t', 'int64_t', 'uintptr_t',
    'size_t'))
_INLINE_FNPTR = re.compile(r'\(\s*' + _CALLCONV + _MEMBER_PTR + r'\*\s*\)\s*\(')

_INTEGER_TYPES = frozenset((
    'uintptr_t', 'std::uintptr_t', 'UInt64', 'u64', 'uint64_t', 'std::uint64_t',
    'size_t', 'std::size_t', 'intptr_t', 'SInt64', 'void*', 'constvoid*'))

# A function-local variable called one of these says nothing about what it
# addresses; data gets the function's scope, code is refused.
GENERIC_LOCAL_NAMES = frozenset((
    'addr', 'address', 'base', 'call', 'data', 'entry', 'es', 'f', 'fn',
    'func', 'function', 'hook', 'impl', 'instance', 'loc', 'location', 'obj',
    'object', 'offset', 'orig', 'original', 'p', 'pfn', 'ptr', 'result', 'ret',
    'singleton', 'target', 'value'))

# Function-like macros whose expansion declares one address.  ``{0}`` is the
# first macro argument; the second argument is the address.
ADDRESS_MACROS = {
    'DECLARE_EVENT_DISPATCHER': ('GetEventDispatcher<{0}>', 'func', 'RelocAddr'),
    'DECLARE_EVENT_SOURCE': ('GetEventSource<{0}>', 'func', 'RelocAddr'),
    'DECLARE_EVENT_SOURCE_EX': ('GetEventSource<{0}>::es', 'data', 'RelocPtr'),
}
# Their getters are ``BSTEvent...<Event> * (*)()``: they take no argument.
NO_ARGUMENT_MACROS = frozenset(('DECLARE_EVENT_DISPATCHER', 'DECLARE_EVENT_SOURCE'))

_RELOC = re.compile(r'(?<![\w.])(?:::\s*)?(RelocAddr|RelocPtr)\s*<')
_MEMBER_FN = re.compile(r'(?<![\w.])DEFINE_MEMBER_FN(?:_(\d+|LONG))?\s*\(')
_MEMBER_FN_PREFIX = re.compile(r'(?<![\w.])MEMBER_FN_PREFIX\s*\(\s*([^()]*?)\s*\)')
_RTTI_ENTRY = re.compile(
    r'\bconst\s+(void|NiRTTI|RVA_NiRTTI)\s*\*\s*((?:Ni)?RTTI_\w+)\s*=\s*'
    r'\(\s*(?:const\s+)?\1\s*\*\s*\)\s*(0[xX][0-9A-Fa-f]+)\s*;')
_INT_LITERAL = re.compile(r'(0[xX][0-9A-Fa-f]+|[0-9]+)[uUlL]*')
_OFFSET_EXPR = re.compile(
    r'(?:0[xX][0-9A-Fa-f]+|[0-9]+)[uUlL]*(?:\s*[-+]\s*(?:0[xX][0-9A-Fa-f]+|[0-9]+)[uUlL]*)+')
_IDENT = re.compile(r'[A-Za-z_]\w*')
_MACRO_DEF = re.compile(r'^[ \t]*#[ \t]*define[ \t]+(\w+)\(([^)]*)\)(.*)$', re.M)


def normalize_name(text: str) -> str:
    """One canonical spelling: no whitespace around ``::<>,*&``."""
    text = re.sub(r'\s+', ' ', text.strip())
    return re.sub(r'\s*(::|[<>,*&])\s*', r'\1', text)


def leaf_name(name: str) -> str:
    """Last ``::`` component, ignoring ``::`` inside template arguments."""
    depth = 0
    cut = 0
    k = 0
    while k < len(name):
        ch = name[k]
        if ch == '<':
            depth += 1
        elif ch == '>':
            depth -= 1
        elif depth == 0 and name.startswith('::', k):
            cut = k + 2
            k += 1
        k += 1
    return name[cut:]


def literal_address(expr: str) -> Tuple[Optional[int], str]:
    """``(rva, '')`` for one integer literal, else ``(None, reason)``."""
    text = peel(expr)
    m = _INT_LITERAL.fullmatch(text)
    if m:
        digits = m.group(1)
        value = int(digits, 16) if digits[:2].lower() == '0x' else int(digits, 10)
        return (value, '') if value else (None, 'zero-address')
    if _OFFSET_EXPR.fullmatch(text):
        return None, 'offset-expression'
    return None, 'non-literal-address'


def _returns_in_register(ret: str) -> bool:
    ret = re.sub(r'\b(?:static|inline|const|volatile|struct|class)\b', '', ret)
    ret = ret.replace(' ', '')
    return ret.endswith('*') or ret in _SCALAR_RETURNS


def collect_fnptr_types(code: str) -> Dict[str, bool]:
    """Live function-pointer typedef/alias names -> True when the type is a
    free function of NO parameters returning in a register (the shape
    ``reads_argument_register`` can check)."""
    out: Dict[str, bool] = {}
    for m in _FNPTR_TYPEDEF.finditer(code):
        close = match_close(code, m.end() - 1)
        params = code[m.end():close].strip() if close > 0 else '?'
        out[m.group(3)] = (out.get(m.group(3), True) and not m.group(2).strip()
                           and params in ('', 'void')
                           and _returns_in_register(m.group(1)))
    for m in _FNPTR_USING.finditer(code):
        no_args = False
        if m.group(2) is not None:
            close = match_close(code, m.end() - 1)
            params = code[m.end():close].strip() if close > 0 else '?'
            no_args = (not m.group(3).strip() and params in ('', 'void')
                       and _returns_in_register(m.group(2)))
        out[m.group(1)] = out.get(m.group(1), True) and no_args
    return out


def classify_reloc_type(macro: str, type_text: str,
                        fnptr_types: Dict[str, bool]) -> str:
    """``func`` | ``data`` | ``untyped`` for ``RelocAddr<T>``/``RelocPtr<T>``."""
    if macro == 'RelocPtr':
        return 'data'           # always the address of an object of type T
    t = normalize_name(type_text)
    t = re.sub(r'^(?:const |volatile |struct |class )+', '', t)
    if _INLINE_FNPTR.search(type_text) or leaf_name(t) in fnptr_types:
        return 'func'
    if t.replace(' ', '') in _INTEGER_TYPES:
        return 'untyped'
    if t.endswith('*'):
        return 'data'
    return 'untyped'            # an unknown alias: only data placement decides


def _scope_chain(scope) -> List[object]:
    chain = []
    while scope is not None and scope.kind != 'file':
        chain.append(scope)
        scope = scope.parent
    return chain


def scope_prefix(scope) -> Optional[List[str]]:
    """Namespace/class names enclosing *scope*, outermost first; None when a
    scope on the way is anonymous or not a declaration scope."""
    parts = []
    for s in _scope_chain(scope):
        if s.kind == 'class' and not s.name:
            return None
        if s.kind not in ('namespace', 'class', 'linkage'):
            return None
        if s.name:
            parts.append(s.name)
    return list(reversed(parts))


def nearest_function(scope):
    for s in _scope_chain(scope):
        if s.kind in ('function', 'lambda'):
            return s
    return None


def _parse_declarator(code: str, pos: int) -> Tuple[Optional[str], int]:
    """``(name, end)`` of a possibly qualified/templated declarator at *pos*."""
    k = pos
    n = len(code)
    parts = []
    while True:
        while k < n and code[k] in ' \t\r\n':
            k += 1
        m = _IDENT.match(code, k)
        if not m:
            return None, pos
        piece = m.group(0)
        k = m.end()
        j = k
        while j < n and code[j] in ' \t\r\n':
            j += 1
        if j < n and code[j] == '<':
            close = match_close(code, j)
            after = close + 1
            while 0 < after < n and code[after] in ' \t\r\n':
                after += 1
            if close > 0 and code.startswith('::', after):
                piece += code[j:close + 1]
                k = after
                j = after
        parts.append(piece)
        if code.startswith('::', j):
            k = j + 2
            continue
        return normalize_name('::'.join(parts)), k


def _initializer(code: str, pos: int) -> Tuple[Optional[str], int]:
    """Initializer text after a declarator (``(x)``, ``{x}`` or ``= x``)."""
    n = len(code)
    k = pos
    while k < n and code[k] in ' \t\r\n':
        k += 1
    if k < n and code[k] in '({':
        close = match_close(code, k)
        if close < 0:
            return None, k
        return code[k + 1:close], close + 1
    if k < n and code[k] == '=' and not code.startswith('==', k):
        end = code.find(';', k)
        if end < 0:
            return None, k
        return code[k + 1:end], end
    return None, k


def _name_for(scope, declared: str, hint: str) -> Tuple[Optional[str], str, str]:
    """``(name, note, reject_reason)`` of a declaration at *scope*."""
    fn = nearest_function(scope)
    if fn is None:
        prefix = scope_prefix(scope)
        if prefix is None:
            return None, '', 'unrecognized-scope'
        return '::'.join(prefix + [declared]), '', ''
    if fn.kind == 'lambda':
        return None, '', 'in-lambda'
    owner = qualified_name(fn)
    if owner is None:
        return None, '', 'nested-local-scope'
    note = 'local-in:' + owner
    if leaf_name(declared).lower() not in GENERIC_LOCAL_NAMES:
        return declared, note, ''
    if hint == 'func':
        return None, note, 'generic-local-name'
    return owner + '::' + declared, note, ''


def _read_file(path: Path, rel: str, defines: Dict[str, str]) -> _File:
    raw = path.read_text(encoding='utf-8', errors='replace')
    stripped = strip_source(raw)
    pre = preprocess(stripped, defines, raw)
    starts = [0]
    for m in re.finditer('\n', pre.code):
        starts.append(m.end())
    return _File(rel, stripped, pre.code, set(pre.define_lines),
                 parse_scopes(pre.code), starts)


def _address_macros(files: Sequence[_File]
                    ) -> Tuple[Dict[str, Tuple[str, str]], Set[str]]:
    """``(handled, unhandled)`` live function-like macros declaring addresses.

    A macro in ``ADDRESS_MACROS`` is only honoured when the tree's own live
    definition declares the expected ``RelocAddr``/``RelocPtr`` from its
    address parameter; any other macro with such a body is reported, so a
    new idiom is never dropped silently.
    """
    handled: Dict[str, Tuple[str, str]] = {}
    unhandled: Set[str] = set()
    for f in files:
        text = f.stripped
        for m in _MACRO_DEF.finditer(text):
            if text.count('\n', 0, m.start()) not in f.define_lines:
                continue
            body = m.group(3)
            end = m.end()
            while body.rstrip().endswith('\\') and end < len(text):
                nxt = text.find('\n', end + 1)
                nxt = len(text) if nxt < 0 else nxt
                body = body.rstrip()[:-1] + ' ' + text[end + 1:nxt]
                end = nxt
            if not re.search(r'\bReloc(?:Addr|Ptr)\b|\bDEFINE_MEMBER_FN', body):
                continue
            name = m.group(1)
            params = [p.strip() for p in m.group(2).split(',')]
            rule = ADDRESS_MACROS.get(name)
            if rule and len(params) == 2 and re.search(
                    r'\b' + rule[2] + r'\s*<.*>\s*\w+\s*\(\s*' +
                    re.escape(params[1]) + r'\s*\)', body):
                handled[name] = (rule[0], rule[1])
            elif name not in ('DEFINE_MEMBER_FN', 'DEFINE_MEMBER_FN_LONG') and \
                    not name.startswith('DEFINE_MEMBER_FN_'):
                unhandled.add(name)
    return handled, unhandled - set(handled)


def extract(tree: SourceTree) -> Extraction:
    """Every address declaration a release runtime build compiles."""
    out = Extraction(tree)
    defines = release_defines(tree)
    files = []
    for path in source_files(tree):
        rel = path.relative_to(tree.root).as_posix()
        files.append(_read_file(path, rel, defines))
    fnptr_types: Dict[str, bool] = {}
    for f in files:
        for name, no_args in collect_fnptr_types(f.code).items():
            fnptr_types[name] = fnptr_types.get(name, True) and no_args
    macros, unhandled = _address_macros(files)

    def reject(rva, name, hint, reason, where):
        out.rejects.append(Reject(rva, name, hint, reason, where))
        out.stats['reject:' + reason] += 1

    for f in files:
        code = f.code
        # RelocAddr<T> / RelocPtr<T> definitions
        for m in _RELOC.finditer(code):
            lt = m.end() - 1
            gt = match_close(code, lt)
            if gt < 0:
                continue
            declared, after = _parse_declarator(code, gt + 1)
            if not declared:
                continue        # a type use (parameter, cast, template arg)
            init, _end = _initializer(code, after)
            where = f.where(m.start())
            if init is None:
                out.stats['declaration-only'] += 1
                continue
            hint = classify_reloc_type(m.group(1), code[lt + 1:gt], fnptr_types)
            rva, why = literal_address(init)
            scope = innermost(f.root_scope, m.start())
            name, note, reason = _name_for(scope, declared, hint)
            if rva is None:
                reject(None, name or declared, hint, why, where)
                continue
            if name is None:
                reject(rva, declared, hint, reason, where)
                continue
            type_leaf = leaf_name(normalize_name(code[lt + 1:gt]))
            out.decls.append(Decl(rva, name, hint,
                                  'reloc-addr' if m.group(1) == 'RelocAddr'
                                  else 'reloc-ptr', where, note,
                                  hint == 'func' and fnptr_types.get(type_leaf, False)))
        # DEFINE_MEMBER_FN* inside class bodies
        prefixes = [(m.start(), normalize_name(m.group(1)))
                    for m in _MEMBER_FN_PREFIX.finditer(code)]
        for m in _MEMBER_FN.finditer(code):
            open_ = m.end() - 1
            close = match_close(code, open_)
            where = f.where(m.start())
            if close < 0:
                continue
            args = split_args(code[open_ + 1:close])
            variant = m.group(1)
            first = 2 if variant == 'LONG' else 1      # return type index
            if len(args) < first + 2:
                continue
            k = first + 1
            while (k < len(args) and ','.join(args[first:k]).count('<') >
                   ','.join(args[first:k]).count('>')):
                k += 1
            fn_name = normalize_name(args[first - 1])
            rva, why = literal_address(args[k]) if k < len(args) else (None, 'no-address')
            scope = innermost(f.root_scope, m.start())
            if variant == 'LONG':
                cls, why_cls = [normalize_name(args[0])], ''
                prefix = scope_prefix(scope) or []
                if prefix and leaf_name(prefix[-1]) == cls[0]:
                    cls = prefix
            else:
                cls, why_cls = _member_fn_class(scope, m.start(), prefixes)
            if cls is None:
                reject(rva, fn_name, 'func', why_cls, where)
                continue
            name = '::'.join(cls + [fn_name])
            if rva is None:
                reject(None, name, 'func', why, where)
                continue
            out.decls.append(Decl(rva, name, 'func', 'member-fn', where))
        # Address-declaring macros (event sources / dispatchers)
        for macro in sorted(set(macros) | unhandled):
            for m in re.finditer(r'(?<![\w.])' + macro + r'\s*\(', code):
                close = match_close(code, m.end() - 1)
                if close < 0:
                    continue
                where = f.where(m.start())
                args = split_args(code[m.end():close])
                if macro not in macros or len(args) != 2:
                    reject(None, macro, '', 'unhandled-address-macro', where)
                    continue
                pattern, hint = macros[macro]
                name = pattern.format(normalize_name(args[0]))
                rva, why = literal_address(args[1])
                if rva is None:
                    reject(None, name, hint, why, where)
                    continue
                prefix = scope_prefix(innermost(f.root_scope, m.start()))
                if prefix is None:
                    reject(rva, name, hint, 'unrecognized-scope', where)
                    continue
                out.decls.append(Decl(rva, '::'.join(prefix + [name]), hint,
                                      'macro:' + macro, where,
                                      no_args=macro in NO_ARGUMENT_MACROS))
        # RTTI / NiRTTI tables
        for m in _RTTI_ENTRY.finditer(code):
            where = f.where(m.start())
            prefix = scope_prefix(innermost(f.root_scope, m.start()))
            if prefix is None:
                reject(int(m.group(3), 16), m.group(2), 'data',
                       'unrecognized-scope', where)
                continue
            out.decls.append(Decl(int(m.group(3), 16),
                                  '::'.join(prefix + [m.group(2)]), 'data',
                                  'rtti', where))
    out.stats['files'] = len(files)
    out.stats['declarations'] = len(out.decls)
    for d in out.decls:
        out.stats['origin:' + d.origin.split(':')[0]] += 1
    return out


def _member_fn_class(scope, pos: int, prefixes: Sequence[Tuple[int, str]]
                     ) -> Tuple[Optional[List[str]], str]:
    """``(qualified class, reject reason)`` of a ``DEFINE_MEMBER_FN*``.

    The member is declared in -- and called on objects of -- the class body
    it is written in.  ``_MEMBER_FN_BASE_TYPE`` is often inherited from a
    base class's ``MEMBER_FN_PREFIX`` (SKSE's ``BSLightingShaderMaterialEye``
    declares its own ``dtor`` that way), so only a prefix in the SAME body
    that names another class makes the owner unclear.
    """
    if scope.kind != 'class' or not scope.name:
        return None, 'member-fn-outside-class'
    path = scope_prefix(scope)
    if path is None:
        return None, 'unrecognized-scope'
    named = [name for start, name in prefixes
             if scope.open < start < pos and innermost_is(scope, start)]
    if named and leaf_name(named[-1]) != scope.name:
        return None, 'member-fn-prefix-names-other-class:' + named[-1]
    return path, ''


def innermost_is(scope, pos: int) -> bool:
    """True when no child scope of *scope* contains *pos*."""
    return not any(c.open < pos < c.close for c in scope.children)


# ---------------------------------------------------------------------------
# The executable
# ---------------------------------------------------------------------------

@dataclass
class Layout:
    path: str                       # the exe the table is bound to
    layout_path: str                # where sections/.pdata were read
    sha256: str
    version: Tuple[int, ...]
    file_name: str
    manifest: Dict
    starts: Set[int]                # non-chained .pdata begins
    range_begins: List[int]         # every .pdata record, sorted
    range_ends: List[int]
    _image: Optional[SectionImage] = None

    def image(self) -> SectionImage:
        """File-backed bytes of the non-executable sections (RTTI checks)."""
        if self._image is None:
            sections = []
            with open(self.layout_path, 'rb') as handle:
                for s in self.manifest['sections']:
                    if s['executable'] or not s['raw_size']:
                        continue
                    handle.seek(int(s['raw_offset']))
                    sections.append((int(s['rva']), handle.read(
                        min(int(s['raw_size']),
                            int(s['virtual_size']) or int(s['raw_size'])))))
            self._image = SectionImage(int(self.manifest['image_base']),
                                       int(self.manifest['image_size']),
                                       sections)
        return self._image


def runtime_function_ranges(path: str, manifest: Dict) -> List[Tuple[int, int]]:
    """``(begin, end)`` of every ``.pdata`` record, chained fragments too."""
    exception = next((e for e in manifest.get('data_directories', [])
                      if e.get('name') == 'exception'), None)
    if not exception or not int(exception.get('rva', 0)):
        return []
    size = int(exception['size'])
    with open(path, 'rb') as handle:
        handle.seek(rva_to_offset(manifest, int(exception['rva']), size))
        blob = handle.read(size - size % 12)
    return sorted((b, e) for b, e, _u in struct.iter_unpack('<III', blob)
                  if b or e)


def load_layout(exe: str) -> Layout:
    """Identity and code layout of *exe*.  A SteamStub-packed exe is checked
    through its Steamless ``<exe>.unpacked.exe`` when a fresh lineage sidecar
    proves the copy was made from exactly this file; the table stays bound to
    *exe* itself (the hash the Ghidra program was imported with)."""
    exe = str(Path(exe).resolve())
    manifest = inspect_pe(exe)
    if int(manifest['machine']) != 0x8664:
        raise XSEError('{}: not an AMD64 executable'.format(exe))
    layout_path = exe
    unpacked = exe + '.unpacked.exe'
    if os.path.isfile(unpacked):
        if load_fresh_lineage(exe, unpacked) is None:
            raise XSEError('{}: stale or unbound Steamless copy beside it'.format(exe))
        layout_path = unpacked
    layout_manifest = manifest if layout_path == exe else inspect_pe(layout_path)
    starts = validated_runtime_function_starts(layout_path)
    ranges = runtime_function_ranges(layout_path, layout_manifest)
    return Layout(exe, layout_path, manifest['sha256'].lower(),
                  tuple(manifest.get('file_version') or ()),
                  manifest['file_name'], layout_manifest, starts,
                  [b for b, _e in ranges], [e for _b, e in ranges])


def containing_range(layout: Layout, rva: int) -> Optional[int]:
    """Begin of a ``.pdata`` record that holds *rva* past its first byte."""
    k = bisect.bisect_right(layout.range_begins, rva) - 1
    while k >= 0:
        begin, end = layout.range_begins[k], layout.range_ends[k]
        if begin < rva < end:
            return begin
        if end <= rva and k and layout.range_ends[k - 1] <= begin:
            return None
        k -= 1
    return None


# ---------------------------------------------------------------------------
# Verification and table assembly
# ---------------------------------------------------------------------------

@dataclass
class Row:
    rva: int
    name: str
    kind: str               # func | label
    evidence: str


@dataclass
class Table:
    tree: SourceTree
    layout: Optional[Layout]
    rows: List[Row]
    rejects: List[Reject]
    stats: Counter

    @property
    def verified(self) -> bool:
        return self.layout is not None

    @property
    def directory(self) -> str:
        if self.layout is not None:
            return self.layout.sha256[:12]
        return 'unverified-{}-{}'.format(self.tree.extender.game,
                                          self.tree.version_text)

    @property
    def exe_sha256(self) -> str:
        if self.layout is not None:
            return self.layout.sha256
        return 'unverified-' + self.tree.version_text


def place(decl: Decl, layout: Optional[Layout]) -> Tuple[Optional[str], str, str]:
    """``(kind, note, reject_reason)`` of one declaration in the executable."""
    if layout is None:
        if decl.hint == 'func':
            return 'func', '', ''
        if decl.hint == 'data':
            return 'label', '', ''
        return None, '', 'untyped-unverified'
    if not 0 < decl.rva < int(layout.manifest['image_size']):
        return None, '', 'outside-image'
    section = section_for_rva(layout.manifest, decl.rva)
    if section is None:
        return None, '', 'outside-sections'
    executable = bool(section['executable'])
    if decl.hint == 'func':
        if not executable:
            return None, '', 'func-in-data-section:' + section['name']
        if decl.rva in layout.starts:
            return 'func', '', ''
        begin = containing_range(layout, decl.rva)
        if begin is not None:
            return None, '', 'inside-function:0x%08X' % begin
        idx = bisect.bisect_left(layout.range_begins, decl.rva)
        if idx < len(layout.range_begins) and layout.range_begins[idx] == decl.rva:
            return None, '', 'chained-fragment'
        return 'label', 'no-pdata-entry', ''
    if executable:
        return None, '', ('untyped-code-address' if decl.hint == 'untyped'
                          else 'data-in-executable-section')
    return 'label', '', ''


_VTABLE_NAME = re.compile(r'(?:s_)?([A-Za-z_]\w*?)_?V[Tt](?:able|bl)')
# ``lea``/``mov r64, [rip+disp32]`` and ``mov [rip+disp32], r64``.
_RIP_REF = re.compile(rb'[\x48\x4c][\x8d\x8b\x89][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]')


def code_references(layout: Layout, targets: Set[int]) -> Counter:
    """RIP-relative ``lea``/``mov`` r64 references to *targets* in code.

    A NiRTTI object is zero in the image, but every class's ``GetRTTI`` and
    ``IsKindOf`` site loads its address with ``lea r64, [rip+X]``: an entry
    nothing references is a stale address.  Unreadable (encrypted) code
    finds no reference, so the check fails closed.
    """
    hits: Counter = Counter()
    if not targets:
        return hits
    with open(layout.layout_path, 'rb') as handle:
        for s in layout.manifest['sections']:
            if not s['executable'] or not s['raw_size']:
                continue
            handle.seek(int(s['raw_offset']))
            code = handle.read(min(int(s['raw_size']),
                                   int(s['virtual_size']) or int(s['raw_size'])))
            base = int(s['rva']) + 7
            for m in _RIP_REF.finditer(code, 0, max(0, len(code) - 6)):
                p = m.start()
                target = base + p + struct.unpack_from('<i', code, p + 3)[0]
                if target in targets:
                    hits[target] += 1
    return hits


def vtable_class(name: str) -> Optional[str]:
    """``s_ExtraHealthVtbl`` / ``BowDrawnHandler_Vtable`` -> the class part."""
    m = _VTABLE_NAME.fullmatch(leaf_name(name))
    return m.group(1) if m else None


_ARGUMENT_REGISTERS = (
    ('rcx', frozenset(('rcx', 'ecx', 'cx', 'cl', 'ch'))),
    ('rdx', frozenset(('rdx', 'edx', 'dx', 'dl', 'dh'))),
    ('r8', frozenset(('r8', 'r8d', 'r8w', 'r8b'))),
    ('r9', frozenset(('r9', 'r9d', 'r9w', 'r9b'))),
)
_ZEROING = frozenset(('xor', 'sub', 'pxor', 'xorps', 'xorpd'))
_DISASSEMBLER = None


def reads_argument_register(code: bytes, rva: int, limit: int = 48) -> Optional[str]:
    """First integer argument register the entry path reads before writing.

    Decodes straight-line from the entry (conditional branches fall through)
    until ``call``/``ret``/``jmp`` -- after a call the argument registers are
    clobbered anyway.  ``''`` when no argument register is read, ``None``
    when nothing decodes.  ``xor ecx, ecx`` style zeroing is a pure write.
    """
    global _DISASSEMBLER
    if _DISASSEMBLER is None:
        import capstone
        _DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        _DISASSEMBLER.detail = True
    written: Set[str] = set()
    count = 0
    for ins in _DISASSEMBLER.disasm(code, rva):
        count += 1
        reads, writes = ins.regs_access()
        read_names = {ins.reg_name(r) for r in reads}
        write_names = {ins.reg_name(r) for r in writes}
        ops = ins.op_str.replace(' ', '').split(',')
        if ins.mnemonic in _ZEROING and len(ops) == 2 and ops[0] == ops[1]:
            read_names = set()
        for reg, aliases in _ARGUMENT_REGISTERS:
            if reg not in written and read_names & aliases:
                return reg
        for reg, aliases in _ARGUMENT_REGISTERS:
            if write_names & aliases:
                written.add(reg)
        if ins.mnemonic in ('call', 'ret', 'jmp', 'int3') or count >= limit:
            return ''
    return '' if count else None


def confirm_signatures(placed: List[Tuple[Decl, str, str]], layout: Layout,
                       stats: Counter) -> Tuple[List[Tuple[Decl, str, str]], List[Reject]]:
    """A function declared as taking nothing (an event-source getter, a
    ``RelocAddr`` of a ``R (*)()`` typedef) must not read an argument
    register on entry: SFSE 0.2.19 declares ``GetEventSource<
    ControlsRemappedEvent>`` at a function that stores ``rcx`` -- the
    event's ``Dispatch(event)``, not its getter."""
    kept: List[Tuple[Decl, str, str]] = []
    rejects: List[Reject] = []
    with open(layout.layout_path, 'rb') as handle:
        for d, kind, note in placed:
            if not (d.no_args and kind == 'func'):
                kept.append((d, kind, note))
                continue
            handle.seek(rva_to_offset(layout.manifest, d.rva, 1))
            reg = reads_argument_register(handle.read(192), d.rva)
            if reg:
                stats['signature:reads-argument'] += 1
                stats['reject:signature-mismatch'] += 1
                rejects.append(Reject(d.rva, d.name, d.hint,
                                      'signature-mismatch:declared without '
                                      'arguments, reads ' + reg, d.location))
                continue
            stats['signature:' + ('no-argument-read' if reg == '' else 'undecodable')] += 1
            if reg is None:
                rejects.append(Reject(d.rva, d.name, d.hint, 'undecodable-entry',
                                      d.location))
                stats['reject:undecodable-entry'] += 1
                continue
            kept.append((d, kind, ';'.join(n for n in (note, 'takes-no-arguments') if n)))
    return kept, rejects


def confirm_rtti(placed: List[Tuple[Decl, str, str]], layout: Layout,
                 stats: Counter) -> Tuple[List[Tuple[Decl, str, str]], List[Reject]]:
    """Check RTTI/NiRTTI/vtable labels against the executable's own RTTI.

    ``RTTI_X`` must be the TypeDescriptor whose decorated name spells X; a
    mismatch or a missing descriptor drops the row.  ``NiRTTI_X`` is zero in
    the image until a dynamic initializer runs, so it must instead be loaded
    by code (``code_references``; F4SE 0.7.3 lists four NiRTTI objects of
    1.10.984 0x1000 too low, which nothing references).  A vtable label must
    start an RTTI vtable (``vtable[-1]`` -> COL); its class part is the
    extender's own class name, so a COL naming a differently spelled class
    is kept with that class as a note.
    """
    image = layout.image()
    rtti = [(k, d) for k, (d, kind, _n) in enumerate(placed)
            if kind == 'label' and leaf_name(d.name).startswith('RTTI_')]
    nirtti = [(k, d) for k, (d, kind, _n) in enumerate(placed)
              if kind == 'label' and leaf_name(d.name).startswith('NiRTTI_')]
    notes: Dict[int, str] = {}
    drop: Dict[int, str] = {}
    referenced = code_references(layout, {d.rva for _k, d in nirtti})
    for group, check, prefix in ((rtti, check_rtti_labels, 'RTTI_'),
                                 (nirtti, check_nirtti_labels, 'NiRTTI_')):
        if not group:
            continue
        result = check([(leaf_name(d.name), d.rva, leaf_name(d.name)[len(prefix):])
                        for _k, d in group], image)
        tag = prefix.rstrip('_').lower()
        for (k, d), verdict in zip(group, result.verdicts):
            outcome = verdict.verdict
            if outcome == MATCH:
                notes[k] = tag + '-confirmed'
            elif outcome in (MISMATCH, NO_COL):
                drop[k] = '{}-{}:{}'.format(tag, outcome,
                                            verdict.decorated or verdict.reason)
            elif tag == 'nirtti':
                if referenced[d.rva]:
                    outcome = 'code-referenced'
                    notes[k] = 'nirtti-code-referenced'
                else:
                    outcome = 'unreferenced'
                    drop[k] = 'nirtti-unreferenced:no lea/mov loads it'
            else:
                notes[k] = tag + '-unverifiable'
            stats['{}:{}'.format(tag, outcome)] += 1
    for k, (d, kind, _n) in enumerate(placed):
        cls = (vtable_class(d.name) if kind == 'label' and not
               leaf_name(d.name).startswith(('RTTI_', 'NiRTTI_')) else None)
        if not cls:
            continue
        try:
            col = read_vtable_col(image, d.rva)
        except ColError as exc:
            drop[k] = 'not-an-rtti-vtable:' + str(exc)
            stats['vtable:no_col'] += 1
            continue
        verdict, _reason = compare_label(cls, col.decorated_name)
        stats['vtable:' + verdict] += 1
        notes[k] = ('vtable-confirmed' if verdict == MATCH
                    else 'vtable-col-class:' + col.decorated_name)
    kept: List[Tuple[Decl, str, str]] = []
    rejects: List[Reject] = []
    for k, (d, kind, note) in enumerate(placed):
        if k in drop:
            rejects.append(Reject(d.rva, d.name, d.hint, drop[k], d.location))
            stats['reject:' + drop[k].split(':')[0]] += 1
            continue
        if k in notes:
            note = ';'.join(n for n in (note, notes[k]) if n)
        kept.append((d, kind, note))
    return kept, rejects


def build_table(extraction: Extraction, layout: Optional[Layout]) -> Table:
    tree = extraction.tree
    stats = Counter()
    rejects = list(extraction.rejects)
    ext = tree.extender.name
    placed: List[Tuple[Decl, str, str]] = []
    for decl in extraction.decls:
        kind, note, reason = place(decl, layout)
        if kind is None:
            rejects.append(Reject(decl.rva, decl.name, decl.hint, reason,
                                  decl.location))
            stats['reject:' + reason.split(':')[0]] += 1
            continue
        if note:
            stats['demoted:' + note] += 1
        placed.append((decl, kind, note))
    if layout is not None:
        placed, refused = confirm_rtti(placed, layout, stats)
        rejects.extend(refused)
        placed, refused = confirm_signatures(placed, layout, stats)
        rejects.extend(refused)

    by_rva: Dict[int, Dict[str, List]] = defaultdict(lambda: defaultdict(list))
    rvas_of: Dict[Tuple[str, str], Set[int]] = defaultdict(set)
    for decl, kind, note in placed:
        by_rva[decl.rva][kind].append((decl, note))
        rvas_of[(kind, decl.name)].add(decl.rva)

    rows: List[Row] = []
    for rva in sorted(by_rva):
        kinds = by_rva[rva]
        funcs = kinds.get('func', [])
        func_names = sorted({d.name for d, _n in funcs})
        fullest = max(func_names, key=len) if func_names else ''
        if len(func_names) > 1 and all(
                n == fullest or fullest.endswith('::' + n) for n in func_names):
            # ``SetCameraState`` (a hook typedef) and
            # ``TESCamera::SetCameraState`` name one function: keep the
            # qualified spelling, the bare one adds nothing.
            stats['merged-unqualified-alias'] += len(func_names) - 1
            funcs = [(d, n) for d, n in funcs if d.name == fullest]
            func_names = [fullest]
        if len(func_names) > 1:
            for decl, _note in funcs:
                rejects.append(Reject(rva, decl.name, 'func',
                                      'conflicting-func-names:' +
                                      '|'.join(func_names), decl.location))
            stats['reject:conflicting-func-names'] += len(funcs)
            funcs = []
        emitted: Set[Tuple[str, str]] = set()
        for kind, entries in (('func', funcs), ('label', kinds.get('label', []))):
            for decl, note in entries:
                if (kind, decl.name) in emitted:
                    stats['duplicate-declaration'] += 1
                    continue
                if len(rvas_of[(kind, decl.name)]) > 1:
                    rejects.append(Reject(rva, decl.name, decl.hint,
                                          'name-at-several-rvas:' + ','.join(
                                              '0x%08X' % r for r in sorted(
                                                  rvas_of[(kind, decl.name)])),
                                          decl.location))
                    stats['reject:name-at-several-rvas'] += 1
                    continue
                if kind == 'label' and funcs:
                    rejects.append(Reject(rva, decl.name, decl.hint,
                                          'label-on-function-address',
                                          decl.location))
                    stats['reject:label-on-function-address'] += 1
                    continue
                emitted.add((kind, decl.name))
                evidence = '{} {}'.format(ext, decl.location)
                notes = [n for n in (note, decl.note) if n]
                if notes:
                    evidence += ';' + ';'.join(notes)
                rows.append(Row(rva, decl.name, kind, evidence))
    for row in rows:
        stats['rows:' + row.kind] += 1
    return Table(tree, layout, rows, rejects, stats)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.tmp')
    with open(temp, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)
    os.replace(temp, path)


def render_table(table: Table) -> str:
    tree = table.tree
    buf = io.StringIO()
    buf.write(MAGIC + '\n')
    buf.write('# exe_sha256={}\n'.format(table.exe_sha256))
    buf.write('# source={}\n'.format(SOURCE_TAG))
    buf.write('# generator={} {} {} {}\n'.format(
        GENERATOR, tree.extender.name, tree.describe or 'unknown',
        tree.commit or 'unknown'))
    buf.write('# runtime={}\n'.format(tree.version_text))
    buf.write('# address_coordinate=RVA\n')
    if table.layout is not None:
        buf.write('# exe_file_version={}\n'.format(
            '.'.join(str(p) for p in table.layout.version)))
    writer = csv.writer(buf, lineterminator='\n')
    writer.writerow(('rva', 'name', 'kind', 'evidence'))
    for row in table.rows:
        writer.writerow(('0x%08X' % row.rva, row.name, row.kind, row.evidence))
    return buf.getvalue()


def render_rejects(table: Table) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator='\n')
    writer.writerow(('rva', 'name', 'hint', 'reason', 'location'))
    for r in sorted(table.rejects, key=lambda r: (r.rva or 0, r.name, r.location)):
        writer.writerow(('' if r.rva is None else '0x%08X' % r.rva, r.name,
                         r.hint, r.reason, r.location))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Pairing checkouts with executables
# ---------------------------------------------------------------------------

def pair_layout(tree: SourceTree, layouts: Sequence[Layout]) -> Optional[Layout]:
    """The staged exe of exactly this runtime, or None.

    Only the game the extender targets is considered, and the PE file
    version must equal the runtime (``a.b.c.0``).  Two different files with
    that version, or a non-Steam runtime type, are refused outright.
    """
    want = tuple(tree.runtime) + (0,)
    matches = {l.sha256: l for l in layouts
               if l.file_name.lower() == tree.extender.exe_name.lower()
               and tuple(l.version) == want}
    if not matches:
        return None
    if tree.runtime_type:
        raise XSEError('{} targets runtime type {} of {}; refusing to bind it '
                       'to a Steam exe'.format(tree.root, tree.runtime_type,
                                               tree.version_text))
    if len(matches) > 1:
        raise XSEError('{}: several executables have version {}: {}'.format(
            tree.root, tree.version_text,
            ', '.join(sorted(l.path for l in matches.values()))))
    return next(iter(matches.values()))


# ---------------------------------------------------------------------------
# Precision audit against the generated CommonLib importers
# ---------------------------------------------------------------------------

_PLACEHOLDER_LEAF = re.compile(
    r'^(?:Func\d+(?:_v\d+)?|Unk_?[0-9A-Fa-f]+|FUN_[0-9A-Fa-f]+|sub_[0-9A-Fa-f]+)$')


@dataclass
class ImporterNames:
    path: str
    version_key: str
    funcs: Dict[int, Set[str]]
    labels: Dict[int, Set[str]]
    rvas_of: Dict[str, Set[int]]


def _assignment(line: str):
    value = ast.parse(line).body[0].value
    if isinstance(value, ast.Call):
        args = value.args
        if (isinstance(value.func, ast.Attribute) and value.func.attr == 'loads'
                and len(args) == 1 and isinstance(args[0], ast.Constant)):
            return json.loads(args[0].value)
        raise ValueError('unsupported generated assignment: ' + line[:80])
    return ast.literal_eval(value)


def importer_target(path: Path) -> Optional[Tuple[Set[str], Set[Tuple[int, ...]], str]]:
    """``(exe file names, file versions, version key)`` an importer targets,
    read from its header lines without executing it.  A Steamless copy's
    ``<exe>.unpacked.exe`` counts as ``<exe>``."""
    version = keys = None
    names: Set[str] = set()
    versions: Set[Tuple[int, ...]] = set()
    with open(path, encoding='utf-8') as handle:
        for line in handle:
            if line.startswith('VERSION = '):
                version = ast.literal_eval(line.split('=', 1)[1].strip())
            elif line.startswith('VERSION_KEYS = '):
                keys = ast.literal_eval(line.split('=', 1)[1].strip())
            elif line.startswith('TARGET_MANIFESTS = '):
                names = {re.sub(r'\.unpacked\.exe$', '', n, flags=re.I).lower()
                         for n in re.findall(r'"file_name":\s*"([^"]+)"', line)}
                versions = {tuple(int(p) for p in v.split(','))
                            for v in re.findall(r'"file_version":\s*\[([0-9, ]+)\]',
                                                line)}
            elif line.startswith(('VTABLES = ', 'SYMBOLS = ')):
                break
    if version and keys is None:
        # Importers generated before VERSION_KEYS was emitted use the
        # generator's own (single, shared) map.
        try:
            from ghidra_import_gen import VERSION_KEYS as keys
        except ImportError:
            keys = None
    if not (version and keys and names and versions and version in keys):
        return None
    return names, versions, keys[version][0]


def load_importer_names(path: Path, key: str) -> ImporterNames:
    funcs: Dict[int, Set[str]] = defaultdict(set)
    labels: Dict[int, Set[str]] = defaultdict(set)
    rvas_of: Dict[str, Set[int]] = defaultdict(set)
    with open(path, encoding='utf-8') as handle:
        for line in handle:
            if not line.startswith(('SYMBOLS = ', 'FALLBACK_SYMBOLS = ')):
                continue
            for entry in _assignment(line):
                rva = entry.get(key)
                if not isinstance(rva, int) or key in (entry.get('rejected_offsets') or {}):
                    continue
                name = strip_re(entry.get('n') or '')
                if not name:
                    continue
                (funcs if entry.get('t') == 'func' else labels)[rva].add(name)
                rvas_of[name].add(rva)
    return ImporterNames(str(path), key, dict(funcs), dict(labels), dict(rvas_of))


def strip_re(name: str) -> str:
    """Importer name without ``RE::`` and without a trailing demangled
    parameter list (``BSReadWriteLock::UnlockRead(void)``)."""
    name = name[4:] if name.startswith('RE::') else name
    if name.endswith(')') and '(' in name:
        depth = 0
        for k in range(len(name) - 1, -1, -1):
            depth += {')': 1, '(': -1}.get(name[k], 0)
            if depth == 0:
                if k and not name[:k].endswith('operator'):
                    name = name[:k]
                break
    return name


def _split_top(name: str) -> List[str]:
    parts, depth, cur, k = [], 0, '', 0
    while k < len(name):
        ch = name[k]
        if ch == '<':
            depth += 1
        elif ch == '>':
            depth -= 1
        if depth == 0 and name.startswith('::', k):
            parts.append(cur)
            cur = ''
            k += 2
            continue
        cur += ch
        k += 1
    parts.append(cur)
    return parts


def convention_forms(name: str) -> Set[str]:
    """Other spellings of one fact: ``Class::ctor`` = ``Class::Class``,
    ``s_FooVtbl``/``Foo_Vtable`` = ``VTABLE_Foo``, ``Get<E>`` = ``E::Get``,
    ``Class_Method`` = ``Class::Method``."""
    forms = set()
    parts = _split_top(name)
    leaf = parts[-1]
    if len(parts) > 1:
        cls = leaf_name(parts[-2])
        head = parts[:-1]
        if re.fullmatch(r'(?:Impl_)?ctor(?:_\w+)?|Construct', leaf):
            forms.update('::'.join(head + [n]) for n in (cls, 'Ctor', 'ctor'))
        if re.fullmatch(r'(?:Impl_)?dtor(?:_\w+)?|Destroy|Destructor', leaf):
            forms.update('::'.join(head + [n]) for n in ('~' + cls, 'Dtor', 'dtor'))
    m = (re.fullmatch(r's_(\w+?)_?V[Tt]bl', name) or
         re.fullmatch(r'(\w+?)_?V[Tt]able', name) or
         re.fullmatch(r'(\w+?)_?V[Tt]bl', name))
    if m:
        forms.add('VTABLE_' + m.group(1))
    m = re.fullmatch(r'(\w+)<(.+)>', leaf)
    if m and len(parts) == 1:
        forms.add('{}::{}'.format(m.group(2), m.group(1)))
    if len(parts) == 1 and '_' in name.strip('_') and not name.startswith(('g_', 's_', 'k')):
        for k, ch in enumerate(name):
            if ch == '_' and 0 < k < len(name) - 1:
                forms.add(name[:k] + '::' + name[k + 1:])
    if name.startswith('g_') and len(parts) == 1:
        forms.add(name[2:])
    if len(parts) > 2 and parts[-2] == 'GetSingleton' and leaf == 'singleton':
        forms.add('::'.join(parts[:-2] + ['Singleton']))
    forms.discard(name)
    return forms


AUDIT_ORDER = ('same', 'same-leaf', 'convention', 'importer-placeholder',
               'differs', 'name-elsewhere', 'importer-none')


def audit_row(row: Row, names: ImporterNames) -> Tuple[str, Set[str]]:
    """``(category, importer names at the RVA)`` for one table row."""
    at = set(names.funcs.get(row.rva, ())) | set(names.labels.get(row.rva, ()))
    if row.name in at:
        return 'same', at
    forms = convention_forms(row.name)
    if at & forms:
        return 'convention', at
    leaf = leaf_name(row.name).lower()
    if any(leaf_name(n).lower() == leaf for n in at):
        return 'same-leaf', at
    if at:
        if all(_PLACEHOLDER_LEAF.match(leaf_name(n)) for n in at):
            return 'importer-placeholder', at
        return 'differs', at
    # Only the exact name counts: a convention form (``GFxLoader::ctor`` ->
    # ``GFxLoader::GFxLoader``) may legitimately name another class's ctor.
    elsewhere = names.rvas_of.get(row.name, set())
    if elsewhere:
        return 'name-elsewhere', {'@0x%08X' % r for r in sorted(elsewhere)}
    return 'importer-none', at


def run_audit(table: Table, importers: Sequence[Path]) -> Optional[Tuple[str, Counter, List]]:
    want_name = table.tree.extender.exe_name.lower()
    want_version = tuple(table.tree.runtime) + (0,)
    for path in importers:
        target = importer_target(path)
        if not target or want_name not in target[0] or want_version not in target[1]:
            continue
        names = load_importer_names(path, target[2])
        counts = Counter()
        details = []
        for row in table.rows:
            category, at = audit_row(row, names)
            counts[(row.kind, category)] += 1
            details.append((row, category, sorted(at)))
        return path.name, counts, details
    return None


def render_audit(details: List) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator='\n')
    writer.writerow(('rva', 'xse_name', 'kind', 'category', 'importer_names',
                     'evidence'))
    for row, category, at in details:
        writer.writerow(('0x%08X' % row.rva, row.name, row.kind, category,
                         ' | '.join(at), row.evidence))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _print_table_summary(table: Table, out_path: Path) -> None:
    tree = table.tree
    head = '{} {} ({}) -> {}'.format(
        tree.extender.name, tree.version_text, tree.describe or tree.commit[:12],
        out_path)
    print(head)
    if table.layout is not None:
        print('  verified against {} (sha256 {}, file version {}){}'.format(
            table.layout.path, table.layout.sha256[:12],
            '.'.join(str(p) for p in table.layout.version),
            '' if table.layout.layout_path == table.layout.path
            else ' via ' + os.path.basename(table.layout.layout_path)))
    else:
        print('  UNVERIFIED: no staged {} {}'.format(tree.extender.exe_name,
                                                    tree.version_text))
    for key in sorted(table.stats):
        print('    {:<45} {}'.format(key, table.stats[key]))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__.split('\n\n')[0],
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('sources', nargs='+', type=Path,
                    help='skse64/f4se/sfse checkouts (one runtime each)')
    ap.add_argument('--exe', action='append', default=[], metavar='PATH',
                    help='staged game executable; paired with the checkout '
                         'whose runtime equals its PE file version')
    ap.add_argument('--out-dir', type=Path, default=NAME_TABLE_DIR)
    ap.add_argument('--evidence-dir', type=Path, default=EVIDENCE_DIR)
    ap.add_argument('--audit', action='store_true',
                    help='compare with the names the generated importers place')
    ap.add_argument('--importer-dir', type=Path, default=IMPORTER_DIR)
    ap.add_argument('--dry-run', action='store_true', help='write nothing')
    args = ap.parse_args(argv)

    trees = [identify_tree(root) for root in args.sources]
    seen = {}
    for tree in trees:
        key = (tree.extender.name, tree.runtime, tree.runtime_type)
        if key in seen:
            ap.error('{} and {} are both {} {}'.format(
                seen[key], tree.root, tree.extender.name, tree.version_text))
        seen[key] = tree.root

    layouts = []
    for exe in args.exe:
        layout = load_layout(exe)
        layouts.append(layout)
        print('exe {}: {} {} sha256 {}{}'.format(
            exe, layout.file_name, '.'.join(str(p) for p in layout.version),
            layout.sha256[:12], '' if layout.layout_path == layout.path
            else ' (layout from ' + os.path.basename(layout.layout_path) + ')'))
    paired: Set[str] = set()
    importers = sorted(args.importer_dir.glob('CommonLibImport_*.py')) \
        if args.audit else []

    for tree in trees:
        layout = pair_layout(tree, layouts)
        if layout is not None:
            paired.add(layout.sha256)
        extraction = extract(tree)
        table = build_table(extraction, layout)
        for key, value in extraction.stats.items():
            if not key.startswith('reject:'):
                table.stats['source:' + key] = value
            else:
                table.stats[key] += value
        out_path = args.out_dir / table.directory / 'xse.csv'
        stem = table.directory
        if not args.dry_run:
            _atomic_write(out_path, render_table(table))
            _atomic_write(args.evidence_dir / (stem + '.rejects.csv'),
                          render_rejects(table))
        _print_table_summary(table, out_path)
        if args.audit:
            result = run_audit(table, importers)
            if result is None:
                print('  audit: no generated importer targets {} {}'.format(
                    tree.extender.exe_name, tree.version_text))
                continue
            importer, counts, details = result
            print('  audit vs {}:'.format(importer))
            for kind in ('func', 'label'):
                parts = ['{} {}'.format(cat, counts[(kind, cat)])
                         for cat in AUDIT_ORDER if counts[(kind, cat)]]
                if parts:
                    print('    {:<6} {}'.format(kind, ', '.join(parts)))
            for cat in ('differs', 'name-elsewhere'):
                examples = [d for d in details if d[1] == cat][:6]
                for row, _c, at in examples:
                    print('    {} 0x{:08X} {} <> {}'.format(
                        cat, row.rva, row.name, ' | '.join(at[:3])))
            if not args.dry_run:
                _atomic_write(args.evidence_dir / (stem + '.audit.csv'),
                              render_audit(details))
    for layout in layouts:
        if layout.sha256 not in paired:
            print('exe {} ({}) matched no checkout'.format(
                layout.path, '.'.join(str(p) for p in layout.version)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
