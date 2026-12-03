#!/usr/bin/env python3
"""Name FalloutNV.exe functions after the plugin methods that wrap them.

xNVSE and JIP LN NVSE reach engine code through typed call wrappers::

    bool TESForm::IsCreated() const {return ThisCall<bool>(0x440F70, this);}
    void Actor::EquipItem(...) {ThisStdCall(s_Actor_EquipItem, this, ...);}

A method whose whole body is one such call forwards to exactly one engine
function, so its qualified name names the function at that address.  The
scanner is deliberately strict -- a wrong name on a real entry is worse
than no name:

  * only code a release RUNTIME build compiles is read: ``#if EDITOR`` and
    ``_DEBUG`` branches carry GECK or debug-only addresses;
  * the address is a literal, or a constant/macro with exactly one live
    value, inside FalloutNV 1.4.0.525's .text;
  * the body is a single ``[return] [casts] Wrapper(...);`` statement;
  * ``ThisCall``/``ThisStdCall`` must pass ``this`` itself -- otherwise the
    callee is a method of some other object;
  * functions nested in functions (lambdas, local classes), macro-like
    names, operators, hooks and command handlers never name the callee;
  * an address claimed under two different names is refused outright.

``New<T, ctor>``, ``Delete<T, dtor>`` and ``MakeUnique<T, ctor, dtor>``
template arguments are typed calls as well and name ``T::T`` / ``T::~T``.
Typed function-pointer constants (``const _Foo Foo = (_Foo)0x401000;``
with ``_Foo`` a function-pointer typedef, or ``R (*Foo)(..) = (R (*)(..))
0x401000;``) declare an entry and name it after the constant.

Every live wrapper call target is a function entry, so targets that get no
safe name are written with an empty name field: anchor generation uses
them, naming does not.

Output (``refs/fnv_wrapper_targets.txt``, absolute VAs)::

    0xVA|Qualified::Name|<source>/<relative_path>:<line>
    0xVA||<source>/<relative_path>:<line>

Run:
    python extract_wrapper_targets.py extern/xNVSE JIP-LN-NVSE=<clone> [--out F]
"""
from __future__ import annotations

import argparse
import bisect
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REFS_DIR = SCRIPT_DIR / 'refs'

FNV_IMAGE_BASE = 0x00400000
# FalloutNV.exe 1.4.0.525 .text (VA, end exclusive).  A wrapper target
# outside it is data, another module or a typo -- never a function entry.
FNV_TEXT_START = 0x00401000
FNV_TEXT_END = 0x00FDE58B

EVIDENCE = ('runtime-preprocessed;literal-or-unique-constant;text-section;'
            'single-statement-body;this-first-for-thiscall;'
            'typed-fnptr-constants;unique-name-per-address')

# Release runtime configuration of both projects (nvse.vcxproj 'Release',
# jip_nvse.vcxproj 'Release').  Everything else is undefined, i.e. 0.
RUNTIME_DEFINES = {
    'RUNTIME': '1', 'RUNTIME_VERSION': '0x040020D0', 'NVSE_CORE': '1',
    'NVSE_EXPORTS': '1', 'NDEBUG': '1', 'WIN32': '1', '_WIN32': '1',
    '_WINDOWS': '1', '_USRDLL': '1', 'WIN32_LEAN_AND_MEAN': '1',
    '_HAS_EXCEPTIONS': '0', 'JIP_DEBUG': '0', '_MSC_VER': '1929',
    '_M_IX86': '600', '__cplusplus': '199711',
}

# Loader executables, samples and tests do not run inside FalloutNV.exe.
DEFAULT_EXCLUDES = ('nvse_loader', 'steam_loader', 'loader_common',
                    'nvse_plugin_example', 'unit_tests', '.git', '.github')

SOURCE_SUFFIXES = ('.h', '.hpp', '.hxx', '.inl', '.inc', '.c', '.cc',
                   '.cpp', '.cxx')

WRAPPERS = ('ThisCall', 'ThisStdCall', 'StdCall', 'CdeclCall')
THIS_WRAPPERS = frozenset(('ThisCall', 'ThisStdCall'))

_IDENT = frozenset('abcdefghijklmnopqrstuvwxyz'
                   'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_')


# ---------------------------------------------------------------------------
# Lexical clean-up
# ---------------------------------------------------------------------------

_RAW_PREFIX = re.compile(r'(?:^|[^\w])(?:u8|u|U|L)?R$')
_RAW_OPEN = re.compile(r'"([^()\\\s]{0,16})\(')


def strip_source(text: str, keep_asm: bool = False) -> str:
    """Blank comments, literal contents and inline-asm bodies.

    Every offset and newline is preserved so positions still map to source
    lines.  ``__asm`` bodies are blanked because ``;`` starts an asm comment
    and stray quotes there would otherwise swallow real code.  *keep_asm*
    keeps asm instructions (only their ``;``/``//`` comments are blanked)
    for callers that ask whether an address is live code, not for parsing.
    """
    out = list(text)
    n = len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != '\n':
                out[k] = ' '

    def blank_asm(a: int, b: int) -> None:
        if not keep_asm:
            blank(a, b)
            return
        k = a
        while k < b:
            if text[k] == ';' or text.startswith('//', k):
                eol = text.find('\n', k)
                eol = b if eol < 0 or eol > b else eol
                blank(k, eol)
                k = eol
            k += 1

    i = 0
    while i < n:
        c = text[i]
        if c == '/' and i + 1 < n and text[i + 1] in '/*':
            if text[i + 1] == '/':
                j = text.find('\n', i)
                j = n if j < 0 else j
            else:
                j = text.find('*/', i + 2)
                j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        if c == '"':
            m = _RAW_OPEN.match(text, i)
            if m and _RAW_PREFIX.search(text[max(0, i - 3):i]):
                end = ')' + m.group(1) + '"'
                j = text.find(end, m.end())
                j = n if j < 0 else j + len(end) - 1
            else:
                j = i + 1
                while j < n and text[j] != '"' and text[j] != '\n':
                    j += 2 if text[j] == '\\' else 1
            blank(i + 1, j)
            i = j + 1
            continue
        if c == "'":
            k = i
            while k > 0 and text[k - 1] in _IDENT:
                k -= 1
            if k < i and text[k].isdigit():
                i += 1                  # digit separator: 1'000
                continue
            j = i + 1
            while j < n and text[j] != "'" and text[j] != '\n':
                j += 2 if text[j] == '\\' else 1
            if j < n and text[j] == "'" and j - i <= 12:
                blank(i + 1, j)
                i = j + 1
            else:
                i += 1
            continue
        if c == '_' and (i == 0 or text[i - 1] not in _IDENT):
            word = ('__asm' if text.startswith('__asm', i) else
                    '_asm' if text.startswith('_asm', i) else '')
            k = i + len(word)
            if word and (k >= n or text[k] not in _IDENT):
                while k < n and text[k] in ' \t\n':
                    k += 1
                if k < n and text[k] == '{':
                    j = text.find('}', k)
                    j = n if j < 0 else j
                    blank_asm(k + 1, j)
                else:
                    j = text.find('\n', i)
                    j = n if j < 0 else j
                    blank_asm(i + len(word), j)
                i = j
                continue
        i += 1
    return ''.join(out)


# ---------------------------------------------------------------------------
# Preprocessor conditionals
# ---------------------------------------------------------------------------

_PP_TOKEN = re.compile(
    r'\s*(?:(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*|([A-Za-z_]\w*)|'
    r'(&&|\|\||==|!=|<=|>=|<<|>>|[()!~<>+\-*/%&|^?:]))')
_PP_DEFINED = re.compile(
    r'\bdefined\s*(?:\(\s*([A-Za-z_]\w*)\s*\)|([A-Za-z_]\w*))')
_PP_BINARY = {
    '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6,
    '<': 7, '>': 7, '<=': 7, '>=': 7, '<<': 8, '>>': 8,
    '+': 9, '-': 9, '*': 10, '/': 10, '%': 10,
}
_PP_APPLY = {
    '||': lambda a, b: int(bool(a) or bool(b)),
    '&&': lambda a, b: int(bool(a) and bool(b)),
    '|': lambda a, b: a | b, '^': lambda a, b: a ^ b, '&': lambda a, b: a & b,
    '==': lambda a, b: int(a == b), '!=': lambda a, b: int(a != b),
    '<': lambda a, b: int(a < b), '>': lambda a, b: int(a > b),
    '<=': lambda a, b: int(a <= b), '>=': lambda a, b: int(a >= b),
    '<<': lambda a, b: a << b, '>>': lambda a, b: a >> b,
    '+': lambda a, b: a + b, '-': lambda a, b: a - b,
    '*': lambda a, b: a * b, '/': lambda a, b: int(a / b),
    '%': lambda a, b: a % b,
}


class _Unevaluable(Exception):
    pass


def _pp_number(text: str) -> int:
    if text[:2].lower() == '0x':
        return int(text, 16)
    if len(text) > 1 and text[0] == '0':
        return int(text, 8)             # ValueError on '08' -> unevaluable
    return int(text)


def eval_pp(expr: str, macros: Dict[str, Optional[str]],
            depth: int = 0) -> Optional[int]:
    """Evaluate a ``#if`` expression; None when it cannot be decided."""
    if depth > 8:
        return None
    expr = _PP_DEFINED.sub(
        lambda m: ' 1 ' if (m.group(1) or m.group(2)) in macros else ' 0 ',
        expr).rstrip()
    tokens: List[Tuple[str, object]] = []
    pos = 0
    try:
        while pos < len(expr):
            m = _PP_TOKEN.match(expr, pos)
            if not m or m.end() == pos:
                return None
            pos = m.end()
            if m.group(1):
                tokens.append(('num', _pp_number(m.group(1))))
            elif m.group(2):
                name = m.group(2)
                if name in ('true', 'false'):
                    tokens.append(('num', int(name == 'true')))
                elif name not in macros:
                    tokens.append(('num', 0))
                else:
                    body = macros[name]
                    value = (eval_pp(body, macros, depth + 1)
                             if body is not None and body.strip() else None)
                    if value is None:
                        return None
                    tokens.append(('num', value))
            else:
                tokens.append(('op', m.group(3)))
    except ValueError:
        return None
    if not tokens:
        return None
    idx = [0]

    def peek():
        return tokens[idx[0]] if idx[0] < len(tokens) else ('end', None)

    def take():
        tok = peek()
        idx[0] += 1
        return tok

    def unary() -> int:
        kind, val = take()
        if kind == 'num':
            return val
        if (kind, val) == ('op', '('):
            v = ternary()
            if take() != ('op', ')'):
                raise _Unevaluable
            return v
        if kind == 'op' and val in ('!', '~', '-', '+'):
            v = unary()
            return {'!': int(not v), '~': ~v, '-': -v, '+': v}[val]
        raise _Unevaluable

    def binary(min_prec: int) -> int:
        lhs = unary()
        while True:
            kind, op = peek()
            prec = _PP_BINARY.get(op) if kind == 'op' else None
            if prec is None or prec < min_prec:
                return lhs
            take()
            rhs = binary(prec + 1)
            if op in ('/', '%') and rhs == 0:
                raise _Unevaluable
            lhs = _PP_APPLY[op](lhs, rhs)

    def ternary() -> int:
        cond = binary(1)
        if peek() == ('op', '?'):
            take()
            a = ternary()
            if take() != ('op', ':'):
                raise _Unevaluable
            b = ternary()
            return a if cond else b
        return cond

    try:
        value = ternary()
    except _Unevaluable:
        return None
    return value if idx[0] == len(tokens) else None


@dataclass
class Preprocessed:
    code: str                                   # dead lines + directives blanked
    macros: Dict[str, Optional[str]]            # object-like macros defined here
    unevaluated: int = 0                        # conditions treated as dead
    includes: List[str] = field(default_factory=list)   # live #include targets
    define_lines: set = field(default_factory=set)      # 0-based lines of live
                                                        # #define directives


_DIRECTIVE = re.compile(r'\s*#\s*(\w+)\s*(.*)$', re.S)
_DEFINE = re.compile(r'([A-Za-z_]\w*)(\()?\s*(.*)$', re.S)


def preprocess(code: str, defines: Dict[str, str],
               raw: Optional[str] = None) -> Preprocessed:
    """Blank every directive and every branch a release RUNTIME build drops.

    A condition that cannot be evaluated makes its whole group dead, so an
    ``#else`` behind it can never become live by accident.  *raw* (the
    unstripped text) lets live ``#include`` targets be recorded.
    """
    lines = code.split('\n')
    raw_lines = raw.split('\n') if raw is not None else []
    includes: List[str] = []
    define_lines: set = set()
    out: List[str] = []
    macros: Dict[str, Optional[str]] = dict(defines)
    defined_here: Dict[str, Optional[str]] = {}
    stack: List[List[bool]] = []                # [parent_live, taken, live]
    live = True
    unevaluated = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.lstrip().startswith('#'):
            out.append(line if live else ' ' * len(line))
            i += 1
            continue
        j = i
        text = line
        while text.rstrip().endswith('\\') and j + 1 < len(lines):
            j += 1
            text = text.rstrip()[:-1] + ' ' + lines[j]
        out.extend(' ' * len(lines[k]) for k in range(i, j + 1))
        first, i = i, j + 1
        m = _DIRECTIVE.match(text)
        if not m:
            continue
        kw, rest = m.group(1), m.group(2).strip()
        word = rest.split()[0] if rest.split() else ''
        if kw in ('if', 'ifdef', 'ifndef'):
            if not live:
                stack.append([False, True, False])
                continue
            value = (eval_pp(rest, macros) if kw == 'if' else
                     int((word in macros) == (kw == 'ifdef')))
            if value is None:
                unevaluated += 1
                stack.append([True, True, False])
            else:
                stack.append([True, bool(value), bool(value)])
            live = stack[-1][2]
        elif kw == 'elif' and stack:
            parent, taken, _ = stack[-1]
            if parent and not taken:
                value = eval_pp(rest, macros)
                if value is None:
                    unevaluated += 1
                    stack[-1] = [parent, True, False]
                else:
                    stack[-1] = [parent, bool(value), bool(value)]
            else:
                stack[-1][2] = False
            live = stack[-1][2]
        elif kw == 'else' and stack:
            parent, taken, _ = stack[-1]
            stack[-1] = [parent, True, parent and not taken]
            live = stack[-1][2]
        elif kw == 'endif':
            if stack:
                stack.pop()
            live = stack[-1][2] if stack else True
        elif live and kw == 'define':
            d = _DEFINE.match(rest)
            if d:
                value = None if d.group(2) else d.group(3).strip()
                macros[d.group(1)] = value
                defined_here[d.group(1)] = value
            define_lines.update(range(first, i))
        elif live and kw == 'undef':
            macros.pop(word, None)
            defined_here.pop(word, None)
        elif live and kw == 'include' and first < len(raw_lines):
            inc = re.search(r'include\s*["<]([^">]+)[">]', raw_lines[first])
            if inc:
                includes.append(inc.group(1))
    return Preprocessed('\n'.join(out), defined_here, unevaluated, includes,
                        define_lines)


# ---------------------------------------------------------------------------
# Brackets, casts and address constants
# ---------------------------------------------------------------------------

_CLOSERS = {')': '(', ']': '[', '}': '{', '>': '<'}


def match_close(code: str, start: int) -> int:
    """Index of the bracket closing ``code[start]``; -1 when unbalanced.

    Angle brackets only nest while matching a template argument list; a
    ``;`` outside braces means the text was not one expression.
    """
    angles = code[start] == '<'
    stack: List[str] = []
    for k in range(start, len(code)):
        ch = code[k]
        if ch in '([{' or (ch == '<' and angles):
            stack.append(ch)
        elif ch in ')]}' or (ch == '>' and angles):
            if ch == '>' and stack[-1] != '<':
                continue                # '->' inside a nested group
            if stack[-1] != _CLOSERS[ch]:
                return -1
            stack.pop()
            if not stack:
                return k
        elif ch == ';' and '{' not in stack:
            return -1
    return -1


def split_args(text: str) -> List[str]:
    """Split a call's argument text on top-level commas."""
    args, depth, cur = [], 0, []
    for ch in text:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == ',' and depth == 0:
            args.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = ''.join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


_TYPE_IN_PARENS = (r'\(\s*(?:(?:const|volatile|unsigned|signed|struct|class)\s+)*'
                   r'[A-Za-z_][\w:]*(?:\s*<[^()]*>)?(?:\s*const)?\s*[\*&]*\s*\)')
_C_CAST = re.compile(_TYPE_IN_PARENS + r'\s*(?=\S)')
_CPP_CAST = re.compile(r'(?:static|reinterpret|const)_cast\s*<[^()]*>\s*\(')
_HEX = re.compile(r'0[xX]([0-9A-Fa-f]+)[uUlL]*')


def peel(text: str) -> str:
    """Strip redundant parentheses and casts around an expression."""
    t = text.strip()
    while t:
        if t[0] == '(' and match_close(t, 0) == len(t) - 1:
            t = t[1:-1].strip()
            continue
        m = _C_CAST.match(t)
        if m:
            t = t[m.end():].strip()
            continue
        m = _CPP_CAST.match(t)
        if m and match_close(t, m.end() - 1) == len(t) - 1:
            t = t[m.end():-1].strip()
            continue
        break
    return t


_INT_TYPES = (r'(?:UInt32|uint32_t|UINT32|DWORD|unsigned\s+int|unsigned\s+long|'
              r'unsigned|uintptr_t|size_t|SInt32|int32_t|int|long|auto)')
_CONST_DECL = re.compile(
    r'\b(?:(?:static|inline|extern)\s+)*(?:const|constexpr)\s+'
    r'(?:(?:static|inline|const|volatile)\s+)*' + _INT_TYPES + r'\s+'
    r'(?:const\s+)?([A-Za-z_]\w*)\s*(?:=\s*|\{\s*|\(\s*)'
    r'(?:\(\s*' + _INT_TYPES + r'\s*\)\s*)?'
    r'(0[xX][0-9A-Fa-f]+)[uUlL]*\s*[})]?\s*;')


def collect_constants(pre: Preprocessed) -> List[Tuple[str, int]]:
    """Live ``#define``/``const``/``constexpr`` integer constants."""
    out = []
    for name, body in pre.macros.items():
        m = _HEX.fullmatch(peel(body)) if body else None
        if m:
            out.append((name, int(m.group(1), 16)))
    for m in _CONST_DECL.finditer(pre.code):
        out.append((m.group(1), int(m.group(2), 16)))
    return out


_CALLCONV = r'(?:__(?:cdecl|stdcall|thiscall|fastcall)\s+)?'
_FNPTR_TYPEDEF = re.compile(
    r'\btypedef\b[^;{}]*?\(\s*' + _CALLCONV + r'\*\s*([A-Za-z_]\w*)\s*\)\s*\(')
_FNPTR_USING = re.compile(
    r'\busing\s+([A-Za-z_]\w*)\s*=[^;{}]*?\(\s*' + _CALLCONV + r'\*\s*\)\s*\(')


def collect_fnptr_types(pre: Preprocessed) -> List[str]:
    """Names of live function-pointer typedefs / aliases."""
    return ([m.group(1) for m in _FNPTR_TYPEDEF.finditer(pre.code)] +
            [m.group(1) for m in _FNPTR_USING.finditer(pre.code)])


# ---------------------------------------------------------------------------
# Scope structure
# ---------------------------------------------------------------------------

@dataclass(eq=False)
class Scope:
    kind: str           # file|namespace|class|enum|linkage|function|lambda|
                        # control|block|init|other
    name: str
    open: int
    parent: Optional['Scope'] = None
    close: int = -1
    children: List['Scope'] = field(default_factory=list)


_CONTROL_WORDS = frozenset((
    'if', 'else', 'for', 'while', 'switch', 'do', 'try', 'catch', '__try',
    '__except', '__finally', 'case', 'default'))
_NOT_FUNCTION_NAMES = frozenset((
    'if', 'for', 'while', 'switch', 'catch', 'return', 'sizeof', 'alignof',
    'decltype', '__declspec', 'alignas', '__attribute__', 'static_assert',
    'noexcept', 'throw', 'new', 'delete', 'typeid', '__pragma',
    '__if_exists', '__if_not_exists'))
_LAMBDA_TAIL = re.compile(
    r'\]\s*(?:\((?:[^()]|\([^()]*\))*\)\s*)?'
    r'(?:(?:mutable|noexcept|constexpr)\s*)*(?:->\s*[\w:<>\*&\s,]+)?$')
_OPERATOR_INDEX = re.compile(r'\boperator\s*\[\s*\]\s*\([^()]*\)[^\]]*$')
_ATTRS = re.compile(
    r'__declspec\s*\((?:[^()]|\([^()]*\))*\)|alignas\s*\((?:[^()]|\([^()]*\))*\)|'
    r'\[\[[^\]]*\]\]')
_ACCESS = re.compile(r'\b(?:public|private|protected)\s*:(?!:)')
_QUALIFIERS = re.compile(
    r'\s*(?:(?:const|volatile|override|final|mutable|&&|&|'
    r'noexcept(?:\s*\([^()]*\))?|throw\s*\(\s*\)|__restrict)\s*)*'
    r'(?:->\s*[^{;:]+)?(?::(?!:).*)?$', re.S)
_FUNC_NAME = re.compile(
    r'((?:[A-Za-z_]\w*\s*(?:<[^<>;{}]*(?:<[^<>;{}]*>[^<>;{}]*)*>)?\s*::\s*)*'
    r'(?:~\s*)?[A-Za-z_]\w*|operator\s*(?:\(\s*\)|\[\s*\]|[^\w\s(]+|\w[\w\s\*&]*))'
    r'\s*$')


def _strip_template_prefix(h: str) -> str:
    """Drop leading ``template <...>`` clauses (nested-angle aware)."""
    while True:
        m = re.match(r'\s*template\s*<', h)
        if not m:
            return h
        end = match_close(h, m.end() - 1)
        if end < 0:
            return h
        h = h[end + 1:]


def _drop_template_args(text: str) -> str:
    prev = None
    while prev != text:
        prev, text = text, re.sub(r'<[^<>]*>', ' ', text)
    return text


def _top_level_parens(h: str) -> List[Tuple[int, int]]:
    groups, stack = [], []
    for k, ch in enumerate(h):
        if ch in '([{':
            stack.append(k)
        elif ch in ')]}':
            if not stack:
                return groups
            start = stack.pop()
            if ch == ')' and not stack:
                groups.append((start, k))
    return groups


def function_name(header: str) -> Optional[str]:
    """Name of the function whose body a ``{`` after *header* opens."""
    h = _strip_template_prefix(_ATTRS.sub(' ', header))
    for start, end in _top_level_parens(h):
        m = _FUNC_NAME.search(h[:start])
        if not m:
            continue
        name = re.sub(r'\s+', '', _drop_template_args(m.group(1)))
        if name.rsplit('::', 1)[-1].lstrip('~') in _NOT_FUNCTION_NAMES:
            continue
        if _QUALIFIERS.fullmatch(h[end + 1:]):
            return name
    return None


def classify(header: str, in_parens: bool) -> Tuple[str, str]:
    """Kind and name of the scope a ``{`` opens after *header* text."""
    if _LAMBDA_TAIL.search(header) and not _OPERATOR_INDEX.search(header):
        return 'lambda', ''
    if in_parens:
        return 'init', ''
    h = _strip_template_prefix(_ATTRS.sub(' ', _ACCESS.sub(' ', header)))
    h = re.sub(r'\s+', ' ', h).strip()
    if not h:
        return 'block', ''
    if re.search(r'(?<![=!<>])=$', h) or h.endswith((',', 'return')):
        return 'init', ''
    m = re.fullmatch(r'(?:inline )?namespace(?: ([\w:]+))?', h)
    if m:
        return 'namespace', m.group(1) or ''
    if re.fullmatch(r'extern ?" *"', h):
        return 'linkage', ''
    first = re.match(r'[A-Za-z_]\w*', h)
    if first and first.group(0) in _CONTROL_WORDS:
        return 'control', ''
    if re.search(r'\b(?:else|do|try)$', h) or (h.endswith(':') and
                                                not h.endswith('::')):
        return 'control', ''
    if re.match(r'(?:typedef )?enum\b', h):
        return 'enum', ''
    m = re.match(r'(?:typedef )?(?:class|struct|union)\b(.*)$', h)
    if m and '(' not in m.group(1):
        rest = re.split(r'(?<!:):(?!:)', m.group(1), maxsplit=1)[0]
        idents = [w for w in re.findall(r'[A-Za-z_][\w:]*',
                                        _drop_template_args(rest))
                  if w != 'final']
        return 'class', (idents[-1] if idents else '')
    name = function_name(h)
    if name:
        return 'function', name
    return 'other', ''


def parse_scopes(code: str) -> Scope:
    """Brace structure of preprocessed, comment-free code."""
    root = Scope('file', '', -1)
    root.close = len(code)
    stack = [root]
    stmt_start = [0]
    paren_base = [0]
    parens: List[int] = []
    for i, ch in enumerate(code):
        if ch in '([':
            parens.append(i)
        elif ch in ')]':
            if len(parens) > paren_base[-1]:
                parens.pop()
        elif ch == ';':
            if len(parens) == paren_base[-1]:
                stmt_start[-1] = i + 1
        elif ch == '{':
            kind, name = classify(code[stmt_start[-1]:i],
                                  len(parens) > paren_base[-1])
            scope = Scope(kind, name, i, stack[-1])
            stack[-1].children.append(scope)
            stack.append(scope)
            stmt_start.append(i + 1)
            paren_base.append(len(parens))
        elif ch == '}' and len(stack) > 1:
            scope = stack.pop()
            stmt_start.pop()
            del parens[paren_base.pop():]
            scope.close = i
            # A braced initializer or lambda is part of the enclosing
            # statement; anything else ends it.
            if scope.kind not in ('init', 'lambda'):
                stmt_start[-1] = i + 1
    for scope in stack[1:]:
        scope.close = len(code)
    return root


def innermost(root: Scope, pos: int) -> Scope:
    scope = root
    while True:
        k = bisect.bisect_right([c.open for c in scope.children], pos) - 1
        if k < 0 or not scope.children[k].open < pos < scope.children[k].close:
            return scope
        scope = scope.children[k]


def qualified_name(fn: Scope) -> Optional[str]:
    """``Namespace::Class::Method`` of a function scope, or None when it is
    nested in another function or an anonymous class."""
    parts = [fn.name]
    scope = fn.parent
    while scope is not None and scope.kind != 'file':
        if scope.kind not in ('namespace', 'class', 'linkage'):
            return None
        if scope.kind == 'class' and not scope.name:
            return None
        if scope.name:
            parts.append(scope.name)
        scope = scope.parent
    return '::'.join(reversed(parts))


def is_member(fn: Scope) -> bool:
    """In-class definition or out-of-class ``Class::Method``."""
    if '::' in fn.name:
        return True
    scope = fn.parent
    while scope is not None:
        if scope.kind == 'class':
            return True
        scope = scope.parent
    return False


# ---------------------------------------------------------------------------
# Call sites
# ---------------------------------------------------------------------------

_CALL = re.compile(r'(?<![\w.>:])(?:::\s*)?(' + '|'.join(WRAPPERS) + r')\b')
_TEMPLATE_CALL = re.compile(r'(?<![\w.>:])(?:::\s*)?(New|Delete|MakeUnique)\s*<')


@dataclass
class Call:
    pos: int                    # offset of the wrapper identifier
    end: int                    # offset after the closing parenthesis
    wrapper: str
    va: Optional[int]           # resolved target, None if not a constant
    reason: str                 # '' or why va is None
    this_first: bool = False
    implied_name: str = ''      # T::T / T::~T for New/Delete/MakeUnique


def resolve_address(arg: str, constants: Dict[str, Optional[int]]
                    ) -> Tuple[Optional[int], str]:
    t = peel(arg)
    m = _HEX.fullmatch(t)
    if m:
        va = int(m.group(1), 16)
    elif re.fullmatch(r'[A-Za-z_]\w*', t):
        if t not in constants:
            return None, 'non-constant'
        va = constants[t]
        if va is None:
            return None, 'ambiguous-constant'
    else:
        return None, 'expression'
    if not FNV_TEXT_START <= va < FNV_TEXT_END:
        return None, 'outside-text'
    return va, ''


def _wrapper_call(code: str, m: re.Match, constants) -> Optional[Call]:
    k = m.end()
    while k < len(code) and code[k].isspace():
        k += 1
    if k < len(code) and code[k] == '<':
        k = match_close(code, k)
        if k < 0:
            return None
        k += 1
        while k < len(code) and code[k].isspace():
            k += 1
    if k >= len(code) or code[k] != '(':
        return None
    close = match_close(code, k)
    if close < 0:
        return None
    args = split_args(code[k + 1:close])
    if not args:
        return None
    va, reason = resolve_address(args[0], constants)
    wrapper = m.group(1)
    this_first = (wrapper in THIS_WRAPPERS and len(args) > 1 and
                  peel(args[1]) == 'this')
    return Call(m.start(1), close + 1, wrapper, va, reason, this_first)


def find_calls(code: str, constants: Dict[str, Optional[int]]) -> List[Call]:
    calls: List[Call] = []
    for m in _CALL.finditer(code):
        call = _wrapper_call(code, m, constants)
        if call:
            calls.append(call)
    for m in _TEMPLATE_CALL.finditer(code):
        close = match_close(code, m.end() - 1)
        if close < 0:
            continue
        targs = split_args(code[m.end():close])
        if len(targs) < 2 or not re.fullmatch(r'[A-Za-z_][\w:]*', targs[0]):
            continue
        kind, cls = m.group(1), targs[0].split('::')[-1]
        roles: List[Tuple[str, str]] = []
        if kind == 'New':
            roles = [(targs[1], cls)]
        elif kind == 'Delete':
            roles = [(targs[1], '~' + cls)]
        elif kind == 'MakeUnique' and len(targs) >= 3:
            # Two arguments are ambiguous between the (ctor) and the
            # (dtor, object) overloads; only the three-argument form is read.
            roles = [(targs[1], cls), (targs[2], '~' + cls)]
        for arg, method in roles:
            if peel(arg) == '0':
                continue
            va, reason = resolve_address(arg, constants)
            calls.append(Call(m.start(1), close + 1, kind, va, reason,
                              implied_name=targs[0] + '::' + method))
    calls.sort(key=lambda c: c.pos)
    return calls


_FNPTR_DECL = re.compile(
    r'(?<![\w:])([A-Za-z_]\w*)\s+(?:const\s+)?([A-Za-z_][\w:]*)\s*=\s*'
    r'\(\s*\1\s*\)\s*(\(?\s*0[xX][0-9A-Fa-f]+[uUlL]*\s*\)?)\s*;')
_FNPTR_INLINE = re.compile(
    r'\(\s*' + _CALLCONV + r'\*\s*(?:const\s+)?([A-Za-z_][\w:]*)\s*\)\s*'
    r'\([^;{}]*?\)\s*=\s*\([^;{}]*?\(\s*' + _CALLCONV + r'\*\s*\)\s*'
    r'\([^;{}]*?\)\s*\)\s*(\(?\s*0[xX][0-9A-Fa-f]+[uUlL]*\s*\)?)\s*;')


def find_fnptr_decls(code: str, fnptr_types: Iterable[str]) -> List[Call]:
    """Function-pointer constants initialised with a literal entry address."""
    types = set(fnptr_types)
    out = []
    for m in _FNPTR_DECL.finditer(code):
        if m.group(1) in types:
            va, reason = resolve_address(m.group(3), {})
            out.append(Call(m.start(2), m.end(), 'FnPtr', va, reason,
                            implied_name=m.group(2)))
    for m in _FNPTR_INLINE.finditer(code):
        va, reason = resolve_address(m.group(2), {})
        out.append(Call(m.start(1), m.end(), 'FnPtr', va, reason,
                        implied_name=m.group(1)))
    return out


# ---------------------------------------------------------------------------
# Wrapper decisions
# ---------------------------------------------------------------------------

_CAST_PREFIX = re.compile(
    r'\s*(?:(?P<c>' + _TYPE_IN_PARENS + r')|'
    r'(?P<o>(?:static|reinterpret|const)_cast\s*<[^()]*>\s*\(|\())')


def is_single_forward(body: str, call_start: int, call_end: int) -> bool:
    """True when *body* is ``[return] [casts] Wrapper(...);`` and no more."""
    if body.count(';') != 1 or not body.rstrip().endswith(';'):
        return False
    prefix = re.sub(r'^return\b', '', body[:call_start].strip()).strip()
    suffix = body[call_end:].rstrip()[:-1].strip()
    opens = pos = 0
    while pos < len(prefix):
        m = _CAST_PREFIX.match(prefix, pos)
        if not m or m.end() == pos:
            return False
        opens += bool(m.group('o'))
        pos = m.end()
    return suffix == ')' * opens


_HOOK_NAME = re.compile(r'hook|detour|trampoline', re.I)


def name_rejection(qname: str) -> str:
    """Why a qualified name cannot name the callee ('' when it can)."""
    last = qname.rsplit('::', 1)[-1]
    if last.startswith('operator'):
        return 'operator'
    if re.fullmatch(r'[A-Z][A-Z0-9_]+', last):
        return 'macro-like-name'
    if re.match(r'Cmd_\w+_(?:Execute|Eval|Parse)$', last):
        return 'command-handler'
    if _HOOK_NAME.search(qname):
        return 'hook-name'
    return ''


def wrapper_name(fn: Scope, calls: List[Call], code: str
                 ) -> Tuple[Optional[str], str]:
    """Qualified name *fn* lends its single callee, or (None, reason)."""
    if fn.kind == 'lambda':
        return None, 'lambda'
    if len(calls) != 1 or calls[0].implied_name:
        targets = {c.va for c in calls}
        return None, ('repeated-target' if len(targets) == 1 and
                      None not in targets else 'several-calls')
    call = calls[0]
    if call.va is None:
        return None, 'unresolved-target'
    qname = qualified_name(fn)
    if qname is None:
        return None, 'nested-function'
    rejected = name_rejection(qname)
    if rejected:
        return None, rejected
    if call.wrapper in THIS_WRAPPERS:
        if not is_member(fn):
            return None, 'thiscall-in-free-function'
        if not call.this_first:
            return None, 'thiscall-on-other-object'
    if fn.children:
        return None, 'compound-body'
    body = code[fn.open + 1:fn.close]
    if not is_single_forward(body, call.pos - fn.open - 1,
                             call.end - fn.open - 1):
        return None, 'not-single-forward'
    return qname, ''


@dataclass
class Claim:
    va: int
    name: str                   # '' = function entry without a safe name
    location: str               # <source>/<relative path>:<line>
    reason: str = ''            # why no name was derived
    function: str = ''          # enclosing function (audit only)


def scope_prefix(scope: Scope) -> str:
    """Namespace/class qualification at *scope*; '' inside a function."""
    parts = []
    while scope is not None and scope.kind != 'file':
        if scope.kind not in ('namespace', 'class', 'linkage'):
            return ''
        if scope.name:
            parts.append(scope.name)
        scope = scope.parent
    return '::'.join(reversed(parts))


def scan_code(pre: Preprocessed, rel: str,
              constants: Dict[str, Optional[int]], stats: Counter,
              stripped: Optional[str] = None,
              dead: Optional[Dict[int, List[str]]] = None,
              fnptr_types: Iterable[str] = ()) -> List[Claim]:
    """Claims (named or not) for every live wrapper call in one file."""
    code = pre.code
    root = parse_scopes(code)
    newlines = [i for i, ch in enumerate(code) if ch == '\n']
    calls = find_calls(code, constants)

    def where(pos: int) -> str:
        return '%s:%d' % (rel, bisect.bisect_right(newlines, pos) + 1)

    if stripped is not None:
        # Calls only a non-RUNTIME build (or a macro body) compiles.
        for m in _CALL.finditer(stripped):
            if code[m.start(1)].strip():
                continue
            stats['calls_not_compiled'] += 1
            # Literals only: a constant resolves to its live (runtime) value.
            call = _wrapper_call(stripped, m, {})
            if dead is not None and call and call.va is not None:
                dead.setdefault(call.va, []).append(where(m.start(1)))

    by_owner: Dict[int, List[Call]] = defaultdict(list)
    owners: Dict[int, Scope] = {}
    for call in calls:
        stats['calls_compiled'] += 1
        if call.va is None:
            stats['calls_unresolved_' + call.reason] += 1
        scope = innermost(root, call.pos)
        while scope.kind not in ('function', 'lambda', 'file'):
            scope = scope.parent
        key = scope.open if scope.kind != 'file' else -1 - call.pos
        owners[key] = scope
        by_owner[key].append(call)

    claims: List[Claim] = []
    for key, fn_calls in by_owner.items():
        fn = owners[key]
        if fn.kind == 'file':
            named, reason, owner = None, 'outside-function', ''
        else:
            named, reason = wrapper_name(fn, fn_calls, code)
            owner = qualified_name(fn) or fn.name or '<lambda>'
        for call in fn_calls:
            if call.va is None:
                continue
            if call.implied_name:
                claims.append(Claim(call.va, call.implied_name,
                                    where(call.pos), '', owner))
            else:
                claims.append(Claim(call.va, named or '', where(call.pos),
                                    reason, owner))

    for decl in find_fnptr_decls(code, fnptr_types):
        stats['fnptr_constants'] += 1
        if decl.va is None:
            stats['fnptr_unresolved_' + decl.reason] += 1
            continue
        if re.match(r'(?:.*::)?[gspm]_', decl.implied_name):
            # ``g_defaultParseCommand``: a variable's name, not the callee's.
            claims.append(Claim(decl.va, '', where(decl.pos),
                                'variable-like-name', '<fnptr>'))
            continue
        prefix = scope_prefix(innermost(root, decl.pos))
        name = (prefix + '::' if prefix else '') + decl.implied_name
        claims.append(Claim(decl.va, name, where(decl.pos), '', '<fnptr>'))
    return claims


# ---------------------------------------------------------------------------
# Source trees
# ---------------------------------------------------------------------------

@dataclass
class SourceRoot:
    label: str
    path: Path
    url: str = ''
    commit: str = ''
    commit_note: str = ''


def _git(args: Sequence[str], cwd: Path) -> str:
    try:
        return subprocess.run(['git', *args], cwd=str(cwd), check=True,
                              capture_output=True, text=True,
                              timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ''


def identify_root(root: SourceRoot) -> SourceRoot:
    """Fill commit and URL from a clone, or from a submodule's gitlink."""
    if (root.path / '.git').exists():
        root.commit = _git(['rev-parse', 'HEAD'], root.path)
        root.url = root.url or _git(['config', '--get', 'remote.origin.url'],
                                    root.path)
        return root
    top = _git(['rev-parse', '--show-toplevel'], root.path)
    if not top:
        return root
    try:
        rel = root.path.resolve().relative_to(Path(top).resolve()).as_posix()
    except ValueError:
        return root
    entry = _git(['ls-files', '-s', '--', rel], Path(top)).split()
    if len(entry) >= 2 and entry[0] == '160000':
        root.commit = entry[1]
        root.commit_note = 'superproject gitlink'
        root.url = root.url or _git(
            ['config', '-f', '.gitmodules', '--get',
             'submodule.%s.url' % rel], Path(top))
    return root


def iter_sources(root: Path, excludes: Iterable[str]) -> List[Path]:
    skip = set(excludes)
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        out.extend(Path(dirpath) / f for f in sorted(filenames)
                   if f.lower().endswith(SOURCE_SUFFIXES))
    return out


def read_source(path: Path) -> str:
    text = path.read_text(encoding='utf-8', errors='replace')
    return text.replace('\r\n', '\n').replace('\r', '\n')


@dataclass
class Result:
    rows: List[Tuple[int, str, str]]                # (va, name, location)
    ambiguous: Dict[int, List[Tuple[str, str]]]     # va -> [(name, where)]
    claims: List[Claim]
    dead: Dict[int, List[str]]                      # not-compiled targets
    stats: Counter


def resolve_claims(claims: Sequence[Claim]
                   ) -> Tuple[List[Tuple[int, str, str]],
                              Dict[int, List[Tuple[str, str]]]]:
    """One row per address; two different names for one address keep the
    entry but refuse every name."""
    by_va: Dict[int, List[Claim]] = defaultdict(list)
    for claim in claims:
        by_va[claim.va].append(claim)
    rows, ambiguous = [], {}
    for va in sorted(by_va):
        group = sorted(by_va[va], key=lambda c: (c.name == '', c.location))
        names = {c.name for c in group if c.name}
        if len(names) > 1:
            ambiguous[va] = [(c.name, c.location) for c in group if c.name]
            rows.append((va, '', group[0].location))
        else:
            rows.append((va, group[0].name, group[0].location))
    return rows, ambiguous


def extract(roots: Sequence[SourceRoot],
            excludes: Iterable[str] = DEFAULT_EXCLUDES,
            defines: Optional[Dict[str, str]] = None) -> Result:
    """Scan every root and resolve one name (or none) per address."""
    defines = dict(RUNTIME_DEFINES if defines is None else defines)
    stats: Counter = Counter()
    claims: List[Claim] = []
    dead: Dict[int, List[str]] = {}
    for root in roots:
        parsed = []
        # Constants and typedefs are project-wide: headers are shared.
        constants: Dict[str, Optional[int]] = {}
        fnptr_types: set = set()
        included: set = set()
        # ``.inc`` fragments (per-build RTTI tables, ...) are compiled only
        # where a live ``#include`` pulls them in, so they are read last and
        # only when some live code includes them.
        files = iter_sources(root.path, excludes)
        files.sort(key=lambda p: p.suffix.lower() == '.inc')
        for path in files:
            if (path.suffix.lower() == '.inc' and
                    path.name.lower() not in included):
                stats['inc_not_included'] += 1
                continue
            raw = read_source(path)
            stripped = strip_source(raw)
            pre = preprocess(stripped, defines, raw)
            included.update(Path(inc).name.lower() for inc in pre.includes)
            stats['files'] += 1
            stats['conditions_unevaluated'] += pre.unevaluated
            for name, value in collect_constants(pre):
                if constants.get(name, value) != value:
                    constants[name] = None      # two live values: refuse
                elif name not in constants:
                    constants[name] = value
            fnptr_types.update(collect_fnptr_types(pre))
            parsed.append((path, pre, stripped))
        for path, pre, stripped in parsed:
            rel = root.label + '/' + path.relative_to(root.path).as_posix()
            claims.extend(scan_code(pre, rel, constants, stats, stripped,
                                    dead, fnptr_types))
    rows, ambiguous = resolve_claims(claims)
    return Result(rows, ambiguous, claims, dead, stats)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _write_lf(path: Path, lines: Sequence[str]) -> None:
    """Write LF line endings on every platform (refs are LF in git)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')


def write_output(path: Path, result: Result, roots: Sequence[SourceRoot]
                 ) -> None:
    named = sum(1 for _, name, _ in result.rows if name)
    lines = [
        '# NVSE plugin call-wrapper targets for FalloutNV.exe 1.4.0.525',
        '# Generated by extract_wrapper_targets.py',
        '# ADDRESS_COORDINATE=VA',
        '# EVIDENCE=' + EVIDENCE,
    ]
    for root in roots:
        note = ' (%s)' % root.commit_note if root.commit_note else ''
        lines.append('# SOURCE=%s|%s|%s%s' % (
            root.label, root.url or 'unknown', root.commit or 'unknown', note))
    lines += [
        '# Function entries: %d (named %d, unnamed %d, of which %d refused '
        'as ambiguous)' % (len(result.rows), named, len(result.rows) - named,
                           len(result.ambiguous)),
        '# An empty name marks a called entry without a safe name.',
        '# Format: 0xVA|Qualified::Name|source/relative_path:line',
        '',
    ]
    lines += ['0x%08X|%s|%s' % row for row in result.rows]
    _write_lf(path, lines)


def write_audit(path: Path, result: Result) -> None:
    """Every claim with its reason, ambiguous names and not-compiled
    targets -- review material, not pipeline input."""
    lines = ['# kind|va|name|reason|function|location']
    for c in sorted(result.claims, key=lambda c: (c.va, c.location)):
        lines.append('claim|0x%08X|%s|%s|%s|%s' % (
            c.va, c.name, c.reason, c.function, c.location))
    for va, claims in sorted(result.ambiguous.items()):
        for name, loc in claims:
            lines.append('ambiguous|0x%08X|%s|||%s' % (va, name, loc))
    for va, locs in sorted(result.dead.items()):
        for loc in locs:
            lines.append('not_compiled|0x%08X||||%s' % (va, loc))
    _write_lf(path, lines)


_NAME_OK = re.compile(r'[A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)*')


def load_wrapper_targets(path: Path, named_only: bool = False
                         ) -> List[Tuple[int, str]]:
    """Read an output file back as ``[(va, name)]``.

    Fail-closed: a file without this extractor's coordinate and evidence
    markers yields nothing.  Names are '' for unnamed entries.
    """
    if not path.is_file():
        return []
    lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
    head = {ln.strip() for ln in lines[:16]}
    if ('# ADDRESS_COORDINATE=VA' not in head or
            '# EVIDENCE=' + EVIDENCE not in head):
        return []
    out = []
    for ln in lines:
        if not ln or ln.startswith('#'):
            continue
        parts = ln.split('|', 2)
        if len(parts) < 3:
            continue
        try:
            va = int(parts[0], 16)
        except ValueError:
            continue
        name = parts[1].strip()
        if not FNV_TEXT_START <= va < FNV_TEXT_END:
            continue
        if name and not _NAME_OK.fullmatch(name):
            continue
        if named_only and not name:
            continue
        out.append((va, name))
    return out


def _parse_root(spec: str) -> SourceRoot:
    label, sep, path = spec.partition('=')
    if not sep:
        path, label = spec, Path(spec).resolve().name
    return SourceRoot(label, Path(path))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('roots', nargs='+', metavar='[LABEL=]DIR',
                    help='C++ source trees (xNVSE, JIP LN NVSE, ...)')
    ap.add_argument('--out', type=Path,
                    default=REFS_DIR / 'fnv_wrapper_targets.txt')
    ap.add_argument('--audit', type=Path,
                    help='also write every claim/reason for review')
    ap.add_argument('--url', action='append', default=[], metavar='LABEL=URL',
                    help='remote URL for a tree that does not record one')
    ap.add_argument('--exclude', action='append', default=[],
                    metavar='DIRNAME', help='extra directory names to skip')
    args = ap.parse_args(argv)

    urls = dict(u.partition('=')[::2] for u in args.url)
    roots = []
    for spec in args.roots:
        root = _parse_root(spec)
        if not root.path.is_dir():
            ap.error('not a directory: %s' % root.path)
        root.url = urls.get(root.label, '')
        roots.append(identify_root(root))

    result = extract(roots, DEFAULT_EXCLUDES + tuple(args.exclude))
    write_output(args.out, result, roots)
    if args.audit:
        write_audit(args.audit, result)

    for root in roots:
        print('  %s: %s @ %s' % (root.label, root.path, root.commit or '?'))
    for key in sorted(result.stats):
        print('  %-40s %d' % (key, result.stats[key]))
    named = sum(1 for _, name, _ in result.rows if name)
    print('  entries %d, named %d, ambiguous %d' % (
        len(result.rows), named, len(result.ambiguous)))
    reasons = Counter(c.reason for c in result.claims if not c.name)
    for reason, n in reasons.most_common():
        print('    unnamed claim: %-30s %d' % (reason, n))
    for va, claims in sorted(result.ambiguous.items()):
        print('  AMBIGUOUS 0x%08X: %s' % (
            va, ', '.join(sorted({n for n, _ in claims}))))
    print('Wrote %s' % args.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
