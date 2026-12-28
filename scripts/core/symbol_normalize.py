"""Deterministic MSVC / decomp symbol normalization helpers.

Adopted from the ``steady()`` normalizer pattern in ``momusdigital/f4_decomp``:
canonicalises compile-variant anonymous namespace hashes (``?A0xXXXXXXXX@``)
and lambda hashes (``<lambda_32hex>``), strips decompilation wrapper
namespaces (``f4m_14xxxxxxx::`` / ``f4g_14xxxxxxx::``) and address-suffix
disambiguators (``_14xxxxxxx``), and identifies placeholder names.

Stdlib-only so every core, generator, and offline tool can share it.
"""
from __future__ import annotations

import re
from typing import Dict, Optional

_ANON_MANGLED_RE = re.compile(r"\?A0x[0-9a-fA-F]{8}@")
_ANON_DEMANGLED_RE = re.compile(r"`anonymous namespace'(?:_0x[0-9a-fA-F]+)?")
_LAMBDA_HASH_RE = re.compile(r"<lambda_([0-9a-fA-F]{32})>")
_DECOMP_NS_MANGLED_RE = re.compile(r"(?:f4[mg]|fnv[mg])_[0-9a-fA-F]{6,10}@", re.IGNORECASE)
_DECOMP_NS_DEMANGLED_RE = re.compile(r"\b(?:f4[mg]|fnv[mg])_[0-9a-fA-F]{6,10}::", re.IGNORECASE)
_DECOMP_ADDR_SUFFIX_RE = re.compile(r"_(?:14[0-9a-fA-F]{7}|00[0-9a-fA-F]{6})\b")

_PLACEHOLDER_PREFIXES = (
    "FUN_", "DAT_", "LAB_", "sub_", "loc_", "off_", "unk_",
    "thunk_FUN_", "thunk_sub_", "nullsub_", "j_nullsub_",
    "__imp_", "__real@", "__xmm@", "__ymm@", "??_C@",
)
_PLACEHOLDER_MANGLED_RE = re.compile(
    r"^(?:\?+)(?:FUN_|DAT_|sub_|loc_|off_|unk_|f4[mg]_|fnv[mg]_)",
    re.IGNORECASE,
)


class SteadyNormalizer:
    """Normalise anonymous-namespace and lambda hashes deterministically.

    Mirrors ``f4_decomp/tools/build_and_match.py::steady()``: an unnamed
    namespace's per-TU CRC becomes ``?A0x@`` and each 32-hex lambda hash
    becomes its deterministic first-seen ordinal ``<lambda_1>``, ``<lambda_2>``...
    """

    def __init__(self) -> None:
        self._lambdas: Dict[str, int] = {}

    def __call__(self, symbol: str) -> str:
        if not symbol:
            return symbol
        out = _ANON_MANGLED_RE.sub("?A0x@", symbol)
        out = _LAMBDA_HASH_RE.sub(
            lambda m: "<lambda_{}>".format(
                self._lambdas.setdefault(m.group(1).lower(), len(self._lambdas) + 1)
            ),
            out,
        )
        return out


def steady_symbol(symbol: str) -> str:
    """Stateless canonicalisation for single-symbol comparisons."""
    if not symbol:
        return symbol
    out = _ANON_MANGLED_RE.sub("?A0x@", symbol)
    out = _LAMBDA_HASH_RE.sub("<lambda>", out)
    return out


def strip_decomp_wrappers(name: str) -> str:
    """Remove ``f4m_<addr>::`` / ``f4g_<addr>::`` namespaces and ``_14xxxxxxx`` suffixes."""
    if not name:
        return name
    out = _DECOMP_NS_DEMANGLED_RE.sub("", name)
    out = _DECOMP_NS_MANGLED_RE.sub("", out)
    out = _DECOMP_ADDR_SUFFIX_RE.sub("", out)
    return out


def has_decomp_wrapper(symbol: str) -> bool:
    """True when *symbol* carries an ``f4m_``/``f4g_`` namespace or address suffix."""
    return bool(
        _DECOMP_NS_MANGLED_RE.search(symbol)
        or _DECOMP_NS_DEMANGLED_RE.search(symbol)
        or _DECOMP_ADDR_SUFFIX_RE.search(symbol)
    )


def is_placeholder_symbol(name: str) -> bool:
    """True for auto-generated placeholder names (FUN_, DAT_, sub_, string literals)."""
    if not name:
        return True
    s = name.strip()
    if not s:
        return True
    for prefix in _PLACEHOLDER_PREFIXES:
        if s.startswith(prefix):
            return True
    if _PLACEHOLDER_MANGLED_RE.match(s):
        return True
    # Bare unqualified FUN_ / DAT_ anywhere in the final identifier segment
    leaf = s.rsplit("::", 1)[-1].split("(", 1)[0].strip()
    if leaf.startswith(("FUN_", "DAT_", "sub_", "nullsub_")):
        return True
    return False


def bare_qualified_name(demangled: str) -> Optional[str]:
    """Extract ``Scope::Func`` (without return type, access specifier, or params)."""
    if not demangled:
        return None
    s = demangled.strip()
    # Drop leading MSVC access / linkage specifiers
    for kw in (
        "public: ", "protected: ", "private: ",
        "virtual ", "static ", "extern \"C\" ",
    ):
        while s.startswith(kw):
            s = s[len(kw):].strip()
    # Drop trailing cv/ref qualifiers after the parameter list
    # Find the outermost '(' that starts the parameter list (skipping template '<...>')
    depth_angle = 0
    param_pos = -1
    for i, ch in enumerate(s):
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(" and depth_angle == 0:
            # Skip `operator()`'s own `()`
            if not s[:i].rstrip().endswith("operator"):
                param_pos = i
                break
    head = s[:param_pos].strip() if param_pos != -1 else s
    # Strip calling convention token + return type before it
    for cc in (" __cdecl ", " __stdcall ", " __thiscall ", " __fastcall ", " __vectorcall "):
        idx = head.rfind(cc)
        if idx != -1:
            head = head[idx + len(cc):].strip()
            break
    # Strip remaining leading calling conventions (constructors/destructors have no return type)
    for cc in ("__cdecl ", "__stdcall ", "__thiscall ", "__fastcall ", "__vectorcall "):
        if head.startswith(cc):
            head = head[len(cc):].strip()
    # Data variable demanglings (no parameter list): e.g.
    # "class hkClass const hkpVehicleInstanceClass" or "unsigned char * g_foo"
    if param_pos == -1 and " " in head and not head.startswith("`"):
        # Take the final whitespace-delimited token outside template brackets
        depth = 0
        last_space = -1
        for i, ch in enumerate(head):
            if ch == "<":
                depth += 1
            elif ch == ">" and depth > 0:
                depth -= 1
            elif ch == " " and depth == 0:
                last_space = i
        if last_space != -1:
            candidate = head[last_space + 1:].strip().lstrip("*&")
            if candidate and not candidate.startswith(("const", "volatile")):
                head = candidate
    return head or None


def _split_qualified_simple(name: str):
    """Split a C++ qualified name on top-level ``::`` outside ``<>`` / ``()``."""
    parts = []
    depth_a = depth_p = 0
    start = 0
    i = 0
    n = len(name)
    while i < n:
        ch = name[i]
        if ch == "<":
            depth_a += 1
        elif ch == ">" and depth_a > 0:
            depth_a -= 1
        elif ch == "(":
            depth_p += 1
        elif ch == ")" and depth_p > 0:
            depth_p -= 1
        elif ch == ":" and i + 1 < n and name[i + 1] == ":" and depth_a == 0 and depth_p == 0:
            parts.append(name[start:i])
            i += 2
            start = i
            continue
        i += 1
    parts.append(name[start:])
    return parts


def clean_ported_symbol_name(name: str) -> str:
    """Normalise harmless export/import artifacts from ported C++ names.

    1. Unescapes XML apostrophe entities (``&apos;`` -> ``'``) inherited from
       older XML-exported Ghidra databases.
    2. Strips leading global-scope ``::`` prefixes (``::scrt_...`` ->
       ``scrt_...``) that Ghidra rejects as an empty root namespace.
    3. Collapses duplicated non-leaf class prefixes (``A::A::Method`` ->
       ``A::Method``) produced by legacy VR/IDA imports while preserving real
       2-component constructors (``A::A``).
    """
    if not name:
        return ""
    out = str(name).strip().replace("&apos;", "'")
    while out.startswith("::"):
        out = out[2:]
    if "::" not in out:
        return out
    parts = _split_qualified_simple(out)
    # Drop empty namespace segments caused by stray '::::'
    parts = [p for p in parts if p]
    if len(parts) >= 3:
        deduped = []
        for idx, seg in enumerate(parts):
            # Only collapse consecutive duplicates BEFORE the final leaf so a
            # constructor ``NS::Foo::Foo`` is never collapsed to ``NS::Foo``.
            if idx < len(parts) - 1 and deduped and deduped[-1] == seg:
                continue
            deduped.append(seg)
        parts = deduped
    return "::".join(parts)
