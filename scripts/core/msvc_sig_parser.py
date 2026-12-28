"""Parse MSVC undecorated C++ function prototypes into Ghidra structured ``sd`` descriptors.

Consumes full MSVC demangled prototypes (such as those from ``llvm-undname``,
``f4_decomp`` Tier-1 / PDB-staging corpora, and Fallout 4 1.11.221 / 1.11.240
PDB public symbols) and produces the structured ``sd`` format understood by
``ghidra_import_gen.apply_structured_sig``:

    [return_type_pipeline, [[param_name, param_type_pipeline], ...], is_static]
    # or 5-tuple with varargs:
    [return_type_pipeline, [[param_name, param_type_pipeline], ...], is_static, None, True]

Safety / precision rules:
  * Rejects signatures without an explicit return type (unless a constructor or
    destructor), so return-less PDB names like ``Foo::Bar(int)`` never stamp a
    false ``void`` return type onto an integer/pointer-returning function.
  * Unknown pointer/reference targets cleanly degrade to ``ptr`` (exact ABI
    width on x64/x86), while known structs/enums become typed ``ptr:struct:...``
    or ``ptr:enum:...`` pointers.
  * Unknown *by-value* struct/enum parameters or return types cause the whole
    signature to return ``None`` (fail closed rather than mis-sizing an ABI
    by-value aggregate).
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

_ACCESS_RE = re.compile(
    r"^(?:\[thunk\]:\s*)?(?:(?:public|protected|private):\s*)*"
)
_CALLCONVS = (
    "__cdecl", "__stdcall", "__thiscall", "__fastcall",
    "__vectorcall", "__clrcall",
)
_CALLCONV_RE = re.compile(
    r"\b(?:__cdecl|__stdcall|__thiscall|__fastcall|__vectorcall|__clrcall)\b"
)
_QUAL_WORD_RE = re.compile(
    r"\b(?:const|volatile|__ptr64|__restrict|__unaligned)\b"
)
_ELAB_PREFIX_RE = re.compile(r"^(?:class|struct|enum|union)\s+")
_FUNC_PTR_RE = re.compile(r"\(\s*(?:__\w+\s+)?[*&]+\s*[^()]*\)\s*\(")

_PRIMITIVES_COMMON = {
    "void": "void",
    "bool": "bool",
    "char": "i8",
    "signed char": "i8",
    "__int8": "i8",
    "int8_t": "i8",
    "unsigned char": "u8",
    "unsigned __int8": "u8",
    "uint8_t": "u8",
    "uchar": "u8",
    "byte": "u8",
    "short": "i16",
    "short int": "i16",
    "signed short": "i16",
    "__int16": "i16",
    "int16_t": "i16",
    "unsigned short": "u16",
    "unsigned short int": "u16",
    "unsigned __int16": "u16",
    "uint16_t": "u16",
    "ushort": "u16",
    "wchar_t": "u16",
    "char16_t": "u16",
    "word": "u16",
    "int": "i32",
    "signed int": "i32",
    "signed": "i32",
    "long": "i32",
    "long int": "i32",
    "signed long": "i32",
    "__int32": "i32",
    "int32_t": "i32",
    "unsigned int": "u32",
    "unsigned": "u32",
    "unsigned long": "u32",
    "unsigned long int": "u32",
    "unsigned __int32": "u32",
    "uint32_t": "u32",
    "uint": "u32",
    "ulong": "u32",
    "dword": "u32",
    "char32_t": "u32",
    "long long": "i64",
    "signed long long": "i64",
    "__int64": "i64",
    "int64_t": "i64",
    "unsigned long long": "u64",
    "unsigned __int64": "u64",
    "uint64_t": "u64",
    "qword": "u64",
    "float": "f32",
    "double": "f64",
    "long double": "f64",
    "hresult": "i32",
    "handle": "ptr",
    "hwnd": "ptr",
    "hinstance": "ptr",
    "hmodule": "ptr",
    "hdc": "ptr",
    "pvoid": "ptr",
    "lpvoid": "ptr",
    "lpcstr": "ptr",
    "lpstr": "ptr",
    "lpcwstr": "ptr",
    "lpwstr": "ptr",
}


def build_type_index(
    structs: Iterable[str],
    enums: Iterable[str] = (),
) -> Tuple[Set[str], Dict[str, str], Set[str], Dict[str, str]]:
    """Build exact + unambiguous short-name maps for CommonLib ``RE::`` lookup.

    ``f4_decomp`` and PDB publics spell ``Actor`` without CommonLib's ``RE::``
    prefix.  Mapping unambiguous unqualified/unprefixed names (e.g.
    ``Actor`` -> ``RE::Actor``, ``BSResource::ID`` -> ``RE::BSResource::ID``)
    lets typed pointers and by-value structs resolve directly to Ghidra's
    CommonLib types.
    """
    struct_set = set(structs)
    enum_set = set(enums)

    def _alias_map(names: Set[str]) -> Dict[str, str]:
        buckets: Dict[str, Set[str]] = {}
        for full in names:
            if full.startswith("RE::"):
                stripped = full[4:]
                buckets.setdefault(stripped, set()).add(full)
            if "::" in full:
                leaf = full.rsplit("::", 1)[-1]
                if "<" not in leaf:
                    buckets.setdefault(leaf, set()).add(full)
        return {
            alias: next(iter(targets))
            for alias, targets in buckets.items()
            if len(targets) == 1 and alias not in names
        }

    return struct_set, _alias_map(struct_set), enum_set, _alias_map(enum_set)


def _split_top_level_commas(blob: str) -> List[str]:
    parts: List[str] = []
    da = dp = 0
    start = 0
    for i, ch in enumerate(blob):
        if ch == "<":
            da += 1
        elif ch == ">" and da > 0:
            da -= 1
        elif ch == "(":
            dp += 1
        elif ch == ")" and dp > 0:
            dp -= 1
        elif ch == "," and da == 0 and dp == 0:
            parts.append(blob[start:i].strip())
            start = i + 1
    tail = blob[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _find_param_parens(s: str) -> Tuple[int, int]:
    """Locate the function's outermost parameter-list ``( ... )``.

    Scans from the right to skip any ``(...)`` inside template arguments or
    ``operator()`` before the real parameter list.
    """
    # Strip trailing cv/ref/ptr64 qualifiers after the closing ')'
    end = len(s)
    trimmed = s.rstrip()
    while True:
        m = re.search(r"(?:\s+(?:const|volatile|__ptr64|__restrict)|(?:\s*&+))$", trimmed)
        if not m:
            break
        trimmed = trimmed[:m.start()].rstrip()
    if not trimmed.endswith(")"):
        return -1, -1
    close_idx = len(trimmed) - 1
    dp = 0
    for i in range(close_idx, -1, -1):
        ch = trimmed[i]
        if ch == ")":
            dp += 1
        elif ch == "(":
            dp -= 1
            if dp == 0:
                return i, close_idx
    return -1, -1


def _is_ctor_or_dtor(qname: str) -> bool:
    if not qname or "::" not in qname:
        return False
    # Split on last top-level '::'
    da = 0
    last_sep = -1
    for i in range(len(qname) - 1):
        ch = qname[i]
        if ch == "<":
            da += 1
        elif ch == ">" and da > 0:
            da -= 1
        elif ch == ":" and qname[i + 1] == ":" and da == 0:
            last_sep = i
    if last_sep < 0:
        return False
    owner = qname[:last_sep].rsplit("::", 1)[-1]
    leaf = qname[last_sep + 2:]
    if leaf.startswith("~") or leaf.startswith("`"):
        return True
    owner_base = owner.split("<", 1)[0].strip()
    leaf_base = leaf.split("<", 1)[0].strip()
    return bool(owner_base) and owner_base == leaf_base


def _resolve_type_expr(
    raw: str,
    struct_set: Set[str],
    struct_aliases: Dict[str, str],
    enum_set: Set[str],
    enum_aliases: Dict[str, str],
    pointer_size: int = 8,
    *,
    is_return: bool = False,
) -> Optional[str]:
    t = " ".join(raw.split()).strip()
    if not t:
        return None
    if _FUNC_PTR_RE.search(t):
        return "ptr"

    # Peel trailing pointer / reference / cv qualifiers (handles ``T *const &``,
    # ``T const * __ptr64``, ``T **``).
    ptr_depth = 0
    while True:
        t = re.sub(r"\s+(?:const|volatile|__ptr64|__restrict|__unaligned)$", "", t).strip()
        if t.endswith("&&"):
            ptr_depth += 1
            t = t[:-2].strip()
        elif t.endswith("*") or t.endswith("&"):
            ptr_depth += 1
            t = t[:-1].strip()
        else:
            break

    # Peel leading qualifiers & elaborated keywords
    while True:
        t2 = re.sub(r"^(?:const|volatile|__unaligned|__restrict)\s+", "", t).strip()
        t2 = _ELAB_PREFIX_RE.sub("", t2).strip()
        if t2 == t:
            break
        t = t2
    # Clean any interior ``const`` / ``volatile`` / ``__ptr64``
    t = " ".join(_QUAL_WORD_RE.sub("", t).split()).strip()

    # Check primitives first
    low = t.lower()
    if low in ("size_t", "uintptr_t", "ulong_ptr", "uint_ptr"):
        base_pipe = "u64" if pointer_size == 8 else "u32"
    elif low in ("ptrdiff_t", "intptr_t", "long_ptr", "int_ptr", "ssize_t"):
        base_pipe = "i64" if pointer_size == 8 else "i32"
    elif low in _PRIMITIVES_COMMON:
        base_pipe = _PRIMITIVES_COMMON[low]
    else:
        base_pipe = None

    if base_pipe is not None:
        if ptr_depth == 0:
            return base_pipe
        if ptr_depth == 1:
            return "ptr" if base_pipe in ("void", "ptr") else f"ptr:{base_pipe}"
        return "ptr"

    # Lookup struct / enum (exact or RE:: alias)
    norm_t = t.replace(", ", ",").replace(" *", "*").replace(" &", "&")
    while "> >" in norm_t:
        norm_t = norm_t.replace("> >", ">>")
    for cand in (t, norm_t):
        if cand in struct_set:
            s_name = cand
            return f"ptr:struct:{s_name}" if ptr_depth == 1 else (
                "ptr" if ptr_depth > 1 else f"struct:{s_name}"
            )
        if cand in struct_aliases:
            s_name = struct_aliases[cand]
            return f"ptr:struct:{s_name}" if ptr_depth == 1 else (
                "ptr" if ptr_depth > 1 else f"struct:{s_name}"
            )
        if cand in enum_set:
            e_name = cand
            return f"ptr:enum:{e_name}" if ptr_depth == 1 else (
                "ptr" if ptr_depth > 1 else f"enum:{e_name}"
            )
        if cand in enum_aliases:
            e_name = enum_aliases[cand]
            return f"ptr:enum:{e_name}" if ptr_depth == 1 else (
                "ptr" if ptr_depth > 1 else f"enum:{e_name}"
            )

    # Unknown pointer/reference type: exact pointer ABI width -> safe generic ptr!
    if ptr_depth >= 1:
        return "ptr"
    # Unknown by-value aggregate: fail closed (never guess ABI layout size)
    return None


def _strip_param_name(param_expr: str) -> Tuple[str, str]:
    """Split optional trailing identifier name from a parameter declaration."""
    p = param_expr.strip()
    if not p or p == "...":
        return p, ""
    if _FUNC_PTR_RE.search(p):
        return p, ""
    # MSVC undname output normally omits parameter names, so guard strictly
    # against splitting keywords like ``const``, ``int``, ``long``, ``short``.
    da = dp = 0
    last_sp = -1
    for i in range(len(p) - 1, -1, -1):
        ch = p[i]
        if ch == ">":
            da += 1
        elif ch == "<" and da > 0:
            da -= 1
        elif ch == ")":
            dp += 1
        elif ch == "(" and dp > 0:
            dp -= 1
        elif ch.isspace() and da == 0 and dp == 0:
            last_sp = i
            break
    if last_sp < 0:
        return p, ""
    tail = p[last_sp + 1:]
    reserved = {
        "const", "volatile", "char", "short", "int", "long", "signed", "unsigned",
        "float", "double", "void", "bool", "__int8", "__int16", "__int32", "__int64",
        "__ptr64", "__restrict", "wchar_t", "class", "struct", "enum", "union",
    }
    if re.fullmatch(r"[A-Za-z_]\w*", tail) and tail.lower() not in reserved:
        prefix = p[:last_sp].rstrip()
        if prefix and prefix[-1] in "*&>":
            return prefix, tail
    return p, ""


def parse_msvc_prototype(
    prototype: str,
    struct_set: Set[str],
    struct_aliases: Dict[str, str],
    enum_set: Set[str],
    enum_aliases: Dict[str, str],
    *,
    pointer_size: int = 8,
) -> Optional[list]:
    """Parse an MSVC undecorated C++ prototype into a Ghidra ``sd`` descriptor."""
    if not prototype or "(" not in prototype or ")" not in prototype:
        return None
    s = " ".join(prototype.split()).strip()
    if s.startswith("[thunk]:"):
        return None

    has_access = bool(re.match(r"^(?:public|protected|private):\s*", s))
    s = _ACCESS_RE.sub("", s).strip()

    is_static = False
    while True:
        if s.startswith("static "):
            is_static = True
            s = s[7:].strip()
        elif s.startswith("virtual "):
            s = s[8:].strip()
        elif s.startswith("inline "):
            s = s[7:].strip()
        elif s.startswith("explicit "):
            s = s[9:].strip()
        elif s.startswith('extern "C" '):
            is_static = True
            s = s[11:].strip()
        else:
            break

    open_p, close_p = _find_param_parens(s)
    if open_p <= 0 or close_p <= open_p:
        return None

    head = s[:open_p].strip()
    params_blob = s[open_p + 1:close_p].strip()

    # Locate the calling convention separating return type from qualified name.
    # For constructors/destructors (no return type), ``__cdecl`` starts ``head``.
    cc_matches = list(_CALLCONV_RE.finditer(head))
    ret_raw = ""
    qname = ""
    if cc_matches:
        # Use the last top-level calling convention (outside template ``<>``)
        top_cc = None
        for m in cc_matches:
            prefix = head[:m.start()]
            if prefix.count("<") == prefix.count(">"):
                top_cc = m
        if top_cc is None:
            return None
        ret_raw = head[:top_cc.start()].strip()
        qname = head[top_cc.end():].strip()
    else:
        # No calling convention: require an explicit return type OR ctor/dtor
        da = 0
        split_at = -1
        for i in range(len(head) - 1, -1, -1):
            ch = head[i]
            if ch == ">":
                da += 1
            elif ch == "<" and da > 0:
                da -= 1
            elif ch.isspace() and da == 0:
                split_at = i
                break
        if split_at < 0:
            qname = head
            ret_raw = ""
        else:
            ret_raw = head[:split_at].strip()
            qname = head[split_at + 1:].strip()

    if not qname:
        return None
    # Skip C++ conversion operators (`operator bool`, `operator char const *`)
    if "operator " in qname and not re.search(r"operator\s+(?:new|delete)\b", qname):
        return None

    if not ret_raw:
        if _is_ctor_or_dtor(qname):
            # MSVC deleting destructors return ``this`` (void *) in RAX;
            # ordinary constructors/destructors return void.
            ret_pipe = "ptr" if "deleting_destructor" in qname else "void"
        else:
            # Return-less PDB signature (e.g. ``Foo::Bar(int)``): fail closed!
            return None
    else:
        ret_pipe = _resolve_type_expr(
            ret_raw, struct_set, struct_aliases, enum_set, enum_aliases,
            pointer_size=pointer_size, is_return=True,
        )
        if ret_pipe is None:
            return None

    # Free function without ``::`` or static member -> is_static = 1
    if "::" not in qname:
        is_static = True
    elif not has_access and not is_static and not _is_ctor_or_dtor(qname):
        # Free function in a namespace (e.g. ``void __cdecl BSUtilities::Foo(...)``)
        # has no ``public:/protected:/private:`` access specifier in MSVC undname!
        is_static = True

    params: List[List[str]] = []
    varargs = False
    if params_blob and params_blob != "void":
        for idx, raw_p in enumerate(_split_top_level_commas(params_blob)):
            if raw_p == "...":
                varargs = True
                continue
            ptype_raw, pname = _strip_param_name(raw_p)
            ptype_pipe = _resolve_type_expr(
                ptype_raw, struct_set, struct_aliases, enum_set, enum_aliases,
                pointer_size=pointer_size,
            )
            if ptype_pipe is None:
                return None
            params.append([pname or f"p{idx}", ptype_pipe])

    if varargs:
        return [ret_pipe, params, 1 if is_static else 0, None, True]
    return [ret_pipe, params, 1 if is_static else 0]
