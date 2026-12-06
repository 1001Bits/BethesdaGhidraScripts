# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
r"""Name the Lua C functions an executable registers through ``luaL_Reg`` tables.

A ``luaL_Reg`` table is an array of ``{const char *name, lua_CFunction func}``
records ended by ``{NULL, NULL}``.  In an x64 image it is a run of 16-byte
records in ``.rdata`` or ``.data``, each holding a pointer to an identifier
string and a pointer into code.  The table says which name scripts call the
function by; this tool works out whose name it is:

* standard library tables (``string``, ``math``, ``io`` and so on) by their
  Lua 5.1 function names, named ``Lua::<library>::<name>``; the table of
  libraries to open names its functions ``luaopen_<library>``;
* class method tables by an API document listing each class's methods, such
  as the ``ESOUIDocumentation.txt`` of the esoui repository for Elder Scrolls
  Online (its "Object API" section), named ``Lua::<class>::<method>``.

A class table holds the class's own methods and a copy of every inherited
one, so a class is matched as the most specific documented class whose
methods the table holds; a class without own methods (a plain subclass) takes
the table the others leave, and a table holding only some of a class's
methods takes that class when no other table did.  Tables matching nothing
are left out, as is a function found in more than one table.

Reads the executable only.  Writes a ``bgs-name-table v1`` CSV for
``apply_name_table.py``::

    py -3.12 scripts/core/lua_reg_names.py exes/eso/live/eso64.exe \
        --api-doc exes/eso/live/ESOUIDocumentation.txt --out-dir build/name_tables

Without ``--api-doc`` the document beside the executable is used, if any.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

API_DOC_NAME = "ESOUIDocumentation.txt"
IDENT_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{0,95}\Z")
MIN_ENTRIES = 3
LIBRARY_SHARE = 0.6        # share of a table's names that are one standard library's
CLASS_COVERAGE = 0.75      # share of a documented class's methods a table must hold
TABLE_COVERAGE = 0.9       # ... or share of a table's methods one documented class must hold

# Lua 5.1 standard library tables (lbaselib.c, ltablib.c, lstrlib.c, ...).
LIBRARIES = {
    "base": {"assert", "collectgarbage", "dofile", "error", "gcinfo", "getfenv", "getmetatable",
             "loadfile", "load", "loadstring", "newproxy", "next", "pcall", "print", "rawequal", "rawget",
             "rawset", "select", "setfenv", "setmetatable", "tonumber", "tostring", "type",
             "unpack", "xpcall"},
    "coroutine": {"create", "resume", "running", "status", "wrap", "yield"},
    "table": {"concat", "foreach", "foreachi", "getn", "maxn", "insert", "remove", "setn", "sort"},
    "string": {"byte", "char", "dump", "find", "format", "gfind", "gmatch", "gsub", "len",
               "lower", "match", "rep", "reverse", "sub", "upper"},
    "math": {"abs", "acos", "asin", "atan2", "atan", "ceil", "cosh", "cos", "deg", "exp",
             "floor", "fmod", "frexp", "ldexp", "log10", "log", "max", "min", "modf", "pow",
             "rad", "random", "randomseed", "sinh", "sin", "sqrt", "tanh", "tan"},
    "io": {"close", "flush", "input", "lines", "open", "output", "popen", "read", "tmpfile",
           "type", "write"},
    "file": {"close", "flush", "lines", "read", "seek", "setvbuf", "write", "__gc", "__tostring"},
    "os": {"clock", "date", "difftime", "execute", "exit", "getenv", "remove", "rename",
           "setlocale", "time", "tmpname"},
    "debug": {"debug", "getfenv", "gethook", "getinfo", "getlocal", "getmetatable",
              "getregistry", "getupvalue", "setfenv", "sethook", "setlocal", "setmetatable",
              "setupvalue", "traceback"},
    "package": {"module", "require", "loadlib", "seeall"},
}
OPEN_NAMES = {"base", "package", "table", "io", "os", "string", "math", "debug", "coroutine",
              "bit", "jit", "ffi", "utf8"}


def pe_image(data):
    """``(image base, sections)``; sections = [(name, rva, raw size, raw offset, flags)]."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsections = struct.unpack_from("<H", data, pe + 6)[0]
    opt = struct.unpack_from("<H", data, pe + 20)[0]
    base = struct.unpack_from("<Q", data, pe + 48)[0]
    sections = []
    for index in range(nsections):
        off = pe + 24 + opt + index * 40
        name = data[off:off + 8].split(b"\0", 1)[0].decode("latin1")
        _vsize, rva, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        flags = struct.unpack_from("<I", data, off + 36)[0]
        sections.append((name, rva, raw_size, raw_ptr, flags))
    return base, sections


def find_tables(data, base, sections, min_entries=MIN_ENTRIES):
    """``[(rva, [(name, function rva)], trailer)]`` of the ``luaL_Reg`` tables.

    ``trailer`` is the identifier the pointer after the end record points to, if
    any: some tables are followed by their class name."""
    def offset(rva):
        for _n, start, size, raw, _f in sections:
            if start <= rva < start + size:
                return raw + rva - start
        return None

    code = [(start, start + size) for _n, start, size, _r, flags in sections if flags & 0x20000000]
    names = {}

    def identifier(pointer):
        rva = pointer - base
        if rva in names:
            return names[rva]
        text = None
        if 0 < rva < 1 << 31 and not any(a <= rva < b for a, b in code):
            off = offset(rva)
            if off is not None:
                end = data.find(b"\0", off, off + 97)
                if end > off and IDENT_RE.match(data[off:end]):
                    text = data[off:end].decode("ascii")
        names[rva] = text
        return text

    def is_code(pointer):
        return any(a <= pointer - base < b for a, b in code)

    tables = []
    for name, start, size, raw, flags in sections:
        if flags & 0x20000000 or name in (".pdata", ".reloc", ".rsrc"):
            continue
        off, end = raw, raw + size - 16
        while off < end:
            entries, at = [], off
            while at < end:
                pointer, function = struct.unpack_from("<QQ", data, at)
                text = identifier(pointer) if pointer else None
                if text is None or not is_code(function):
                    break
                entries.append((text, function - base))
                at += 16
            if len(entries) >= min_entries and struct.unpack_from("<QQ", data, at) == (0, 0):
                trailer = identifier(struct.unpack_from("<Q", data, at + 16)[0]) \
                    if at + 24 <= raw + size else None
                tables.append((start + off - raw, entries, trailer))
                off = at + 16
            else:
                off += 8
    return tables


def read_api_doc(path):
    """``{class: set of method names}`` from the "Object API" section of an esoui document."""
    classes, current, in_objects = {}, None, False
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("h2. "):
            in_objects = line.strip() == "h2. Object API"
            current = None
        elif in_objects and line.startswith("h3. "):
            current = line[4:].strip()
            classes.setdefault(current, set())
        elif in_objects and current and line.startswith("* "):
            m = re.match(r"\* ([A-Za-z_][A-Za-z0-9_]*)\(", line)
            if m:
                classes[current].add(m.group(1))
    return classes


def _jaccard(a, b):
    return len(a & b) / len(a | b) if a or b else 0.0


def classify(tables, doc_classes):
    """``{table index: (kind, name)}``; kind is "library", "open" or "class"."""
    owners = {}
    rest = []
    for index, (_rva, entries, _trailer) in enumerate(tables):
        methods = {name for name, _f in entries}
        if sum(name in OPEN_NAMES for name in methods) >= max(2, 0.6 * len(methods)):
            owners[index] = ("open", None)
            continue
        share, _jac, library = max((len(methods & names) / len(methods), _jaccard(methods, names), lib)
                                   for lib, names in LIBRARIES.items())
        if share >= LIBRARY_SHARE and len(methods & LIBRARIES[library]) >= MIN_ENTRIES:
            owners[index] = ("library", library)
        else:
            rest.append(index)
    if not doc_classes:
        return owners
    method_sets = {i: {name for name, _f in tables[i][1]} for i in rest}
    candidates = {i: [c for c, d in doc_classes.items()
                      if d and len(d & method_sets[i]) >= CLASS_COVERAGE * len(d)] for i in rest}
    spread = collections.Counter(c for cs in candidates.values() for c in cs)
    picks = {}
    for i in rest:
        if candidates[i]:
            picks[i] = min(candidates[i], key=lambda c: (spread[c], -len(doc_classes[c] & method_sets[i])))
    by_class = collections.defaultdict(list)
    for i, c in picks.items():
        by_class[c].append(i)
    taken = set()
    contested = []
    for c, indexes in by_class.items():
        if len(indexes) == 1:
            owners[indexes[0]] = ("class", c)
            taken.add(c)
            continue
        # The class's own table holds the fewest methods; tables holding exactly as
        # many are plain subclasses, told apart below.
        fewest = min(len(method_sets[i]) for i in indexes)
        smallest = [i for i in indexes if len(method_sets[i]) == fewest]
        if len(smallest) == 1:
            owners[smallest[0]] = ("class", c)
            taken.add(c)
        contested += [(i, c) for i in indexes if owners.get(i) is None]
    # A documented class without own methods is a plain subclass: it takes a
    # contested table that its name follows.
    empty = {c for c, d in doc_classes.items() if not d} - taken
    for i, c in contested:
        trailer = tables[i][2]
        if trailer in empty:
            owners[i] = ("class", trailer)
            empty.discard(trailer)
    for i, c in contested:
        if i not in owners and c not in taken and sum(1 for j, k in contested if k == c and j not in owners) == 1:
            owners[i] = ("class", c)
            taken.add(c)
    # A class registering only part of its documented methods here: a table whose
    # methods all belong to one class that no other table took.
    taken = {name for kind, name in owners.values() if kind == "class"}
    ambiguous = {i for i, _c in contested}
    for i in rest:
        if i in owners or i in ambiguous:
            continue
        holders = [c for c, d in doc_classes.items()
                   if c not in taken and len(d & method_sets[i]) >= TABLE_COVERAGE * len(method_sets[i])]
        if len(holders) == 1:
            owners[i] = ("class", holders[0])
            taken.add(holders[0])
    return owners


def rows_for(tables, owners):
    """``(rows, stats)``: one ``(rva, name, "func", evidence)`` per named function."""
    found = collections.defaultdict(list)
    for index, (rva, entries, _trailer) in enumerate(tables):
        owner = owners.get(index)
        if owner is None:
            continue
        kind, name = owner
        for method, function in entries:
            full = "luaopen_" + method if kind == "open" else "Lua::{}::{}".format(name, method)
            found[function].append((full, rva))
    stats = collections.Counter()
    names = collections.Counter(entries[0][0] for entries in found.values() if len(entries) == 1)
    rows = []
    for function, entries in sorted(found.items()):
        if len(entries) > 1:
            stats["in-several-tables"] += 1
            continue
        full, table = entries[0]
        if names[full] > 1:
            stats["name-twice"] += 1
            continue
        rows.append((function, full, "func", "luaL_Reg table @0x{:X}".format(table)))
    stats["named"] = len(rows)
    return rows, stats


def scan(path, api_doc=None):
    """``(sha256, tables, owners, rows, stats)`` for one x64 executable."""
    data = Path(path).read_bytes()
    base, sections = pe_image(data)
    tables = find_tables(data, base, sections)
    doc_classes = read_api_doc(api_doc) if api_doc else {}
    owners = classify(tables, doc_classes)
    rows, stats = rows_for(tables, owners)
    stats["tables"] = len(tables)
    stats["tables-named"] = len(owners)
    return hashlib.sha256(data).hexdigest(), tables, owners, rows, stats


def main(argv=None):
    from apply_name_table import write_table
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("exe", type=Path)
    ap.add_argument("--api-doc", type=Path,
                    help="class method document (default: {} beside the exe, if any)".format(API_DOC_NAME))
    ap.add_argument("--out-dir", type=Path, default=REPO / "build" / "name_tables")
    ap.add_argument("--list", action="store_true", help="print every table and its owner")
    args = ap.parse_args(argv)
    api_doc = args.api_doc
    if api_doc is None and (args.exe.parent / API_DOC_NAME).is_file():
        api_doc = args.exe.parent / API_DOC_NAME
    sha256, tables, owners, rows, stats = scan(args.exe, api_doc)
    if args.list:
        for index, (rva, entries, trailer) in enumerate(tables):
            kind, name = owners.get(index, ("-", None))
            print("0x{:08X} {:4d} {:8s} {:32s} first={} trailer={}".format(
                rva, len(entries), kind, name or "", entries[0][0], trailer))
    out = args.out_dir / sha256[:12] / "lua_reg.csv"
    write_table(out, sha256, "lua_reg", "lua_reg_names.py luaL_Reg tables"
                + (" with " + api_doc.name if api_doc else ""), rows)
    print("{} tables, {} named; {} functions named, {} in several tables -> {}".format(
        stats["tables"], stats["tables-named"], stats["named"], stats["in-several-tables"], out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
