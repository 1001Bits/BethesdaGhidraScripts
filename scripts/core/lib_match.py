# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
r"""Name an x64 PE's functions after byte-identical functions in static libraries.

A game links third-party code (physics, audio, crypto, compression, the C++
runtime) from static libraries.  Each COFF object in a ``.lib`` keeps its
functions' bytes, relocations and names, so a function the linker copied into
the executable has the same bytes except for the relocated fields.

For every function in the given libraries (``.lib`` or ``.obj`` files, or
``.zip`` archives holding them) the relocated bytes are masked, and a linker
``.pdata`` function of the PE with the same length and the same unmasked bytes
is looked for.  A match is kept only when it is unique both ways: one PE
function for the library body and one name for the PE function.  Bodies with
fewer than ``--min-bytes`` bytes that are not relocated match too much and are
ignored.  Leaf functions have no ``.pdata`` entry; ``--starts`` adds
function starts and sizes from elsewhere (``rva,size`` CSV).

Writes a ``bgs-name-table v1`` CSV for ``apply_name_table.py`` and prints, per
library, how many of its functions matched, which shows the library version
the executable was linked with.

    py -3.12 scripts/core/lib_match.py exes/eso/live/eso64.exe --source havok2018 \
        --lib C:/Havok/hk2018.zip --member-glob "*/release/*.lib" --out-dir build/name_tables
"""
from __future__ import annotations

import argparse
import collections
import fnmatch
import hashlib
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_SCN_CNT_CODE = 0x20
IMAGE_SCN_LNK_NRELOC_OVFL = 0x01000000
BIGOBJ_CLASS_ID = bytes.fromhex("C7A1BAD1EEBAA94BAF20FAF66AA4DCB8")
# Bytes each AMD64 relocation type rewrites.
RELOC_SIZE = {1: 8, 2: 4, 3: 4, 4: 4, 5: 4, 6: 4, 7: 4, 8: 4, 9: 4, 0xA: 2, 0xB: 4,
              0xC: 1, 0xD: 4, 0xE: 4, 0x10: 4}
CALLING_CONVENTIONS = ("__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall",
                       "__clrcall")
UNDNAME = REPO / "tools" / "llvm" / "bin" / "llvm-undname.exe"


class LibFunction:
    __slots__ = ("name", "origin", "size", "mask", "key")

    def __init__(self, name, origin, size, mask, key):
        self.name, self.origin, self.size, self.mask, self.key = name, origin, size, mask, key


# ---------------------------------------------------------------------------
# COFF archives and objects
# ---------------------------------------------------------------------------

def archive_members(data):
    """``(member name, bytes)`` of each object in a ``!<arch>`` library."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not a COFF archive")
    pos, longnames = 8, b""
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        name = header[:16].decode("latin1").rstrip()
        size = int(header[48:58].decode("ascii").strip() or 0)
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name == "//":
            longnames = body
        elif name == "/" or name.startswith("/<"):
            continue                                  # linker members
        elif name.startswith("/") and name[1:].isdigit():
            start = int(name[1:])
            end = min(i for i in (longnames.find(b"\0", start), longnames.find(b"\n", start),
                                  len(longnames)) if i >= 0)
            yield longnames[start:end].decode("latin1"), body
        else:
            yield name.rstrip("/"), body


def object_functions(data):
    """``(symbol name, bytes, masked offsets)`` of each function in one COFF object.

    Import objects, LTCG (IL) objects and non-AMD64 objects yield nothing."""
    if len(data) < 20:
        return
    sig1, sig2 = struct.unpack_from("<HH", data, 0)
    if sig1 == 0 and sig2 == 0xFFFF:
        version, machine = struct.unpack_from("<HH", data, 4)
        if version < 2 or data[12:28] != BIGOBJ_CLASS_ID or machine != IMAGE_FILE_MACHINE_AMD64:
            return                                    # import, LTCG or other anonymous object
        nsections, symtab, nsymbols = struct.unpack_from("<III", data, 44)
        section_table, sym_size, sec_fmt = 56, 20, "<8sIhHBB"
    else:
        machine, nsections, _ts, symtab, nsymbols, opt_size, _ch = struct.unpack_from(
            "<HHIIIHH", data, 0)
        if machine != IMAGE_FILE_MACHINE_AMD64:
            return
        section_table, sym_size, sec_fmt = 20 + opt_size, 18, None
    strings = symtab + nsymbols * sym_size

    def symbol_name(raw):
        if raw[:4] == b"\0\0\0\0":
            offset = struct.unpack_from("<I", raw, 4)[0]
            end = data.find(b"\0", strings + offset)
            return data[strings + offset:end].decode("latin1")
        return raw.split(b"\0", 1)[0].decode("latin1")

    sections = []
    for index in range(nsections):
        off = section_table + index * 40
        (_name, _vsize, _va, raw_size, raw_ptr, reloc_ptr, _ln, nrelocs, _nln,
         characteristics) = struct.unpack_from("<8sIIIIIIHHI", data, off)
        if characteristics & IMAGE_SCN_LNK_NRELOC_OVFL and nrelocs == 0xFFFF:
            nrelocs = struct.unpack_from("<I", data, reloc_ptr)[0]
            reloc_ptr += 10
            nrelocs -= 1
        sections.append((raw_size, raw_ptr, reloc_ptr, nrelocs, characteristics))

    symbols = collections.defaultdict(list)            # section index -> [(value, name)]
    index = 0
    while index < nsymbols:
        off = symtab + index * sym_size
        raw = data[off:off + 8]
        if sym_size == 20:
            value, section, sym_type, storage, naux = struct.unpack_from("<IiHBB", data, off + 8)
        else:
            value, section, sym_type, storage, naux = struct.unpack_from("<IhHBB", data, off + 8)
        index += 1 + naux
        if section <= 0 or storage not in (2, 3) or (sym_type >> 4) != 2:
            continue
        name = symbol_name(raw)
        if name.startswith((".", "$")):
            continue
        symbols[section - 1].append((value, name))

    for section, entries in symbols.items():
        if section >= len(sections):
            continue
        raw_size, raw_ptr, reloc_ptr, nrelocs, characteristics = sections[section]
        if not characteristics & IMAGE_SCN_CNT_CODE or not raw_ptr:
            continue
        body = data[raw_ptr:raw_ptr + raw_size]
        masked = set()
        for r in range(nrelocs):
            at, _sym, rtype = struct.unpack_from("<IIH", data, reloc_ptr + r * 10)
            masked.update(range(at, at + RELOC_SIZE.get(rtype, 0)))
        entries = sorted(set(entries))
        for k, (start, name) in enumerate(entries):
            end = entries[k + 1][0] if k + 1 < len(entries) else raw_size
            if end > start:
                yield name, body[start:end], {m - start for m in masked if start <= m < end}


def masked_key(code, offsets):
    """``(mask, key)`` as integers: the code with its relocated bytes zeroed."""
    mask = bytearray(b"\xff" * len(code))
    for offset in offsets:
        mask[offset] = 0
    mask_int = int.from_bytes(bytes(mask), "little")
    return mask_int, int.from_bytes(code, "little") & mask_int


def read_libraries(paths, member_glob="*.lib", min_bytes=24):
    """Every function of the given libraries; ``(functions, per-library counts)``.

    A body needs ``min_bytes`` bytes that are not relocated: a stub that is
    mostly addresses matches any stub of the same shape."""
    functions, counts = [], collections.Counter()

    def take(origin, blob):
        members = archive_members(blob) if blob.startswith(b"!<arch>\n") else [(origin, blob)]
        for member, data in members:
            for name, code, offsets in object_functions(data):
                if len(code) - len(offsets) < min_bytes:
                    continue
                mask, key = masked_key(code, offsets)
                functions.append(LibFunction(name, origin, len(code), mask, key))
                counts[origin] += 1

    for path in paths:
        path = Path(path)
        if path.suffix.lower() == ".zip":
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if fnmatch.fnmatch(info.filename.lower(), member_glob.lower()):
                        take(info.filename, archive.read(info))
        else:
            take(path.name, path.read_bytes())
    return functions, counts


# ---------------------------------------------------------------------------
# The executable
# ---------------------------------------------------------------------------

def pe_functions(path, extra_starts=()):
    """``(sha256, image reader, [(rva, size)])``: ``.pdata`` primaries plus extra starts."""
    data = Path(path).read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    machine, nsections = struct.unpack_from("<HH", data, pe + 4)
    opt = struct.unpack_from("<H", data, pe + 20)[0]
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise ValueError("{} is not an x64 executable".format(path))
    exc_rva, exc_size = struct.unpack_from("<II", data, pe + 24 + 112 + 3 * 8)
    sections = []
    for index in range(nsections):
        off = pe + 24 + opt + index * 40
        _vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((va, raw_size, raw_ptr))

    def read(rva, size):
        for va, raw_size, raw_ptr in sections:
            if va <= rva and rva + size <= va + raw_size:
                return data[raw_ptr + rva - va:raw_ptr + rva - va + size]
        return None

    functions = {}
    table = read(exc_rva, exc_size) or b""
    for off in range(0, len(table) - 11, 12):
        begin, end, unwind = struct.unpack_from("<III", table, off)
        if not begin or end <= begin or unwind & 1:
            continue
        info = read(unwind, 1)
        if info and (info[0] >> 3) & 4:
            continue                                  # chained fragment, not a start
        functions[begin] = end - begin
    for rva, size in extra_starts:
        functions.setdefault(rva, size)
    return sha256, read, sorted(functions.items())


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def match(lib_functions, pe_list, read, max_copies=1):
    """``(names, stats)``: ``names`` = {rva: (name, LibFunction)} of unique matches."""
    index = collections.defaultdict(lambda: collections.defaultdict(dict))
    for function in lib_functions:
        bucket = index[function.size][function.mask]
        bucket.setdefault(function.key, []).append(function)
    hits = collections.defaultdict(list)               # rva -> [LibFunction]
    seen_by_body = collections.defaultdict(set)        # (size, mask, key) -> {rva}
    for rva, size in pe_list:
        masks = index.get(size)
        if not masks:
            continue
        code = read(rva, size)
        if code is None:
            continue
        value = int.from_bytes(code, "little")
        for mask, keys in masks.items():
            found = keys.get(value & mask)
            if found:
                hits[rva].extend(found)
                seen_by_body[(size, mask, value & mask)].add(rva)
    names, stats = {}, collections.Counter()
    for rva, found in hits.items():
        distinct = {f.name for f in found}
        if len(distinct) != 1:
            stats["ambiguous-name"] += 1
            continue
        f = found[0]
        if len(seen_by_body[(f.size, f.mask, f.key)]) > max_copies:
            stats["ambiguous-body"] += 1
            continue
        names[rva] = (f.name, f)
        stats["matched"] += 1
    return names, stats


def _parameters_open(text):
    """Index of the ``(`` that opens the parameter list of a demangled function."""
    end = len(text)
    for suffix in (" __ptr64", " const", " volatile", " &&", " &"):
        while text[:end].endswith(suffix):
            end -= len(suffix)
    if not text[:end].endswith(")"):
        return -1
    depth = 0
    for i in range(end - 1, -1, -1):
        if text[i] == ")":
            depth += 1
        elif text[i] == "(":
            depth -= 1
            if depth == 0:
                return i
    return -1


def qualified_name(demangled):
    """``Scope::name`` from llvm-undname output; None when it is not a function."""
    open_at = _parameters_open(demangled)
    if open_at < 0:
        return None
    head = demangled[:open_at]
    cut = max(head.rfind(cc + " ") for cc in CALLING_CONVENTIONS)
    if cut < 0:
        return None
    name = head[head.index(" ", cut) + 1:].strip()
    return name.replace(" ", "_") if name else None


def demangle(names, undname=UNDNAME):
    """{decorated: qualified} for MSVC-decorated names; plain C names map to themselves."""
    out = {name: name for name in names if not name.startswith("?")}
    decorated = sorted(name for name in names if name.startswith("?"))
    if decorated:
        # llvm-undname echoes each input line, then prints its demangling (errors
        # go to stderr), then a blank line.
        result = subprocess.run([str(undname)], input="\n".join(decorated) + "\n",
                                capture_output=True, text=True)
        wanted, current = set(decorated), None
        for line in result.stdout.splitlines():
            text = line.strip()
            if text in wanted:
                current = text
            elif text and current:
                out[current] = qualified_name(_ghidra_spelling(text))
                current = None
    return out


def _ghidra_spelling(text):
    """Spell special members the way Ghidra's demangler does."""
    return (text.replace("`scalar deleting dtor'", "`scalar_deleting_destructor'")
                .replace("`vector deleting dtor'", "`vector_deleting_destructor'"))


def write_rows(names, demangled):
    rows, dropped = [], 0
    for rva, (decorated, function) in sorted(names.items()):
        name = demangled.get(decorated)
        if not name:
            dropped += 1
            continue
        evidence = "lib={} bytes={} sym={}".format(function.origin, function.size, decorated)
        rows.append((rva, name, "func", evidence))
    return rows, dropped


def read_starts(path):
    starts = []
    for line in Path(path).read_text().splitlines():
        parts = line.strip().split(",")
        if len(parts) >= 2 and parts[0].lower().startswith("0x"):
            starts.append((int(parts[0], 16), int(parts[1], 0)))
    return starts


def main(argv=None):
    from apply_name_table import write_table
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("exe", type=Path)
    ap.add_argument("--lib", action="append", required=True, type=Path,
                    help=".lib, .obj or .zip (repeatable)")
    ap.add_argument("--member-glob", default="*.lib",
                    help="libraries to read inside a .zip (default *.lib)")
    ap.add_argument("--source", required=True, help="table tag, e.g. havok2018")
    ap.add_argument("--min-bytes", type=int, default=24)
    ap.add_argument("--starts", type=Path, help="extra function starts: rva,size CSV")
    ap.add_argument("--out-dir", type=Path, default=REPO / "build" / "name_tables")
    args = ap.parse_args(argv)

    lib_functions, per_lib = read_libraries(args.lib, args.member_glob, args.min_bytes)
    sha256, read, pe_list = pe_functions(
        args.exe, read_starts(args.starts) if args.starts else ())
    names, stats = match(lib_functions, pe_list, read)
    demangled = demangle({decorated for decorated, _f in names.values()})
    rows, dropped = write_rows(names, demangled)
    out = args.out_dir / sha256[:12] / "lib_{}.csv".format(args.source)
    write_table(out, sha256, "lib_" + args.source,
                "lib_match.py {} libraries, {} functions, min {} bytes".format(
                    len(per_lib), len(lib_functions), args.min_bytes), rows)
    matched_per_lib = collections.Counter(f.origin for _n, f in names.values())
    for origin, total in sorted(per_lib.items(), key=lambda kv: -matched_per_lib[kv[0]]):
        if matched_per_lib[origin] or total > 500:
            print("  {:>6} of {:>6} matched  {}".format(matched_per_lib[origin], total, origin))
    print("{} PE functions; {} named, {} ambiguous names, {} ambiguous bodies, {} not "
          "demangled -> {}".format(len(pe_list), len(rows), stats["ambiguous-name"],
                                  stats["ambiguous-body"], dropped, out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
