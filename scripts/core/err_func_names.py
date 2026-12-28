# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
r"""Name functions after the function name they pass to an error or log report.

OpenSSL 3 and later raise every error with ``ERR_set_debug(OPENSSL_FILE,
OPENSSL_LINE, OPENSSL_FUNC)``: the source file and ``__func__`` of the function
raising it.  Other libraries' log macros do the same with ``__FILE__`` and
``__FUNCTION__``.  In x64 code both strings are loaded with RIP-relative
``lea`` instructions a few bytes apart, so a ``lea`` of a source-file string
next to a ``lea`` of an identifier string names the function that holds them.

The holder is the linker ``.pdata`` function, a split-off fragment counting for
the function it belongs to.  A function is named only when every report in it
gives the same name, and only when no other function gives that name too:
a name in several functions comes from an inlined function and names none of
them.

Reads the executable only.  Writes a ``bgs-name-table v1`` CSV for
``apply_name_table.py``::

    py -3.12 scripts/core/err_func_names.py exes/eso/live/eso64.exe --out-dir build/name_tables
"""
from __future__ import annotations

import argparse
import bisect
import collections
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

FILE_RE = re.compile(rb"(?:^|(?<=\x00))([\x20-\x7e]{1,200}?\.(?:c|cc|cpp|cxx))\x00")
IDENT_RE = re.compile(rb"(?:^|(?<=\x00))([A-Za-z_][A-Za-z0-9_]{2,63}(?:::[A-Za-z_~][A-Za-z0-9_]{0,63}){0,4})\x00")
LEA_RIP_RE = re.compile(rb"[\x48\x4C]\x8D[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]")
WINDOW_BYTES = 40        # file and function strings are loaded within this many bytes
WINDOW_LEAS = 3          # ... and within this many other string loads


def strings_by_rva(sections, data):
    """``(files, identifiers)``: {rva: text} of source-file and identifier strings."""
    files, idents = {}, {}
    for name, va, raw_size, raw_ptr, characteristics in sections:
        if characteristics & 0x20000000 or not raw_size or name in (".pdata", ".reloc", ".rsrc"):
            continue
        blob = data[raw_ptr:raw_ptr + raw_size]
        for m in FILE_RE.finditer(blob):
            files[va + m.start(1)] = m.group(1).decode("ascii")
        for m in IDENT_RE.finditer(blob):
            idents[va + m.start(1)] = m.group(1).decode("ascii")
    return files, idents


def string_loads(text_va, text, files, idents):
    """``[(rva, 'f'|'i', text)]`` of RIP-relative ``lea`` loads of those strings."""
    loads = []
    for m in LEA_RIP_RE.finditer(text):
        at = m.start()
        if at + 7 > len(text):
            break
        target = text_va + at + 7 + struct.unpack_from("<i", text, at + 3)[0]
        if target in files:
            loads.append((text_va + at, "f", files[target]))
        elif target in idents:
            loads.append((text_va + at, "i", idents[target]))
    return loads


def reports(loads):
    """``[(rva of the file load, file, function name)]``: one per report."""
    out = []
    for k, (at, kind, value) in enumerate(loads):
        if kind != "f":
            continue
        near = [(abs(at2 - at), value2) for at2, kind2, value2
                in loads[max(0, k - WINDOW_LEAS):k + WINDOW_LEAS + 1]
                if kind2 == "i" and abs(at2 - at) <= WINDOW_BYTES]
        if near:
            best_dist = min(dist for dist, _val in near)
            closest = {val for dist, val in near if dist == best_dist}
            if len(closest) == 1:
                out.append((at, value, next(iter(closest))))
    return out


class Owners:
    """The ``.pdata`` function holding an address; fragments map to their function."""

    def __init__(self, runtime_functions):
        rows = sorted((r["begin_rva"], r["end_rva"], r.get("unwind") or {})
                      for r in runtime_functions)
        self.begins = [b for b, _e, _u in rows]
        self.rows = rows
        self.parent = {b: u["chained"]["begin_rva"] for b, _e, u in rows if "chained" in u}

    def primary(self, begin):
        seen = set()
        while begin in self.parent and begin not in seen:
            seen.add(begin)
            begin = self.parent[begin]
        return begin

    def __call__(self, rva):
        i = bisect.bisect_right(self.begins, rva) - 1
        if i < 0 or not self.rows[i][0] <= rva < self.rows[i][1]:
            return None
        return self.primary(self.rows[i][0])


def attribute(found, owner):
    """``(rows, stats)``: name each function whose reports agree on one unique name."""
    votes = collections.defaultdict(collections.Counter)
    files = collections.defaultdict(set)
    stats = collections.Counter()
    for at, file_name, func in found:
        function = owner(at)
        if function is None:
            stats["outside-functions"] += 1
            continue
        votes[function][func] += 1
        files[function].add(file_name)
    single = {f: c.most_common(1)[0] for f, c in votes.items() if len(c) == 1}
    stats["several-names"] = len(votes) - len(single)
    holders = collections.Counter(name for name, _n in single.values())
    rows = []
    for function, (name, count) in sorted(single.items()):
        if holders[name] > 1:
            stats["inlined-name"] += 1
            continue
        evidence = "file={} reports={}".format(sorted(files[function])[0], count)
        rows.append((function, name, "func", evidence))
    stats["named"] = len(rows)
    return rows, stats


def scan(path):
    """``(sha256, rows, stats)`` for one x64 executable."""
    from pe_unwind import extract_runtime_functions
    data = Path(path).read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsections = struct.unpack_from("<H", data, pe + 6)[0]
    opt = struct.unpack_from("<H", data, pe + 20)[0]
    sections = []
    for index in range(nsections):
        off = pe + 24 + opt + index * 40
        name = data[off:off + 8].split(b"\0", 1)[0].decode("latin1")
        _vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        characteristics = struct.unpack_from("<I", data, off + 36)[0]
        sections.append((name, va, raw_size, raw_ptr, characteristics))
    files, idents = strings_by_rva(sections, data)
    found = []
    for name, va, raw_size, raw_ptr, characteristics in sections:
        if characteristics & 0x20000000:
            found += reports(string_loads(va, data[raw_ptr:raw_ptr + raw_size], files, idents))
    extracted = extract_runtime_functions(str(path))
    rows, stats = attribute(found, Owners(extracted["runtime_functions"]))
    stats["reports"] = len(found)
    return extracted["target"]["sha256"], rows, stats


def main(argv=None):
    from apply_name_table import write_table
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("exe", type=Path)
    ap.add_argument("--out-dir", type=Path, default=REPO / "build" / "name_tables")
    args = ap.parse_args(argv)
    sha256, rows, stats = scan(args.exe)
    out = args.out_dir / sha256[:12] / "err_func.csv"
    write_table(out, sha256, "err_func",
                "err_func_names.py file and function strings of error reports", rows)
    print("{} reports; {} functions named, {} with several names, {} names inlined in "
          "several functions -> {}".format(stats["reports"], stats["named"],
                                           stats["several-names"], stats["inlined-name"], out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
