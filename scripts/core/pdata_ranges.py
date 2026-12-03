#!/usr/bin/env python3
r"""Function extents of an x64 PE from its exception directory, written as the
ranges table (``0xRVA|size``) that ``merge_split_functions.py`` and
``fix_false_noreturn.py`` read.

Every RUNTIME_FUNCTION without ``UNW_FLAG_CHAININFO`` starts a function.  A
chained record continues the function its chain leads back to; when it starts
exactly where that function's range (as joined so far) ends, it is joined on.
A chained record elsewhere (cold code the linker moved away) cannot be part of
one contiguous range and is left out, as is a join that would run into the
next function.  Every left-out record is counted.

The table is bound to the executable by its SHA-256 and written to
``build/ranges/<sha256[:12]>_pdata.csv`` (never overwritten unless ``--force``).

Usage::

    py -3.12 scripts/core/pdata_ranges.py exes/fo76/profile/Project76Profile.exe
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from pe_unwind import extract_runtime_functions  # noqa: E402

OUT_DIR = REPO / "build" / "ranges"


def chained_parent(row):
    """The ``begin_rva`` a chained record continues, or None for a function start."""
    chained = (row.get("unwind") or {}).get("chained")
    return None if not chained else chained["begin_rva"]


def function_ranges(runtime_functions):
    """``(ranges, counts)``: sorted ``[(rva, size)]`` of whole functions and the
    number of records joined or left out, by reason."""
    by_begin = {row["begin_rva"]: row for row in runtime_functions}
    counts = collections.Counter()

    def root(begin):
        seen = set()
        while begin in by_begin and chained_parent(by_begin[begin]) is not None:
            if begin in seen:
                return None
            seen.add(begin)
            begin = chained_parent(by_begin[begin])
        return begin if begin in by_begin else None

    extents = {}
    for row in runtime_functions:
        if chained_parent(row) is None:
            extents[row["begin_rva"]] = [row["begin_rva"], row["end_rva"]]
    starts = sorted(extents)
    next_start = dict(zip(starts, starts[1:]))
    for row in sorted(runtime_functions, key=lambda r: r["begin_rva"]):
        if chained_parent(row) is None:
            counts["function"] += 1
            continue
        owner = root(row["begin_rva"])
        if owner is None or owner not in extents:
            counts["chained-orphan"] += 1
            continue
        extent = extents[owner]
        if row["begin_rva"] != extent[1]:
            counts["chained-apart"] += 1
            continue
        if owner in next_start and row["end_rva"] > next_start[owner]:
            counts["chained-overlaps-next"] += 1
            continue
        extent[1] = row["end_rva"]
        counts["chained-joined"] += 1
    return [(begin, end - begin) for begin, end in sorted(extents.values())], counts


def write_table(path, sha256, ranges, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("# exe_sha256={}\n".format(sha256))
        handle.write("# ADDRESS_COORDINATE=RVA\n")
        handle.write("# source={}\n".format(source))
        for rva, size in ranges:
            handle.write("0x{:08X}|{}\n".format(rva, size))
    tmp.replace(path)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pe")
    ap.add_argument("--out-dir", default=str(OUT_DIR))
    ap.add_argument("--force", action="store_true", help="replace an existing table")
    args = ap.parse_args()

    sha256 = hashlib.sha256(Path(args.pe).read_bytes()).hexdigest()
    path = Path(args.out_dir) / "{}_pdata.csv".format(sha256[:12])
    if path.exists() and not args.force:
        raise SystemExit("{} exists (use --force to replace it)".format(path))
    result = extract_runtime_functions(args.pe)
    if not result["runtime_functions"]:
        raise SystemExit("{}: no runtime functions ({})".format(
            args.pe, result.get("note") or "see rejected records"))
    ranges, counts = function_ranges(result["runtime_functions"])
    write_table(path, sha256, ranges, "pdata ({})".format(Path(args.pe).name))
    print("{}: {} functions, {} rejected records".format(
        args.pe, len(ranges), len(result.get("rejected") or ())))
    for key, count in sorted(counts.items()):
        print("  {:<24} {}".format(key, count))
    print("  table -> {}".format(path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
