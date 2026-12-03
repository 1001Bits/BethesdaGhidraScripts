#!/usr/bin/env python3
r"""Export every function name of a Ghidra program with its source (read-only).

One row per function entry: ``rva,name,source,thunk,fid`` with the fully
qualified name, the symbol source (``DEFAULT`` placeholders included, so a
consumer can tell an unnamed function from a missing one), whether it is a
thunk, and whether the name is provably the import-time Function ID pass's
(``reset_fid_false_names.fid_origin``: plate comment, bookmark or
``FID_conflict``) -- library guesses a consumer may not want to spread.  The
header carries the program's import SHA-256 and the executable path it
recorded.  The program is opened read-only and never saved.

Usage (Ghidra GUI closed)::

    py -3.13 scripts/core/export_program_names.py \
        --program-path /Fallout4/Fallout4_NG_1_10_984.exe --out build/program_names/ng.csv
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from ghidra_project import find_program, open_program, open_user_project  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
FIELDS = ["rva", "name", "source", "thunk", "fid"]


def read_export(path):
    """(meta, {rva: (name, source, thunk)}) from a file this tool wrote.

    ``meta["fid"]`` is the set of RVAs whose name is a Function ID guess
    (empty for exports written before the column existed).
    """
    meta, lines = {}, []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("# ") and "=" in line:
                key, value = line[2:].rstrip("\n").split("=", 1)
                meta[key] = value
            else:
                lines.append(line)
    rows, fid = {}, set()
    for row in csv.DictReader(lines):
        rva = int(row["rva"], 16)
        rows[rva] = (row["name"], row["source"], row["thunk"] == "1")
        if row.get("fid") == "1":
            fid.add(rva)
    meta["fid"] = fid
    return meta, rows


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--project-dir", default="C:/GhidraProjects")
    ap.add_argument("--project-name", default="Combined")
    args = ap.parse_args()

    os.environ.setdefault("GHIDRA_INSTALL_DIR", str(GHIDRA_DIR))
    from pyghidra.launcher import HeadlessPyGhidraLauncher
    launcher = HeadlessPyGhidraLauncher(install_dir=GHIDRA_DIR)
    launcher.add_vmargs("-Xmx3g")
    launcher.start()
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang
    from reset_fid_false_names import _bookmark_names, _source, fid_origin

    monitor = ConsoleTaskMonitor()
    rows = []
    with open_user_project(args.project_dir, args.project_name) as project:
        domain_file = find_program(project.getProjectData().getRootFolder(), args.program_path)
        if domain_file is None:
            raise SystemExit("{} is not in the project".format(args.program_path))
        consumer = java.lang.Object()
        program = open_program(domain_file, consumer, monitor, write=False)
        try:
            sha = str(program.getExecutableSHA256() or "").lower()
            executable = str(program.getExecutablePath() or "")
            base = program.getImageBase().getOffset()
            for function in program.getFunctionManager().getFunctions(True):
                if function.isExternal():
                    continue
                entry = function.getEntryPoint()
                name = str(function.getName(True))
                source = _source(function.getSymbol())
                fid = ""
                if source == "ANALYSIS":
                    # Function.getComment() is the plate comment FID writes.
                    fid = fid_origin(name, source, str(function.getComment() or ""),
                                     _bookmark_names(program, entry)) or ""
                rows.append((entry.getOffset() - base, name, source,
                             "1" if function.isThunk() else "0", "1" if fid else "0"))
        finally:
            program.release(consumer)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as handle:
        handle.write("# exe_sha256={}\n".format(sha))
        handle.write("# program={}\n".format(args.program_path))
        handle.write("# executable={}\n".format(executable))
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(FIELDS)
        for rva, name, source, thunk, fid in sorted(rows):
            writer.writerow(["0x{:08X}".format(rva), name, source, thunk, fid])
    print("exported {} functions from {} (exe {}, {}) -> {}".format(
        len(rows), args.program_path, sha[:12], executable, out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
