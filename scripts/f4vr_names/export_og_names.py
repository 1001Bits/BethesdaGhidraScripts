#!/usr/bin/env python3
r"""Export the real function names of a Ghidra program as ``rva,name`` (read-only).

Feeds ``port_og_names_to_vr.py --og-names``: one row per function entry whose
name is not a Ghidra placeholder (``FUN_``/``thunk_FUN_``/``Unwind@``…), with
the fully qualified name and the program's own import SHA-256 in the header.
The program is opened read-only and never saved.

Usage (Ghidra GUI closed)::

    python scripts/f4vr_names/export_og_names.py \
        --program-path /Fallout4/Fallout4_OG_1_10_163.exe --out build/f4vr_names/og_names.csv
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "scripts" / "core"))
from ghidra_project import find_program, open_program, open_user_project  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
PLACEHOLDER_RE = re.compile(
    r"^(?:FUN_|thunk_FUN_|sub_|thunk_sub_|LAB_|Unwind@|Catch@|Catch_All@)")


def is_real_name(leaf: str) -> bool:
    return bool(leaf) and not PLACEHOLDER_RE.match(leaf)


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
    from ghidra.program.model.symbol import SourceType
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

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
            base = program.getImageBase().getOffset()
            for function in program.getFunctionManager().getFunctions(True):
                symbol = function.getSymbol()
                if function.isExternal() or symbol.getSource() == SourceType.DEFAULT:
                    continue
                if not is_real_name(str(function.getName())):
                    continue
                rows.append((function.getEntryPoint().getOffset() - base,
                             str(function.getName(True))))
        finally:
            program.release(consumer)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="\n", encoding="utf-8") as handle:
        handle.write("# exe_sha256={}\n".format(sha))
        handle.write("# program={}\n".format(args.program_path))
        handle.write("rva,name\n")
        for rva, name in sorted(rows):
            # Names never contain a newline; quote the comma case CSV-style.
            field = '"{}"'.format(name.replace('"', '""')) if ("," in name or '"' in name) else name
            handle.write("0x{:08X},{}\n".format(rva, field))
    print("exported {} named functions from {} (exe {}) -> {}".format(
        len(rows), args.program_path, sha[:12], out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
