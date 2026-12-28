#!/usr/bin/env python3
r"""Improve a runtime that has no CommonLib headers (Fallout 76, ESO) from its PE alone.

Without headers there is no generated importer, so a header-less runtime
(``version_catalog.GENERIC_RUNTIMES``) goes through the header-less tools only.
The steps, in order (each a subprocess; the first failure stops the run):

{steps}

``analyze`` runs only with ``--import``; it imports when the program is absent
and analyzes only a fresh import, so an analyzed program is never analyzed
again.  The table steps read the executable only (no Ghidra) and are
skipped when ``build/name_tables/<sha256[:12]>/`` already holds that table
(``--refresh-tables`` rewrites them).

Dry run by default: every Ghidra step reports what it would change and writes
its evidence.  ``--apply`` lets the steps write: the RTTI walk without
``--dry-run``, ``--apply`` for the FID reset, name tables and FID names, and the
discovery groups gated by their own evidence::

    {discovery}

Constructor and global proposals are mined into their review queues and never
applied here.

The RTTI walk and the discovery drivers verify the program against the exact
executable (SHA-256, sections, image base), the name tables against its
SHA-256; Function ID matches library bodies and needs no executable.  A project
with a lock file is refused up front; a step that loses the lock race with the
previous step's exiting JVM is retried after a short wait.

Usage::

    py -3.12 scripts/generic_pipeline.py --runtime fo76 --list
    py -3.12 scripts/generic_pipeline.py --runtime fo76 --import          # dry run
    py -3.12 scripts/generic_pipeline.py --runtime fo76 --apply --only rtti
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from collections import namedtuple
from pathlib import Path


REPO_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_DIR / "scripts"
CORE_DIR = SCRIPTS_DIR / "core"
EXES_ROOT = REPO_DIR / "exes"
TABLE_DIR = REPO_DIR / "build" / "name_tables"
GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO_DIR / "tools" / "ghidra"))

sys.path.insert(0, str(CORE_DIR))
from ghidra_project import default_projects_dir, PROJECT_LOCKED_EXIT, lock_files, lock_message  # noqa: E402
from version_catalog import (  # noqa: E402
    GENERIC_RUNTIMES, entry_for_key, generic_runtime)

# ``argv`` None: nothing to do (the label says why).  ``ghidra``: the step
# opens the project, so it can lose the lock race.
Step = namedtuple("Step", "name label argv ghidra")

STEPS = (
    ("analyze", "exact import + one full auto-analysis (import_combined_runtime ensure)"),
    ("rtti", "RTTI vtables and Class::FuncN slots (run_vtable_pipeline)"),
    ("reset-fid", "reset false import-time Function ID names (reset_fid_false_names)"),
    ("self-naming", "PE-only table: functions that print their own name (self_naming_strings)"),
    ("binary-roles", "PE-only table: RTTI dtors, ctors, CreateClone (binary_roles)"),
    ("err-func", "PE-only table: functions named by their error reports (err_func_names)"),
    ("lua-reg", "PE-only table: Lua C functions in luaL_Reg tables, classes from an API "
                "document beside the exe (lua_reg_names)"),
    ("xor-names", "PE-only table: functions named by the XOR-obfuscated name strings they "
                  "report (xor_string_names)"),
    ("name-tables", "apply the tables, and any lib_*.csv library matches, to placeholders "
                    "(apply_name_table)"),
    ("fid-names", "MSVC runtime/STL names from Ghidra's x64 FID databases (apply_fid_names)"),
    ("discover", "discovery drivers: string renames, miners, harvests (discover_combined)"),
)
STEP_NAMES = tuple(name for name, _label in STEPS)
LABELS = dict(STEPS)
TABLE_STEPS = {"self-naming": "self_naming.csv", "binary-roles": "binary_roles.csv",
               "err-func": "err_func.csv", "lua-reg": "lua_reg.csv",
               "xor-names": "xor_names.csv"}
# Library-match tables (scripts/core/lib_match.py) need the libraries, so they
# are made by hand; name-tables applies every one it finds for the executable.
LIBRARY_TABLES = "lib_*.csv"

# Discovery groups --apply enables: each is gated by its own evidence (unique
# string names, a verified record table, one-to-one registrations, linker
# .pdata).  Constructor/global proposals need a reviewer and stay queued.
DISCOVERY_APPLY = ("--apply-renames", "--apply-settings", "--apply-console",
                   "--apply-metadata", "--apply-registries")

LOCK_RETRIES = 3
LOCK_RETRY_WAIT = 10        # seconds; a finished step's JVM releases quickly


def _step_listing():
    width = max(len(name) for name in STEP_NAMES)
    return "\n".join("  {:<{}}  {}".format(name, width, label) for name, label in STEPS)


__doc__ = __doc__.format(steps=_step_listing(), discovery=" ".join(DISCOVERY_APPLY))


def staged_executable(entry, exes_root=EXES_ROOT):
    """The one original ``.exe`` staged for a catalog entry, or None."""
    directory = Path(exes_root) / entry[3]
    if not directory.is_dir():
        return None
    exes = [path for path in sorted(directory.glob("*.exe"))
            if "unpacked" not in path.name.lower()]
    if len(exes) > 1:
        raise RuntimeError("ambiguous target folder {}: expected one original .exe, "
                           "found {}".format(directory, ", ".join(p.name for p in exes)))
    return exes[0] if exes else None


def fid_databases(ghidra_dir=GHIDRA_DIR):
    """Ghidra's own x64 FID databases (the set the import-time pass used)."""
    from reset_fid_false_names import bundled_databases
    return bundled_databases(ghidra_dir)


def plan(exe, sha256, program_path, project_dir, project_name, *, apply,
         analyze=False, create_project=False, max_heap=None, databases=(),
         refresh_tables=False, table_dir=TABLE_DIR, name_suffix=None, python=None):
    """The ordered steps for one exact executable; nothing is run here."""
    python = python or sys.executable
    exe = str(exe)
    project = ["--project-dir", str(project_dir), "--project-name", str(project_name)]
    write = ["--apply"] if apply else []
    # The analysis, FID and name-table tools default to a smaller heap than a
    # 100+ MB executable needs.
    heap = ["--max-heap", max_heap] if max_heap else []
    tables = {name: Path(table_dir) / sha256[:12] / file
              for name, file in TABLE_STEPS.items()}
    steps = []

    if analyze:
        argv = [python, str(SCRIPTS_DIR / "import_combined_runtime.py"), "ensure",
                "--source", exe, "--program-path", program_path, *project]
        argv += heap
        if create_project:
            argv.append("--create-project")
        steps.append(Step("analyze", LABELS["analyze"], argv, True))
    else:
        steps.append(Step("analyze", "not requested (--import): the program must "
                          "already be imported and analyzed", None, True))

    steps.append(Step("rtti", LABELS["rtti"],
                      [python, str(CORE_DIR / "run_vtable_pipeline.py"),
                       str(project_dir), str(project_name), program_path,
                       "--target-pe", exe, *heap]
                      + ([] if apply else ["--dry-run"]), True))
    steps.append(Step("reset-fid", LABELS["reset-fid"],
                      [python, str(CORE_DIR / "reset_fid_false_names.py"),
                       "--program-path", program_path, *project, *heap, *write], True))

    generators = {
        "self-naming": [python, str(CORE_DIR / "self_naming_strings.py"), exe,
                        "--out-dir", str(table_dir),
                        # No generated importer exists for this executable, so
                        # there is nothing to audit against.
                        "--no-audit"],
        "binary-roles": [python, str(CORE_DIR / "binary_roles.py"), exe,
                         "--out-dir", str(table_dir)],
        "err-func": [python, str(CORE_DIR / "err_func_names.py"), exe,
                     "--out-dir", str(table_dir)],
        "lua-reg": [python, str(CORE_DIR / "lua_reg_names.py"), exe,
                    "--out-dir", str(table_dir)],
        "xor-names": [python, str(CORE_DIR / "xor_string_names.py"), exe,
                      "--out-dir", str(table_dir)]
                     + (["--suffix", name_suffix] if name_suffix else []),
    }
    for name in TABLE_STEPS:
        if tables[name].is_file() and not refresh_tables:
            steps.append(Step(name, "table present: {}".format(tables[name]), None, False))
        else:
            steps.append(Step(name, LABELS[name], generators[name], False))

    argv = [python, str(CORE_DIR / "apply_name_table.py"), "--program-path", program_path,
            *project]
    for name in TABLE_STEPS:
        argv += ["--table", str(tables[name])]
    for table in sorted((Path(table_dir) / sha256[:12]).glob(LIBRARY_TABLES)):
        # A byte-exact library match beats a name inferred from strings (an
        # error report can name a callee inlined into the function).
        argv += ["--table", str(table), "--prefer", table.stem]
    steps.append(Step("name-tables", LABELS["name-tables"],
                      argv + ["--target-pe", exe, *heap, *write], True))

    argv = [python, str(CORE_DIR / "apply_fid_names.py"), "--program-path", program_path,
            *project]
    for database in databases:
        argv += ["--fidb", str(database)]
    steps.append(Step("fid-names", LABELS["fid-names"], argv + heap + write, True))

    steps.append(Step("discover", LABELS["discover"],
                      [python, str(SCRIPTS_DIR / "discover_combined.py"), *project,
                       "--programs", program_path, "--target-pe", exe,
                       *(DISCOVERY_APPLY if apply else ())], True))
    return steps


def select(steps, only=None, skip=()):
    """Keep the named steps; a deselected step stays listed but does nothing."""
    kept = []
    for step in steps:
        deselected = (only is not None and step.name not in only) or step.name in skip
        if deselected and step.argv is not None:
            kept.append(step._replace(label="not selected", argv=None))
        else:
            kept.append(step)
    return kept


def check_tables(steps, table_dir, sha256):
    """A name-tables run needs every table on disk or generated in this run."""
    selected = {step.name for step in steps if step.argv is not None}
    if "name-tables" not in selected:
        return []
    return [name for name, file in TABLE_STEPS.items()
            if name not in selected and not (Path(table_dir) / sha256[:12] / file).is_file()]


def _shown(argv):
    return " ".join('"{}"'.format(part) if " " in str(part) else str(part) for part in argv)


def run_steps(steps, project_dir, project_name, *, runner=subprocess.run,
              sleep=time.sleep, out=print):
    """Run the steps in order; returns ``(exit code, [(name, status, seconds)])``.

    A Ghidra step that exits ``PROJECT_LOCKED_EXIT`` while no lock file exists
    lost the race with the previous step's exiting JVM and is retried; with a
    lock file present something else holds the project and the run stops with
    that exit code, so a caller can offer its own retry.
    """
    results = []
    for index, step in enumerate(steps, 1):
        if step.argv is None:
            out("\n--- {}/{} [{}] skipped: {}".format(index, len(steps), step.name, step.label))
            results.append((step.name, "skipped", 0.0))
            continue
        out("\n{}\nSTEP {}/{} [{}]: {}\n  cmd: {}\n{}".format(
            "=" * 70, index, len(steps), step.name, step.label, _shown(step.argv), "=" * 70))
        started = time.time()
        attempt = 0
        while True:
            rc = runner(step.argv).returncode
            if (rc == PROJECT_LOCKED_EXIT and step.ghidra and attempt < LOCK_RETRIES
                    and not lock_files(project_dir, project_name)):
                attempt += 1
                out("  project lock race with the previous step; retry {} of {} in {}s".format(
                    attempt, LOCK_RETRIES, LOCK_RETRY_WAIT))
                sleep(LOCK_RETRY_WAIT)
                continue
            break
        elapsed = time.time() - started
        results.append((step.name, "OK" if rc == 0 else "FAIL (rc={})".format(rc), elapsed))
        out("--- [{}] {} ({:.0f}s) ---".format(step.name, results[-1][1], elapsed))
        if rc != 0:
            out("Stopping: later steps build on this one.")
            return rc, results
    return 0, results


def _names(tokens, option, error):
    for token in tokens:
        if token not in STEP_NAMES:
            error("{} {!r} is not a step; choose from: {}".format(
                option, token, ", ".join(STEP_NAMES)))
    return set(tokens)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runtime", required=True, choices=sorted(GENERIC_RUNTIMES),
                    help="header-less catalog key")
    ap.add_argument("--exe", type=Path,
                    help="exact executable (default: the one staged under exes/)")
    ap.add_argument("--project-dir", default=str(default_projects_dir()))
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--program-path",
                    help="program path in the project (default: the runtime's "
                         "Combined path)")
    ap.add_argument("--import", dest="analyze", action="store_true",
                    help="run the analyze step first (import + one full analysis)")
    ap.add_argument("--create-project", action="store_true",
                    help="let the analyze step create the project (the repo's own "
                         "pipeline project only)")
    ap.add_argument("--apply", action="store_true",
                    help="let the steps write (default: dry run)")
    ap.add_argument("--only", nargs="+", metavar="STEP")
    ap.add_argument("--skip", nargs="+", default=[], metavar="STEP")
    ap.add_argument("--refresh-tables", action="store_true",
                    help="rewrite the PE-only tables even when present")
    ap.add_argument("--fidb", action="append", default=[], metavar="PATH",
                    help="FID database for fid-names (repeatable; default: "
                         "Ghidra's own *_x64.fidbf)")
    ap.add_argument("--list", action="store_true",
                    help="print the planned commands and exit")
    ap.add_argument("--max-heap", metavar="SIZE",
                    help="JVM heap for every Ghidra step, e.g. 6g (default: the "
                         "runtime's own, sized for a full analysis)")
    args = ap.parse_args(argv)
    only = _names(args.only, "--only", ap.error) if args.only else None
    skip = _names(args.skip, "--skip", ap.error)

    entry = entry_for_key(args.runtime)
    spec = generic_runtime(entry)
    exe = args.exe.resolve() if args.exe else staged_executable(entry)
    if exe is None or not Path(exe).is_file():
        ap.error("no executable: stage it under exes/{}/ or pass --exe".format(entry[3]))
    from binary_identity import inspect_pe
    manifest = inspect_pe(str(exe))
    if manifest["pointer_size"] != 8:
        ap.error("{} is not an x64 executable".format(exe))
    if any(str(s.get("name", "")).lower() in (".bind", "bind")
           for s in manifest.get("sections", [])):
        ap.error("{} carries a SteamStub .bind section: unpack it with Steamless "
                 "first and pass the .unpacked.exe with --exe".format(exe))
    databases = args.fidb or fid_databases()
    if not databases:
        ap.error("no FID databases: none under {} and no --fidb".format(GHIDRA_DIR))

    program_path = args.program_path or spec.combined_program
    steps = select(plan(exe, manifest["sha256"], program_path, args.project_dir,
                        args.project_name, apply=args.apply, analyze=args.analyze,
                        create_project=args.create_project,
                        max_heap=args.max_heap or spec.max_heap,
                        databases=databases, refresh_tables=args.refresh_tables,
                        table_dir=TABLE_DIR, name_suffix=spec.name_suffix),
                   only, skip)
    missing = check_tables(steps, TABLE_DIR, manifest["sha256"])
    if missing:
        ap.error("name-tables needs {} first (no table on disk)".format(", ".join(missing)))

    print("{} ({}) sha256 {}".format(entry[2], exe, manifest["sha256"]))
    print("Project {}/{}  program {}  -- {}".format(
        args.project_dir, args.project_name, program_path,
        "APPLY" if args.apply else "dry run"))
    if args.list:
        for step in steps:
            print("\n[{}] {}".format(step.name, step.label))
            if step.argv is not None:
                print("  " + _shown(step.argv))
        return 0
    if any(step.ghidra and step.argv is not None for step in steps) and \
            lock_files(args.project_dir, args.project_name):
        print("\nERROR: " + lock_message(args.project_dir, args.project_name))
        return PROJECT_LOCKED_EXIT

    started = time.time()
    rc, results = run_steps(steps, args.project_dir, args.project_name)
    print("\n{}\nSUMMARY {} ({:.0f}s total)\n{}".format(
        "=" * 70, program_path, time.time() - started, "=" * 70))
    for name, status, elapsed in results:
        print("  {:<14} {:<14} {:>6.0f}s".format(name, status, elapsed))
    return rc


if __name__ == "__main__":
    sys.exit(main())
