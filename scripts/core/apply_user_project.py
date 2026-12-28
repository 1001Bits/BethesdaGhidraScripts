"""Shared headless runner for applying a generated CommonLib importer to a user's
Ghidra project via PyGhidra.

Consolidates the identical project-open, program-resolution, target-binding
verification, atomic transaction, script execution, and save flow used by
``apply_{f4,fnv,sf,skyrim}_to_user_project.py``.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Iterable, Optional

CORE_DIR = Path(__file__).resolve().parent
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

from ghidra_project import (  # noqa: E402
    UnsavedRecoveryError,
    find_program,
    find_program_by_name,
    open_program,
    open_user_project,
)
from importer_binding import ImporterBindingError, verify_importer_for_program  # noqa: E402
from pyghidra_result import (  # noqa: E402
    end_outer_transaction,
    ghidra_script,
    require_script_success,
)
from runtime_guard import start_pyghidra  # noqa: E402


def _collect_hint_candidates(root, program_name: str, hints: Iterable[str]):
    stem = program_name.rsplit('.', 1)[0]
    hint_list = [h.lower() for h in hints]
    candidates = []

    def walk(folder, prefix=""):
        for f in folder.getFiles():
            name = f.getName()
            full = prefix + "/" + name
            if not name.lower().endswith('.exe') and name != program_name:
                continue
            if name == program_name or (name.startswith(stem) and name.lower().endswith('.exe')):
                candidates.append((full, f))
            elif name.lower().endswith('.exe') and any(h in full.lower() for h in hint_list):
                candidates.append((full, f))
        for sub in folder.getFolders():
            walk(sub, prefix + "/" + sub.getName())

    walk(root)
    return candidates


def resolve_domain_file(root, program_name: str, *, target_path: Optional[str] = None,
                        hints: Optional[Iterable[str]] = None,
                        version_label: str = ""):
    """Resolve the single target program in *root*, failing closed on ambiguity."""
    if hints is None:
        try:
            df = find_program_by_name(root, program_name, target_path)
        except RuntimeError as exc:
            print(f"ERROR: {exc}")
            sys.exit(1)
        if df is None:
            print(f"ERROR: {target_path or program_name} not found in project tree")
            sys.exit(1)
        return df

    hint_list = [h.lower() for h in hints]
    if target_path:
        df = find_program(root, target_path)
        if df is None:
            candidates = _collect_hint_candidates(root, program_name, hint_list)
            print(f"ERROR: --program-path {target_path!r} did not match any binary in the project.")
            if candidates:
                print("Candidates found:")
                for path, _ in candidates:
                    print(f"  {path}")
            sys.exit(1)
        return df

    candidates = _collect_hint_candidates(root, program_name, hint_list)
    if not candidates:
        label = f" {version_label}" if version_label else ""
        print(f"ERROR: no {program_name}{label} binary found in project tree.")
        sys.exit(1)
    if len(candidates) == 1:
        return candidates[0][1]

    matched = [(p, f) for p, f in candidates if any(h in p.lower() for h in hint_list)]
    if len(matched) == 1:
        print(f"Disambiguated to {matched[0][0]} (version hint matched)")
        return matched[0][1]

    print(f"ERROR: multiple {program_name} candidates, no unambiguous "
          f"{version_label or 'version'} hint. Pass --program-path to choose one. Candidates:")
    for path, _ in candidates:
        marker = '  * ' if any(h in path.lower() for h in hint_list) else '    '
        print(f"{marker}{path}")
    sys.exit(1)


def apply_importer_to_project(
    *,
    ghidra_dir: Path,
    project_dir: Path,
    project_name: str,
    script_path: Path,
    program_name: str,
    save_comment: str,
    target_path: Optional[str] = None,
    hints: Optional[Iterable[str]] = None,
    version_label: str = "",
    missing_script_hint: str = "generate an exact-target importer first",
) -> None:
    """Open *project_dir*/*project_name*, verify identity, run *script_path*, save."""
    if not script_path.is_file():
        print(f"ERROR: {script_path} not found; {missing_script_hint}")
        sys.exit(1)

    start_pyghidra(ghidra_dir)
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang

    monitor = ConsoleTaskMonitor()
    print(f"Opening project: {project_dir}/{project_name}.gpr")
    with open_user_project(project_dir, project_name) as project:
        root = project.getProjectData().getRootFolder()
        domain_file = resolve_domain_file(
            root, program_name, target_path=target_path,
            hints=hints, version_label=version_label)
        print(f"Found program: {domain_file.getPathname()}")

        consumer = java.lang.Object()
        try:
            program = open_program(domain_file, consumer, monitor, write=True)
        except UnsavedRecoveryError as exc:
            print(f"ERROR: {exc}")
            sys.exit(1)
        try:
            try:
                verify_importer_for_program(script_path, program)
            except (ImporterBindingError, OSError, ValueError) as exc:
                print(f"\nERROR: refusing to run this import script.\n\n{exc}\n")
                sys.exit(1)
            print(f"Running {script_path.name} via pyghidra...")
            tx = program.startTransaction("Atomic " + script_path.name)
            commit = False
            try:
                _stdout, stderr = ghidra_script(
                    script_path, project, program,
                    echo_stdout=True, echo_stderr=True)
                require_script_success(stderr, script_path.name)
                commit = True
            finally:
                end_outer_transaction(program, tx, commit, script_path.name)
            print("Saving...")
            program.save(save_comment, monitor)
            print("Done.")
        finally:
            program.release(consumer)
