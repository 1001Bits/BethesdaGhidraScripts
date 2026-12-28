#!/usr/bin/env python3
"""Apply CommonLibImport_SF.py to Starfield.exe in a user Ghidra project via pyghidra."""
import argparse
import sys
from pathlib import Path

REPO_DIR    = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_DIR / "ghidrascripts" / "CommonLibImport_SF.py"
CORE_DIR    = REPO_DIR / "scripts" / "core"
sys.path.insert(0, str(CORE_DIR))
from apply_user_project import apply_importer_to_project  # noqa: E402
from ghidra_project import default_projects_dir  # noqa: E402
from runtime_guard import resolve_ghidra_dir  # noqa: E402

GHIDRA_DIR   = resolve_ghidra_dir()
PROJECT_DIR  = default_projects_dir("Starfield")
PROJECT_NAME = "StarfieldProject"
PROGRAM_NAME = "Starfield.exe"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--project-dir',  default=str(PROJECT_DIR))
    ap.add_argument('--project-name', default=PROJECT_NAME)
    ap.add_argument('--program',      default=PROGRAM_NAME)
    ap.add_argument('--program-path', default=None,
                    help="Exact program path inside the project (overrides --program)")
    ap.add_argument('--script',       default=str(SCRIPT_PATH))
    args = ap.parse_args()

    apply_importer_to_project(
        ghidra_dir=GHIDRA_DIR,
        project_dir=Path(args.project_dir),
        project_name=args.project_name,
        script_path=Path(args.script),
        program_name=args.program,
        save_comment="CommonLibSF import",
        target_path=args.program_path,
    )


if __name__ == "__main__":
    main()
