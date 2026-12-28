#!/usr/bin/env python3
"""Apply a CommonLibImport_F4_<VER>.py script to the matching Fallout4
binary in the user's Ghidra project via pyghidra.

Supports OG (1.10.163) / NG (1.10.984) / AE (1.11.191) / VR (1.2.72) /
1.11.221 / 1.11.240.  Headless mode -- no GUI required.
"""
import argparse
import sys
from pathlib import Path

REPO_DIR    = Path(__file__).resolve().parent.parent
SCRIPTS_OUT = REPO_DIR / "ghidrascripts"
CORE_DIR    = REPO_DIR / "scripts" / "core"
sys.path.insert(0, str(CORE_DIR))
from apply_user_project import apply_importer_to_project  # noqa: E402
from ghidra_project import default_projects_dir  # noqa: E402
from runtime_guard import resolve_ghidra_dir  # noqa: E402

GHIDRA_DIR   = resolve_ghidra_dir()
PROJECT_DIR  = default_projects_dir("Fallout")
PROJECT_NAME = "F4VR"

VERSIONS = {
    'og':  ('CommonLibImport_F4_OG.py',  'Fallout4.exe',   ['_og_', '_og.', '1_10_163', '1.10.163']),
    'ng':  ('CommonLibImport_F4_NG.py',  'Fallout4.exe',   ['_ng_', '_ng.', '1_10_984', '1.10.984', '1_10_980', '1.10.980']),
    'ae':  ('CommonLibImport_F4_AE.py',  'Fallout4.exe',   ['_ae_', '_ae.', ' ae.exe', '1_11_191', '1.11.191']),
    'vr':  ('CommonLibImport_F4_VR.py',  'Fallout4VR.exe', ['fallout4vr', 'fallout4_vr', '1_2_72', '1.2.72']),
    '221': ('CommonLibImport_F4_221.py', 'Fallout4.exe',   ['_221.exe', '_221_', '1_11_221', '1.11.221']),
    '240': ('CommonLibImport_F4_240.py', 'Fallout4.exe',   ['_240.exe', '_240_', '1_11_240', '1.11.240']),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--version', required=True, choices=sorted(VERSIONS),
                    help="F4 variant to apply (og/ng/ae/vr/221/240)")
    ap.add_argument('--project-dir',  default=str(PROJECT_DIR),
                    help="Directory containing the .gpr (default: %(default)s)")
    ap.add_argument('--project-name', default=PROJECT_NAME,
                    help="Project name without .gpr (default: %(default)s)")
    ap.add_argument('--program',      default=None,
                    help="Program file basename to find inside the project")
    ap.add_argument('--program-path', default=None,
                    help="Exact program path inside the project")
    ap.add_argument('--script',       default=None,
                    help="CommonLibImport_F4_<VER>.py path")
    args = ap.parse_args()

    ver = args.version
    script_name, default_program, hints = VERSIONS[ver]
    script_path = Path(args.script) if args.script else SCRIPTS_OUT / script_name
    apply_importer_to_project(
        ghidra_dir=GHIDRA_DIR,
        project_dir=Path(args.project_dir),
        project_name=args.project_name,
        script_path=script_path,
        program_name=args.program or default_program,
        save_comment=f"CommonLibF4 {ver} import (" + script_path.name + ")",
        target_path=args.program_path,
        hints=hints,
        version_label=ver,
        missing_script_hint="generate it first via scripts/commonlibf4/parse_commonlib_types.py",
    )


if __name__ == "__main__":
    main()
