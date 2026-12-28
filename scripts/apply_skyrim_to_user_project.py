#!/usr/bin/env python3
"""Apply a CommonLibImport_<SE|AE|AE_1_6_640|AE_1_7_104|VR>.py script to the
matching Skyrim binary in the user's Ghidra project via pyghidra.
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

GHIDRA_DIR = resolve_ghidra_dir()

VERSIONS = {
    'se':    ('CommonLibImport_SE.py',  'SkyrimSE.exe', 'SkyrimSE',
              ['skyrimse_1_5_97', '1_5_97', '1.5.97', '_se_', '_se.']),
    'ae':    ('CommonLibImport_AE.py',  'SkyrimSE.exe', 'SkyrimAE',
              ['skyrimae_1_6_1170', '1_6_1170', '1.6.1170', '_ae_', '_ae.']),
    '16640': ('CommonLibImport_AE_1_6_640.py', 'SkyrimSE.exe', 'SkyrimAE16640',
              ['skyrimae_1_6_640', '1_6_640', '1.6.640', '_16640.exe', '_16640_']),
    '17104': ('CommonLibImport_AE_1_7_104.py', 'SkyrimSE.exe', 'SkyrimAE17104',
              ['skyrimae_1_7_104', '1_7_104', '1.7.104', '_17104.exe', '_17104_']),
    'vr':    ('CommonLibImport_VR.py',  'SkyrimVR.exe', 'skyrimvr',
              ['skyrimvr', 'skyrim_vr', '1_4_15', '1.4.15', '_vr_', '_vr.']),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--version', required=True, choices=sorted(VERSIONS),
                    help="Skyrim variant to apply (se/ae/16640/17104/vr)")
    ap.add_argument('--project-dir',  default=None,
                    help="Directory containing the .gpr (default: portable Skyrim projects dir)")
    ap.add_argument('--project-name', default=None,
                    help="Project name without .gpr (default depends on --version)")
    ap.add_argument('--program',      default=None,
                    help="Program file basename to find inside the project")
    ap.add_argument('--program-path', default=None,
                    help="Exact program path inside the project")
    ap.add_argument('--script',       default=None,
                    help="CommonLibImport_<VER>.py path")
    args = ap.parse_args()

    ver = args.version
    script_name, default_program, default_pname, hints = VERSIONS[ver]
    script_path = Path(args.script) if args.script else SCRIPTS_OUT / script_name
    project_dir = Path(args.project_dir) if args.project_dir else default_projects_dir("Skyrim")
    apply_importer_to_project(
        ghidra_dir=GHIDRA_DIR,
        project_dir=project_dir,
        project_name=args.project_name or default_pname,
        script_path=script_path,
        program_name=args.program or default_program,
        save_comment=f"CommonLibSSE {ver} import (" + script_path.name + ")",
        target_path=args.program_path,
        hints=hints,
        version_label=ver,
        missing_script_hint="generate it first via scripts/commonlibsse/parse_commonlib_types.py",
    )


if __name__ == "__main__":
    main()
