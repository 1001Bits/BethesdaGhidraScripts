#!/usr/bin/env python3
"""Build the curated F4 1.11.240 community public-symbol PDB bundle."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from f4_symbol_bundle_common import build_f4_bundle  # noqa: E402
from pdb_publics_f4_240 import IDENTITY_JSON, PUBLICS_TXT, load_publics  # noqa: E402

DEFAULT_TARGET = REPO_DIR / "exes" / "f4" / "240" / "Fallout4.exe"
DEFAULT_OUTPUT = REPO_DIR / "symbols" / "f4" / "1.11.240"
CORPUS_REVISION = 1


def build(target: Path, output_dir: Path) -> dict:
    return build_f4_bundle(
        target=target, output_dir=output_dir,
        expected_version=(1, 11, 240, 0), rva_key="240",
        version_label="1.11.240.0", corpus_revision=CORPUS_REVISION,
        identity_json=IDENTITY_JSON, publics_txt=PUBLICS_TXT,
        load_publics_fn=load_publics,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    build(args.target, args.output_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
