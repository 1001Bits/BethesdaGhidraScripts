#!/usr/bin/env python3
r"""Port analyzed Fallout 4 game names into the Fallout 4 Creation Kit.

The target is pinned to the exact Steam executable SHA-256.  Source programs
are opened read-only by exact Combined project path.  Matching requires an
exact or relocation-masked unique signature at analyzed function entries,
enforces artifact-wide reciprocal name/address ownership, and never replaces
an existing non-default target name.  Dry-run is the default; ``--apply`` is
required to save accepted names.

Standalone usage (the project must not be open elsewhere)::

    python scripts/creationkit/bytesig_port_fallout4_to_ck.py \
      --project-dir C:\\GhidraProjects --project-name Combined

The default target is
``/Creation Kit/CreationKit Fallout 4 1.11.246.0.exe`` (``--runtime 137`` selects
1.11.137.0).  The default sources are the analyzed Fallout 4 game programs.
Select/relabel a configured SHA-pinned source with repeatable exact
``--source TAG=/PROJECT/PATH`` arguments; unconfigured paths are rejected.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Sequence

import reciprocal_bytesig_port as shared


SCRIPT_DIR = Path(__file__).resolve().parent
SOURCE_221 = ("Fallout4-1.11.221", "/Fallout4/Fallout4_1_11_221.exe",
              "488015e2010308bfa164d3720cb618deea7e1c098b1d61af530d258a6f17d27b")
SOURCE_240 = ("Fallout4-1.11.240", "/Fallout4/Fallout4_1_11_240.exe",
              "fdcef37ac1230af6d0b0050eb2142b139ef3a867b37b9211fb6edfcc646072f8")
SOURCE_OG = ("Fallout4-1.10.163", "/Fallout4/Fallout4_OG_1_10_163.exe",
             "5b2a58004f1856e51235132ab304b20c1434017067703e4282e8b0d5bc539623")
RUNTIMES = {
    "246": ("88abbb8dd6cb9e3f81df62e25b7878463ccf22b2d56a656d92074dda20127e1a",
            "1.11.246.0", (SOURCE_240, SOURCE_221, SOURCE_OG)),
    "137": ("222fd0aad949e76721d85c922ae508ada6816ba2f3e1fc11647c7239c24c2e13",
            "1.11.137.0", (SOURCE_221, SOURCE_OG)),
}


def config_for(runtime: str) -> shared.PortConfig:
    """The port configuration of one exact Creation Kit build."""
    sha256, version, sources = RUNTIMES[runtime]
    return shared.PortConfig(
        target_sha256=sha256,
        target_product_version=version,
        default_sources=tuple((tag, path) for tag, path, _sha in sources),
        default_evidence=SCRIPT_DIR / "refs" / "fallout4_to_creationkit_{}.csv".format(
            version.replace(".", "_")),
        target_display_name="Fallout 4 Creation Kit " + version,
        default_target_path="/Creation Kit/CreationKit Fallout 4 {}.exe".format(version),
        transaction_name=(
            "Fallout 4 Creation Kit reciprocal-unique byte-signature names"),
        save_description=(
            "Fallout 4 Creation Kit reciprocal-unique game byte-signature names"),
        source_help=(
            "repeatable configured identity-pinned source; defaults to the "
            "analyzed Fallout 4 game programs in Combined"),
        allowed_source_sha256=tuple((path, sha) for _tag, path, sha in sources),
    )


CONFIG = config_for("246")
TARGET_SHA256 = CONFIG.target_sha256
TARGET_PRODUCT_VERSION = CONFIG.target_product_version
DEFAULT_EVIDENCE = CONFIG.default_evidence
DEFAULT_SOURCES = CONFIG.default_sources
DEFAULT_TARGET_PATH = CONFIG.default_target_path

# Stable public types/helpers for consumers and focused offline tests.
PortConfig = shared.PortConfig
SourceName = shared.SourceName
Proposal = shared.Proposal
resolve_proposals = shared.resolve_proposals


def run_live(
        target_program, state, monitor=None,
        source_specs: Sequence[tuple[str, str]] | None = None,
        evidence_path: str | os.PathLike | None = None,
        apply: bool = False, save: bool = False) -> dict:
    """Run the exact-identity F4CK workflow against ``currentProgram``."""
    return shared.run_live(
        target_program=target_program,
        state=state,
        monitor=monitor,
        source_specs=source_specs,
        evidence_path=evidence_path,
        apply=apply,
        save=save,
        config=CONFIG,
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    config = CONFIG
    if "--runtime" in args:
        index = args.index("--runtime")
        config = config_for(args[index + 1])
        del args[index:index + 2]
    return shared.main(argv=args, config=config, description=__doc__)


if __name__ == "__main__":
    raise SystemExit(main())
