"""The supported game builds, and where each one's executable is staged.

This is the single source of truth shared by the launcher (``run.py``) and the
importer-identity check (``importer_binding``), so an error message can name the
exact directory an executable belongs in instead of a ``<game>/<version>``
placeholder.

Each entry: ``(key, game, version_label, exe_subdir, script_name, source)``.
Entries marked ``fork`` are added by this fork on top of doodlum's upstream
(which ships SE/AE + F4 AE only).

A runtime with no CommonLib headers has no generated importer: its
``script_name`` is None and ``GENERIC_RUNTIMES`` describes it instead.  Such a
runtime is improved by ``scripts/generic_pipeline.py`` from the executable
alone (exact import + full analysis, RTTI vtables, PE-only name tables,
Function ID, the discovery drivers).
"""

from __future__ import annotations

from collections import namedtuple
from typing import Optional, Tuple

# Within each game the versions are listed oldest first (by version number),
# which is the order the launcher shows them in.
VERSION_CATALOG = [
    ("svr",   "skyrim",    "Skyrim VR 1.4.15",     "skyrim/vr",    "CommonLibImport_VR.py",    "fork"),
    ("se",    "skyrim",    "Skyrim SE 1.5.97",     "skyrim/se",    "CommonLibImport_SE.py",    "upstream"),
    ("ae16640", "skyrim",  "Skyrim AE 1.6.640",    "skyrim/16640", "CommonLibImport_AE_1_6_640.py", "fork"),
    ("ae",    "skyrim",    "Skyrim AE 1.6.1170",   "skyrim/ae",    "CommonLibImport_AE.py",    "upstream"),
    ("ae17104", "skyrim",  "Skyrim AE 1.7.104",    "skyrim/17104", "CommonLibImport_AE_1_7_104.py", "fork"),
    ("f4vr",  "f4",        "Fallout 4 VR 1.2.72",  "f4/vr",        "CommonLibImport_F4_VR.py", "fork"),
    ("f4og",  "f4",        "Fallout 4 OG 1.10.163","f4/og",        "CommonLibImport_F4_OG.py", "fork"),
    ("f4ng",  "f4",        "Fallout 4 NG 1.10.984","f4/ng",        "CommonLibImport_F4_NG.py", "fork"),
    ("f4ae",  "f4",        "Fallout 4 AE 1.11.191","f4/ae",        "CommonLibImport_F4_AE.py", "upstream"),
    ("f4221", "f4",        "Fallout 4 1.11.221",   "f4/221",       "CommonLibImport_F4_221.py","fork"),
    ("f4240", "f4",        "Fallout 4 1.11.240",   "f4/240",       "CommonLibImport_F4_240.py","fork"),
    ("fnv",   "fnv",       "Fallout NV 1.4.0.525", "fnv/og",       "CommonLibImport_FNV.py",   "fork"),
    # Starfield 1.16.244 is the default target; 1.16.236 stays generatable
    # (scripts/commonlibsf/sf_runtimes.py).
    ("sf236", "starfield", "Starfield 1.16.236",   "starfield/sf",  "CommonLibImport_SF_236.py", "fork"),
    ("sf",    "starfield", "Starfield 1.16.244",   "starfield/244", "CommonLibImport_SF.py",    "fork"),
    # No headers, Address Library or script extender exist for Fallout 76 or
    # The Elder Scrolls Online; the generic pipeline handles them
    # (GENERIC_RUNTIMES below).
    ("fo76",  "fo76",      "Fallout 76 0.1.1065",  "fo76/profile",  None,                       "fork"),
    ("eso",   "eso",       "ESO 12.1.7",           "eso/live",      None,                       "fork"),
]


# Header-less runtimes, keyed by catalog key.  ``program_hints`` recognise the
# runtime's program in a Ghidra project by name (lower case);
# ``combined_program`` is its path in the shared Combined project; ``max_heap``
# is the JVM heap its one full analysis needs; ``name_suffix`` ends the names
# its functions pass in XOR-obfuscated reports (``xor_string_names.py --suffix``).
GenericRuntime = namedtuple(
    "GenericRuntime", "key program_hints combined_program max_heap name_suffix",
    defaults=(None,))

GENERIC_RUNTIMES = {
    # Project76Profile.exe, the developer build Bethesda pushed to Steam in
    # May 2022: "Project 76" 0.1.1065.0, linked 2022-05-10, not
    # SteamStub-packed, sha256 6953979d12e6..., no PDB available.
    "fo76": GenericRuntime("fo76", ("project76profile",),
                           "/Fallout76/Project76Profile.exe", "12g"),
    # eso64.exe, The Elder Scrolls Online live client 12.1.7 (build 3318083):
    # x64, not SteamStub-packed, sha256 1fbfb3a3e736....  Its 32-bit 2014
    # client is not catalogued: the generic tools read x64 executables only.
    # Its Lua API functions report argument errors with their own name
    # ("GetUnitName_lua"), XOR-obfuscated.
    "eso": GenericRuntime("eso", ("eso64",), "/ESO/eso64_12_1_7.exe", "10g", "_lua"),
}


def has_importer(entry) -> bool:
    """Whether a catalog entry is built from a generated CommonLib importer."""
    return entry[4] is not None


def generic_runtime(entry) -> Optional[GenericRuntime]:
    """The header-less pipeline spec of a catalog entry, or None."""
    return None if has_importer(entry) else GENERIC_RUNTIMES.get(entry[0])


def entry_for_key(key: str):
    for entry in VERSION_CATALOG:
        if entry[0] == key:
            return entry
    return None


def entry_for_exe_dir(game: str, version: str):
    """The catalog entry staged under ``exes/<game>/<version>``, or None."""
    subdir = "{}/{}".format(game, version)
    for entry in VERSION_CATALOG:
        if entry[3] == subdir:
            return entry
    return None


def pipeline_program_path(entry, exe_name: str) -> str:
    """A runtime's program in the repo's own pipeline project: the
    ``/<game>/<version>/<exe>`` layout ``run_headless.py`` imports into."""
    return "/{}/{}".format(entry[3].strip("/"), exe_name)


def generic_entry_for_program(program_name: str):
    """The header-less catalog entry a project program belongs to, or None.

    Only the exact hints of a generic runtime match: a retail
    ``Fallout76.exe`` is another build and must not borrow the profile build's
    pipeline (each step re-verifies identity anyway).
    """
    name = (program_name or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    for entry in VERSION_CATALOG:
        spec = generic_runtime(entry)
        if spec and any(hint in name for hint in spec.program_hints):
            return entry
    return None


# Alternate importers for a runtime already in the catalog.  CommonLibVR parses
# Skyrim VR with ENABLE_SKYRIM_VR, yielding true VR struct and vtable layouts;
# the powerof3 importer for the same runtime is SE-shaped and emits no vtables.
# Both target the same executable, so they share one catalog entry.
IMPORTER_ALIASES = {
    "CommonLibImport_CLVR_VR.py": "CommonLibImport_VR.py",
    "CommonLibImport_CLF4VR_VR.py": "CommonLibImport_F4_VR.py",
}


def entry_for_importer(script_name: str) -> Optional[Tuple[str, str, str, str, str, str]]:
    """The catalog entry a generated importer belongs to, by file name."""
    if not script_name:
        # A header-less entry has script None; "no importer" names nothing.
        return None
    script_name = IMPORTER_ALIASES.get(script_name, script_name)
    for entry in VERSION_CATALOG:
        if entry[4] == script_name:
            return entry
    return None


def target_for_importer(script_name: str) -> Optional[Tuple[str, str]]:
    """``(version_label, exe_subdir)`` for an importer, or None if unrecognized."""
    entry = entry_for_importer(script_name)
    return (entry[2], entry[3]) if entry else None


# The ``--only`` selector each game's parser understands, keyed by catalog key.
# Fallout NV is single-runtime, so it takes no selector.
_ONLY_VERSION = {
    "se": "se", "ae": "ae", "ae16640": "16640", "ae17104": "17104", "svr": "vr",
    "f4og": "og", "f4ng": "ng", "f4ae": "ae", "f4221": "221", "f4240": "240", "f4vr": "vr",
    "fnv": None, "sf": "244", "sf236": "236",
}


def generation_target(script_name: str) -> Optional[Tuple[str, Optional[str]]]:
    """``(game, only_version)`` needed to regenerate an importer, or None.

    ``only_version`` restricts the parser to one runtime -- each costs a full
    clang AST cycle, so never rebuild an importer's siblings to fix one.
    """
    entry = entry_for_importer(script_name)
    if entry is None:
        return None
    return (entry[1], _ONLY_VERSION.get(entry[0]))
