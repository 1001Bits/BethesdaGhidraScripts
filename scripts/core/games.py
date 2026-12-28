"""Opt-in Windows registry discovery for installed Bethesda games + safe staging.

Reads Bethesda Softworks and Steam Uninstall registry entries on Windows to
locate installed executables and optionally copy them into the repository's
``exes/<game>/<subdir>/`` folders (preserving ``VERSION_CATALOG`` layout and
SHA-256 identity binding).  Existing executables are never deleted -- replaced
copies are renamed aside to ``<exe>.replaced-<version>``.

Nothing here runs automatically without explicit opt-in (``python run.py
discover-games``) and nothing touches the user's Desktop.
"""
from __future__ import annotations

import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

_CORE_DIR = Path(__file__).resolve().parent
REPO_DIR = _CORE_DIR.parent.parent
EXES_DIR = REPO_DIR / "exes"

if str(_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(_CORE_DIR))

from pe_version import get_pe_version  # noqa: E402


def _build(*wanted: int) -> Callable[[tuple[int, ...] | None], bool]:
    return lambda version: bool(version) and tuple(version[:len(wanted)]) == wanted


@dataclass(frozen=True)
class Title:
    label: str
    game: str           # folder under exes/
    exe: str
    folders: dict       # folder under exes/<game>/ -> accepts(version)
    registry: str       # key under Bethesda Softworks (empty if Steam-only)
    steam_ids: tuple    # Steam App IDs for Uninstall registry lookup


TITLES = (
    Title("Skyrim Special Edition", "skyrim", "SkyrimSE.exe",
          {"se": _build(1, 5, 97),
           "16640": _build(1, 6, 640),
           "ae": _build(1, 6, 1170),
           "17104": _build(1, 7, 104)},
          "Skyrim Special Edition", (489830,)),
    Title("Skyrim VR", "skyrim", "SkyrimVR.exe",
          {"vr": _build(1, 4, 15)},
          "Skyrim VR", (611670,)),
    Title("Fallout 4", "f4", "Fallout4.exe",
          {"og": _build(1, 10, 163),
           "ng": _build(1, 10, 984),
           "ae": _build(1, 11, 191),
           "221": _build(1, 11, 221),
           "240": _build(1, 11, 240)},
          "Fallout4", (377160,)),
    Title("Fallout 4 VR", "f4", "Fallout4VR.exe",
          {"vr": _build(1, 2, 72)},
          "Fallout 4 VR", (611660,)),
    Title("Fallout: New Vegas", "fnv", "FalloutNV.exe",
          {"og": _build(1, 4, 0, 525)},
          "FalloutNV", (22380, 22490)),
    Title("Starfield", "starfield", "Starfield.exe",
          {"sf": _build(1, 16, 236),
           "244": _build(1, 16, 244)},
          "Starfield", (1716740,)),
    Title("Fallout 76 (profile)", "fo76", "Project76Profile.exe",
          {"profile": lambda _version: True},
          "Fallout76", (1151340,)),
    Title("The Elder Scrolls Online", "eso", "eso64.exe",
          {"live": lambda version: bool(version)},
          "", (306130,)),
)


def _registry_keys(title: Title):
    if title.registry:
        for root in (r"SOFTWARE\WOW6432Node", "SOFTWARE"):
            yield root + "\\Bethesda Softworks\\" + title.registry, "Installed Path"
    for app in title.steam_ids:
        for root in ("SOFTWARE", r"SOFTWARE\WOW6432Node"):
            yield (
                root + r"\Microsoft\Windows\CurrentVersion\Uninstall\Steam App {}".format(app),
                "InstallLocation",
            )


def find_installed_exe(title: Title) -> Path | None:
    """Locate an installed game executable via Windows registry, or None."""
    try:
        import winreg
    except ImportError:
        return None
    for path, value in _registry_keys(title):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                folder = winreg.QueryValueEx(key, value)[0]
        except OSError:
            continue
        if not folder:
            continue
        for candidate in (Path(folder) / title.exe, Path(folder) / "game" / "client" / title.exe):
            if candidate.is_file():
                return candidate
    return None


def _version_of(exe: Path) -> tuple[int, ...] | None:
    version = get_pe_version(str(exe))
    return tuple(version) if version else None


def _text(version) -> str:
    return ".".join(str(x) for x in version) if version else "unknown"


def folder_for_version(title: Title, version: tuple[int, ...] | None) -> str | None:
    for name, accepts in title.folders.items():
        if accepts(version):
            return name
    return None


def set_aside(path: Path, version: str | None) -> Path | None:
    """Rename an existing file/dir instead of deleting it."""
    if not path.exists():
        return None
    tag = version or "unknown"
    base = path.with_name("{}.replaced-{}".format(path.name, tag))
    target, n = base, 1
    while target.exists():
        n += 1
        target = base.with_name("{}-{}".format(base.name, n))
    print("  Moving existing {} ({}) to {}".format(path.name, tag, target.name))
    path.rename(target)
    return target


def existing_exe(game: str, folder: str, exes_dir: Path = EXES_DIR) -> Path | None:
    path = exes_dir / game / folder
    if not path.is_dir():
        return None
    found = [p for p in sorted(path.glob("*.exe")) if "unpacked" not in p.name.lower()]
    return found[0] if found else None


def detect_installed(exes_dir: Path = EXES_DIR):
    """Return ``[(title, exe_path, version, target_subdir)]`` for detected installs."""
    found = []
    for title in TITLES:
        try:
            installed = find_installed_exe(title)
        except Exception as exc:
            print("  WARNING: could not inspect {}: {}".format(title.label, exc))
            continue
        if installed is None:
            continue
        version = _version_of(installed)
        subdir = folder_for_version(title, version)
        found.append((title, installed, version, subdir))
    return found


def import_installed(title: Title, exe: Path, exes_dir: Path = EXES_DIR) -> Path | None:
    """Safely copy *exe* into ``exes/<game>/<subdir>/`` unless that exact version is present."""
    version = _version_of(exe)
    subdir = folder_for_version(title, version)
    if not subdir:
        print("  WARNING: {} {} is not a supported runtime folder; skipped.".format(
            title.label, _text(version)))
        return None
    folder = exes_dir / title.game / subdir
    print("  Installed {}: {} ({})".format(title.label, _text(version), exe))
    current = existing_exe(title.game, subdir, exes_dir=exes_dir)
    have = _version_of(current) if current else None
    if current and have == version:
        print("  exes/{}/{}/ already has this version.".format(title.game, subdir))
        return current
    folder.mkdir(parents=True, exist_ok=True)
    # Stale unpacked outputs belong to the older exe and must not be reused.
    for stale in folder.glob("*unpacked*"):
        stale.unlink()
    partial = folder / (title.exe + ".part")
    shutil.copyfile(exe, partial)
    destination = folder / title.exe
    for old in dict.fromkeys(p for p in (current, destination) if p and p.exists()):
        if old.exists():
            set_aside(old, _text(_version_of(old)))
    partial.replace(destination)
    print("  Copied to exes/{}/{}/".format(title.game, subdir))
    return destination
