# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
"""Refuse to start PyGhidra on a JPype build this release was not tested with.

run.py installs the JPype pinned in requirements.lock.txt and replaces any
other build.  Scripts started directly (``python scripts/run_headless.py``)
skip that step, so they check the installed build themselves.  JPype 1.8.0
and 1.8.1 (November 2026) make PyGhidra log an ``AttributeError: Java slot is
null`` traceback for many Java types at every start (jpype-project/jpype#1637).

``BGS_ALLOW_UNTESTED_JPYPE=1`` runs anyway.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Optional, Tuple

REPO = Path(__file__).resolve().parents[2]
LOCK = REPO / "requirements.lock.txt"
OVERRIDE_ENV = "BGS_ALLOW_UNTESTED_JPYPE"
MIN_PYTHON = (3, 11)            # run.py's lower bound; the lock covers 3.11-3.14
_CLAUSE = re.compile(r"^python_version\s*(<=|>=|==|!=|<|>)\s*['\"](\d+)\.(\d+)['\"]$")
_OPS = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
        ">=": lambda a, b: a >= b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b}


def _marker_holds(marker: str, python: Tuple[int, int]) -> Optional[bool]:
    """Evaluate ``python_version`` clauses joined by ``and``; None if unknown."""
    for clause in marker.split(" and "):
        match = _CLAUSE.match(clause.strip())
        if not match:
            return None
        op, major, minor = match.group(1), int(match.group(2)), int(match.group(3))
        if not _OPS[op](python, (major, minor)):
            return False
    return True


def tested_jpype_version(python: Tuple[int, int] = None, lock: Path = LOCK) -> Optional[str]:
    """The JPype1 version the lock pins for *python* (``(major, minor)``), or None."""
    python = tuple(python or sys.version_info[:2])
    if python < MIN_PYTHON:
        return None
    for line in lock.read_text(encoding="utf-8").splitlines():
        requirement, _, marker = line.partition(";")
        name, sep, version = requirement.strip().partition("==")
        if not sep or name.strip().lower() != "jpype1":
            continue
        if not marker.strip() or _marker_holds(marker.strip(), python):
            return version.strip()
    return None


def installed_jpype_version() -> Optional[str]:
    from importlib import metadata
    try:
        return metadata.version("JPype1")
    except metadata.PackageNotFoundError:
        return None


def jpype_problem(installed: Optional[str], tested: Optional[str],
                  python: Tuple[int, int]) -> Optional[str]:
    """Why this JPype cannot be used, or None when it is the tested build."""
    if tested is None:
        return ("Python {}.{} is outside the tested range (CPython 3.11 to 3.14, "
                "64-bit).".format(*python))
    if installed == tested:
        return None
    fix = ("Start the pipeline with `python run.py`, which installs the tested "
           "build, or run:\n    python -m pip install --no-deps --only-binary=:all: "
           "JPype1=={}".format(tested))
    if installed is None:
        return "JPype1 is not installed.\n" + fix
    known = ""
    if installed.startswith("1.8."):
        known = (" JPype 1.8.x makes PyGhidra log 'AttributeError: Java slot is "
                 "null' errors at every start (jpype-project/jpype#1637).")
    return ("JPype1 {} is installed, but this release is tested with JPype1 {} on "
            "Python {}.{}.{}\n{}".format(installed, tested, python[0], python[1], known, fix))


def require_tested_jpype() -> None:
    """Exit with a clear message unless the tested JPype build is installed."""
    python = tuple(sys.version_info[:2])
    problem = jpype_problem(installed_jpype_version(), tested_jpype_version(python), python)
    if problem is None:
        return
    if os.environ.get(OVERRIDE_ENV) == "1":
        print("WARNING: {}\n(continuing: {}=1)".format(problem, OVERRIDE_ENV))
        return
    print("ERROR: {}\nSet {}=1 to run anyway.".format(problem, OVERRIDE_ENV))
    sys.exit(2)


def resolve_ghidra_dir(ghidra_dir=None) -> Path:
    """Resolve Ghidra install root (explicit arg -> GHIDRA_INSTALL_DIR ->
    BGS_GHIDRA_DIR -> repo tools/ghidra)."""
    if ghidra_dir is not None:
        return Path(ghidra_dir).expanduser().resolve()
    configured = str(
        os.environ.get("GHIDRA_INSTALL_DIR")
        or os.environ.get("BGS_GHIDRA_DIR")
        or ""
    ).strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return REPO / "tools" / "ghidra"


def _ghidra_java_min(ghidra_dir: Path) -> int:
    props = Path(ghidra_dir) / "Ghidra" / "application.properties"
    try:
        for line in props.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.java.min="):
                return int(line.split("=", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return 0


def _jdk_major(home: Path) -> Optional[int]:
    try:
        text = (home / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(r'^JAVA_VERSION="(\d+)', text, re.MULTILINE)
    return int(m.group(1)) if m else None


def configure_java_home(ghidra_dir=None) -> Optional[Path]:
    """Select a JDK meeting Ghidra's ``application.java.min`` and set
    ``JAVA_HOME_OVERRIDE`` without writing per-user LaunchSupport files."""
    import shutil
    ghidra_root = resolve_ghidra_dir(ghidra_dir)
    java_name = "java.exe" if sys.platform == "win32" else "java"
    javac_name = "javac.exe" if sys.platform == "win32" else "javac"
    explicit = os.environ.get("JAVA_HOME_OVERRIDE") or os.environ.get("BGS_JDK_DIR")
    local_jdk = REPO / "tools" / "jdk"
    candidates = [
        explicit,
        str(local_jdk) if local_jdk.is_dir() else None,
        os.environ.get("JAVA_HOME"),
    ]
    path_java = shutil.which(java_name)
    if path_java:
        candidates.append(str(Path(path_java).resolve().parent.parent))
    minimum = _ghidra_java_min(ghidra_root)
    for raw in candidates:
        if not raw:
            continue
        home = Path(raw).expanduser().resolve()
        if ((home / "bin" / java_name).is_file()
                and (home / "bin" / javac_name).is_file()):
            major = _jdk_major(home)
            if major is not None and major < minimum:
                continue
            os.environ["JAVA_HOME_OVERRIDE"] = str(home)
            return home
    return None


def start_pyghidra(ghidra_dir=None, *, max_heap: Optional[str] = None,
                   vmargs=(), check_jpype: bool = True):
    """Centralized PyGhidra bootstrap: JPype guard, JDK env, heap args, start."""
    if check_jpype:
        require_tested_jpype()
    root = resolve_ghidra_dir(ghidra_dir)
    os.environ["GHIDRA_INSTALL_DIR"] = str(root)
    configure_java_home(root)
    if not max_heap:
        max_heap = str(os.environ.get("BGS_GHIDRA_MAX_HEAP") or "").strip() or None
    if max_heap or vmargs:
        from pyghidra.launcher import HeadlessPyGhidraLauncher
        launcher = HeadlessPyGhidraLauncher(install_dir=root)
        if max_heap:
            launcher.add_vmargs("-Xmx" + str(max_heap))
        for arg in vmargs or ():
            launcher.add_vmargs(str(arg))
        launcher.start()
        return launcher
    import pyghidra
    pyghidra.start(install_dir=root)
    return None
