#!/usr/bin/env python3
"""
Interactive launcher for Bethesda Ghidra Scripts.

Presents a menu of actions: update submodules, rebuild import scripts,
run the headless Ghidra import, open Ghidra, etc.

Usage:
  python run.py            Interactive menu
  python run.py setup      Install prerequisites + tools (non-interactive)
  python run.py build      Generate scripts + headless import (non-interactive)
  python run.py all        Full pipeline: setup + build + open Ghidra
  python run.py clean      Remove only the generated pipeline project/state
"""
import contextlib
import json
import importlib.metadata
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

def _resolve_ghidra_dir(repo_dir, environ=None):
    """Use an explicitly configured Ghidra (GHIDRA_INSTALL_DIR / BGS_GHIDRA_DIR)
    before the local tool cache."""
    environ = os.environ if environ is None else environ
    configured = str(
        environ.get("GHIDRA_INSTALL_DIR")
        or environ.get("BGS_GHIDRA_DIR")
        or ""
    ).strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(repo_dir) / "tools" / "ghidra"


def _resolve_llvm_dir(repo_dir, environ=None):
    """Use BGS_LLVM_DIR when explicitly set, else the local tool cache."""
    environ = os.environ if environ is None else environ
    configured = str(environ.get("BGS_LLVM_DIR") or "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(repo_dir) / "tools" / "llvm"


REPO_DIR      = Path(__file__).resolve().parent
EXES_ROOT     = REPO_DIR / "exes"
SCRIPTS_DIR   = REPO_DIR / "scripts"
TOOLS_DIR     = REPO_DIR / "tools"
GHIDRA_DIR    = _resolve_ghidra_dir(REPO_DIR)
JDK_DIR       = TOOLS_DIR / "jdk"
VENV_DIR      = REPO_DIR / ".venv"
STEAMLESS_DIR = TOOLS_DIR / "Steamless"
LLVM_DIR      = _resolve_llvm_dir(REPO_DIR)
FAKEPDB_DIR   = TOOLS_DIR / "fakepdb"

GHIDRA_SCRIPTS_DIR  = REPO_DIR / "ghidrascripts"
PROJECTS_DIR        = REPO_DIR / "ghidraprojects"
GHIDRA_PROJECT_NAME = "BethesdaGhidraScripts"
STATE_FILE          = REPO_DIR / ".last_run_state"
TOOLCHAIN_LOCK_FILE = REPO_DIR / "toolchain.lock.json"

PINNED_GHIDRA_VERSION = "12.1.4"
PINNED_STEAMLESS_VERSION = "3.1.0.5"
PINNED_LLVM_VERSION = "23.1.7"
PINNED_FAKEPDB_VERSION = "0.3"

GHIDRA_RELEASES_URL = (
    "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/tags/"
    "Ghidra_12.1.4_build")
STEAMLESS_RELEASES_URL = (
    "https://api.github.com/repos/atom0s/Steamless/releases/tags/v3.1.0.5")
LLVM_RELEASES_URL = (
    "https://api.github.com/repos/llvm/llvm-project/releases/tags/llvmorg-23.1.7")
FAKEPDB_RELEASES_URL = (
    "https://api.github.com/repos/Mixaill/FakePDB/releases/tags/v0.3")

LOCKED_ASSET_DIGESTS = {
    "ghidra_12.1.4_PUBLIC_20260921.zip":
        "sha256:ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db",
    "Steamless.v3.1.0.5.-.by.atom0s.zip":
        "sha256:e3e2d22e098ff3fb359b2876aa2bed9596f0501e6ff588cbffae90a76d2dc4f5",
    "clang+llvm-23.1.7-x86_64-pc-windows-msvc.tar.xz":
        "sha256:3e54d03209f260e806a303304766ce1c8451b931f846fbfb94938416c632eac0",
    "clang+llvm-23.1.7-aarch64-pc-windows-msvc.tar.xz":
        "sha256:68c706884a3f12f1946affcb70f1b35563324a35c0a1c4b8daf1d50f2cb8fd9c",
    "fakepdb_v0.3.zip":
        "sha256:198708824d69648d5822f7867b09a1f760f15debb0a340925f3a57523a249043",
}
PINNED_STEAMLESS_CLI_SHA256 = (
    "70cd54354865ede605ec0fbfadf15f5302aa85a777394f28b0de6acfd243e795")
PINNED_FAKEPDB_EXE_SHA256 = (
    "576dbe7d9a7154608fe967b8ccde2e7a69799c185c381a43727a283002efe662")

SUPPORTED_PYTHON_MIN = (3, 11)
SUPPORTED_PYTHON_MAX = (3, 14)


def _python_minor(version_info=None):
    version_info = sys.version_info if version_info is None else version_info
    return int(version_info[0]), int(version_info[1])


def _python_compatibility_error(version_info=None, maxsize=None):
    minor = _python_minor(version_info)
    maxsize = sys.maxsize if maxsize is None else maxsize
    if minor < SUPPORTED_PYTHON_MIN:
        return ("CPython 3.11 through 3.14 (64-bit) is required; found "
                "{}.{}.".format(*minor))
    if minor > SUPPORTED_PYTHON_MAX:
        return ("CPython {}.{} is not yet supported by the locked NumPy/JPype "
                "runtime; use CPython 3.11 through 3.14 (64-bit).".format(
                    *minor))
    if maxsize <= 2 ** 32:
        return "64-bit CPython is required by Ghidra and the locked toolchain."
    return None


def _require_supported_python():
    error = _python_compatibility_error()
    if error:
        print("  ERROR: " + error)
        raise SystemExit(1)


def _jpype_requirement(version_info=None):
    # PyGhidra 3.1.0 pins JPype 1.5.2, whose published wheels stop at
    # CPython 3.13.  JPype 1.7.1 fixes the 1.6.0 Windows import race and is
    # the tested compatibility bridge for CPython 3.14 (1.8.x hits
    # jpype-project/jpype#1637 under PyGhidra).
    if _python_minor(version_info) >= (3, 14):
        return "JPype1==1.7.1"
    return "JPype1==1.5.2"


def _numpy_requirement(version_info=None):
    # NumPy 2.5.x requires Python 3.12+; keep 2.4.6 on CPython 3.11.
    if _python_minor(version_info) >= (3, 12):
        return "numpy==2.5.5"
    return "numpy==2.4.6"


PYTHON_LOCK_REQUIREMENTS = frozenset({
    "pyghidra==3.1.0",
    "JPype1==1.5.2; python_version < '3.14'",
    "JPype1==1.7.1; python_version >= '3.14' and python_version < '3.15'",
    "packaging==26.4",
    "typing_extensions==4.16.0",
    "capstone==5.0.9",
    "numpy==2.4.6; python_version < '3.12'",
    "numpy==2.5.5; python_version >= '3.12' and python_version < '3.15'",
})

REQUIRED_PACKAGES = {
    "pyghidra": "pyghidra==3.1.0",
    "jpype": _jpype_requirement(),
    "packaging": "packaging==26.4",
    "typing_extensions": "typing_extensions==4.16.0",
    # capstone + numpy are only consumed by scripts/commonlibf4/run_bytesig_port.py
    # for the masked-retry pass that wildcards rel32 / rip-rel operands on
    # cross-build matches (AE -> OG / VR).  Without them the byte-sig port still
    # works for exact 32-byte matches; masked Pass 2 is skipped with a notice.
    "capstone": "capstone==5.0.9",
    "numpy":    _numpy_requirement(),
}

# Loose core modules are shared by the launcher, generators and PyGhidra
# runner.  Keeping binary identity in one place prevents mtime-only cache and
# stale-project decisions from drifting apart.
sys.path.insert(0, str(SCRIPTS_DIR / "core"))
from binary_identity import canonical_identity, inspect_pe  # noqa: E402
from pdb_identity import (  # noqa: E402
    PDBIdentityError,
    validate_repo_llvm_install,
    write_llvm_install_receipt,
)
from steamless import ensure_unpacked as _ensure_unpacked  # noqa: E402
from fakepdb_tool import (  # noqa: E402
    FakePDBToolError,
    validate_fakepdb_install,
    write_fakepdb_receipt,
)
from importer_binding import (  # noqa: E402
    ImporterBindingError,
    extract_target_manifests,
    require_current_importer,
)
from ghidra_project import (  # noqa: E402
    PROJECT_LOCKED_EXIT,
    is_lock_error,
    lock_files,
    lock_message,
)


# Supported runtime versions -- defined in scripts/core/version_catalog.py so the
# importer-identity check can name the exact staging directory in its errors.
# Each tuple: (key, game, version_label, exe_subdir, script_name, source); a
# runtime without CommonLib headers has script_name None and is improved by
# scripts/generic_pipeline.py instead of a generated importer.
from version_catalog import (  # noqa: E402
    VERSION_CATALOG,
    entry_for_exe_dir,
    entry_for_importer,
    generation_target,
    generic_entry_for_program,
    has_importer,
    pipeline_program_path,
)

API_HEADERS = {
    "Accept": "application/vnd.github.v3+json",
    "User-Agent": "BethesdaGhidraScripts",
}


# =====================================================================
#  Helpers
# =====================================================================

def _header(msg):
    print(f"\n{'=' * 60}\n  {msg}\n{'=' * 60}")


def _java_major(home):
    """The JDK's major version from its ``release`` file, or None if unknown."""
    try:
        text = (home / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r'^JAVA_VERSION="(\d+)', text, re.MULTILINE)
    return int(match.group(1)) if match else None


def _configure_java_home_override():
    """Give PyGhidra a JDK without writing Ghidra's per-user settings.

    PyGhidra otherwise asks Ghidra's LaunchSupport helper to discover a JDK
    with ``-save``.  That writes ``java_home.save`` below the user's roaming
    profile, which is unnecessary global state and fails in restricted or
    portable environments.  Prefer an explicit override, then JAVA_HOME,
    then the JDK that owns the ``java`` executable on PATH.  A JDK too old for
    Ghidra is passed over.
    """
    java_name = "java.exe" if sys.platform == "win32" else "java"
    javac_name = "javac.exe" if sys.platform == "win32" else "javac"
    explicit = os.environ.get("JAVA_HOME_OVERRIDE") or os.environ.get("BGS_JDK_DIR")
    local_jdk = str(JDK_DIR) if JDK_DIR.is_dir() else None
    candidates = [explicit, local_jdk, os.environ.get("JAVA_HOME")]
    path_java = shutil.which(java_name)
    if path_java:
        candidates.append(str(Path(path_java).resolve().parent.parent))

    minimum = int(_ghidra_property(GHIDRA_DIR, "application.java.min") or 0)
    too_old = []
    for raw_home in candidates:
        if not raw_home:
            continue
        home = Path(raw_home).expanduser().resolve()
        if ((home / "bin" / java_name).is_file() and
                (home / "bin" / javac_name).is_file()):
            major = _java_major(home)
            if major is not None and major < minimum:
                too_old.append(f"JDK {major} in {home}")
                continue
            os.environ["JAVA_HOME_OVERRIDE"] = str(home)
            return home

    if too_old:
        raise RuntimeError(
            f"Ghidra {_ghidra_version(GHIDRA_DIR)} needs JDK {minimum} or "
            f"later, but only found {', '.join(dict.fromkeys(too_old))}. "
            f"Install JDK {minimum} (or run `python run.py setup-jdk`) and "
            f"point JAVA_HOME or BGS_JDK_DIR at it.")
    if explicit:
        raise RuntimeError(
            f"JAVA_HOME_OVERRIDE / BGS_JDK_DIR does not name a usable JDK: {explicit}")
    raise RuntimeError(
        "A JDK is required for Ghidra, but no usable JAVA_HOME_OVERRIDE, "
        "BGS_JDK_DIR, JAVA_HOME, tools/jdk, or java/javac pair was found on PATH. "
        "Run `python run.py setup-jdk` to install Temurin JDK 21 into tools/jdk.")


def _download(url, dest, label="Downloading", expected_digest=None):
    digest = hashlib.sha256()
    with urllib.request.urlopen(url) as resp:
        total = int(resp.headers.get("Content-Length", 0))
        done = 0
        with open(dest, "wb") as f:
            while chunk := resp.read(1024 * 1024):
                f.write(chunk)
                digest.update(chunk)
                done += len(chunk)
                if total:
                    print(f"\r  {label}: {done * 100 // total}%", end="", flush=True)
        if total:
            print()
    actual = digest.hexdigest()
    if expected_digest:
        algorithm, _, expected = expected_digest.partition(":")
        if algorithm.lower() != "sha256" or actual.lower() != expected.lower():
            Path(dest).unlink(missing_ok=True)
            raise RuntimeError(
                f"download digest mismatch: expected {expected_digest}, "
                f"got sha256:{actual}")
    return actual


def _inside(root, candidate):
    try:
        Path(candidate).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def _safe_rmtree(root, target, label):
    root = Path(root).resolve()
    target = Path(target)
    try:
        resolved = target.resolve()
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"refusing to recursively delete {label} outside {root}: "
            f"{resolved if 'resolved' in locals() else target}") from exc
    if resolved == root:
        raise RuntimeError(f"refusing to recursively delete root {root}")
    shutil.rmtree(target)


def _safe_extract_zip(archive, destination):
    destination = Path(destination)
    for member in archive.infolist():
        target = destination / member.filename
        mode = member.external_attr >> 16
        if not _inside(destination, target) or stat.S_ISLNK(mode):
            raise RuntimeError(f"unsafe zip member: {member.filename}")
    archive.extractall(destination)


def _safe_extract_tar(archive, destination, predicate=None):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    # Single forward streaming pass avoids re-decompressing .tar.xz archives
    # while supporting selective extraction (e.g. LLVM tools + clang headers).
    use_filter = True
    for member in archive:
        if predicate is not None and not predicate(member.name):
            continue
        if use_filter:
            try:
                archive.extract(member, destination, filter="data")
                continue
            except TypeError:  # Python 3.11 compatibility
                use_filter = False
        target = destination / member.name
        if (not _inside(destination, target) or member.issym() or
                member.islnk() or member.isdev()):
            raise RuntimeError(f"unsafe tar member: {member.name}")
        archive.extract(member, destination)


def _llvm_wanted(member_name):
    """Extract only the LLVM tools and Clang builtin headers this repo uses."""
    parts = [p for p in Path(member_name.replace("\\", "/")).parts
             if p not in ("", ".")]
    if len(parts) < 2:
        return False
    rel = "/".join(parts[1:])
    if rel == "lib/clang" or rel.startswith("lib/clang/"):
        return True
    if rel in (
        "bin/clang", "bin/clang.exe",
        "bin/clang-cl", "bin/clang-cl.exe",
        "bin/llvm-pdbutil", "bin/llvm-pdbutil.exe",
        "bin/llvm-undname", "bin/llvm-undname.exe",
    ):
        return True
    return bool(re.fullmatch(r"bin/clang-\d+(?:\.exe)?", rel))


def _can_import(name):
    try:
        __import__(name)
        return True
    except ImportError:
        return False


# =====================================================================
#  Status detection
# =====================================================================

def _ghidra_property(path, name):
    props = path / "Ghidra" / "application.properties"
    if props.is_file():
        for line in props.read_text().splitlines():
            if line.startswith(name + "="):
                return line.split("=", 1)[1]
    return None


def _ghidra_version(path):
    return _ghidra_property(path, "application.version")


def _clang_version(executable=None):
    command = str(executable) if executable is not None else "clang"
    try:
        r = subprocess.run(
            [command, "--version"], capture_output=True, text=True, check=True)
        return r.stdout.strip().splitlines()[0]
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None


def _accept_clang_version(version_line):
    if not version_line:
        return False
    if PINNED_LLVM_VERSION in version_line:
        return True
    if os.environ.get("BGS_ALLOW_TOOLCHAIN_DRIFT"):
        print(f"  WARNING: using unpinned toolchain: {version_line}")
        return True
    print(f"  Found {version_line}, but LLVM {PINNED_LLVM_VERSION} is required.")
    return False


def _installed_clang_version():
    """Return the compiler generation can actually use, not merely PATH clang."""
    clang_name = "clang.exe" if sys.platform == "win32" else "clang"
    local_clang = LLVM_DIR / "bin" / clang_name
    if local_clang.is_file():
        try:
            validate_repo_llvm_install(REPO_DIR)
        except PDBIdentityError:
            pass
        else:
            version = _clang_version(local_clang)
            if version and PINNED_LLVM_VERSION in version:
                return version
    if os.environ.get("BGS_ALLOW_TOOLCHAIN_DRIFT"):
        return _clang_version()
    return None


def _discover_exes():
    """Return list of (game, version, exe_path) tuples."""
    found = []
    if not EXES_ROOT.is_dir():
        return found
    for game_dir in sorted(EXES_ROOT.iterdir()):
        if not game_dir.is_dir():
            continue
        for ver_dir in sorted(game_dir.iterdir()):
            if not ver_dir.is_dir():
                continue
            exes = [f for f in sorted(ver_dir.glob("*.exe"))
                    if "unpacked" not in f.name.lower()]
            if len(exes) > 1:
                raise RuntimeError(
                    f"Ambiguous target directory {ver_dir}: expected one "
                    f"original .exe, found {', '.join(p.name for p in exes)}")
            if exes:
                found.append((game_dir.name, ver_dir.name, exes[0]))
    return found


def _discover_games():
    return {g for g, _, _ in _discover_exes()}


def _generic_games():
    """Games whose every catalogued runtime is header-less (no importer)."""
    with_importer = {entry[1] for entry in VERSION_CATALOG if has_importer(entry)}
    return {entry[1] for entry in VERSION_CATALOG} - with_importer


def _project_exists():
    gpr = PROJECTS_DIR / GHIDRA_PROJECT_NAME / f"{GHIDRA_PROJECT_NAME}.gpr"
    return gpr.is_file()


def _scripts_exist(games):
    # A generated-script set is complete when every executable currently
    # staged for the selected games has its catalogued importer.  Requiring
    # importers for unstaged sibling versions makes a latest-only setup look
    # permanently incomplete and immediately goes stale when a version is
    # added to VERSION_CATALOG.
    for entry in VERSION_CATALOG:
        if entry[1] not in games or not has_importer(entry):
            continue
        exe_present, script_present, _ = _version_status(entry)
        if exe_present and not script_present:
            return False
    return True


def _get_submodule_entries():
    # GitHub release bundles expand every pinned submodule in-tree and
    # deliberately omit all .git metadata.  In that mode toolchain.lock.json
    # is the source manifest; require every declared tree to be present rather
    # than invoking a git-submodule command that cannot work in an archive.
    if not (REPO_DIR / ".git").exists():
        try:
            lock = json.loads(TOOLCHAIN_LOCK_FILE.read_text(encoding="utf-8"))
            locked_submodules = lock["submodules"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise RuntimeError("invalid or missing toolchain.lock.json") from exc
        return {
            path: (commit, " " if (REPO_DIR / path).is_dir() else "-")
            for path, commit in locked_submodules.items()
        }
    r = subprocess.run(
        ["git", "submodule", "status", "--recursive"],
        cwd=str(REPO_DIR), capture_output=True, text=True, check=True)
    entries = {}
    for raw_line in r.stdout.splitlines():
        prefix = raw_line[0] if raw_line and raw_line[0] in " +-U" else " "
        parts = raw_line.strip().split()
        if len(parts) >= 2:
            entries[parts[1]] = (parts[0].lstrip("+-U"), prefix)
    return entries


def _get_submodule_hashes():
    return {path: commit for path, (commit, _prefix)
            in _get_submodule_entries().items()}


def _assert_submodules_clean():
    entries = _get_submodule_entries()
    try:
        lock = json.loads(TOOLCHAIN_LOCK_FILE.read_text(encoding="utf-8"))
        locked_submodules = lock["submodules"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RuntimeError("invalid or missing toolchain.lock.json") from exc
    actual_hashes = {path: commit for path, (commit, _prefix)
                     in entries.items()}
    lock_mismatch = {
        path for path in set(actual_hashes) | set(locked_submodules)
        if actual_hashes.get(path) != locked_submodules.get(path)
    }
    if lock_mismatch and not os.environ.get("BGS_ALLOW_TOOLCHAIN_DRIFT"):
        raise RuntimeError(
            "submodule gitlinks do not match toolchain.lock.json: " +
            ", ".join(sorted(lock_mismatch)))
    if not (REPO_DIR / ".git").exists():
        missing = [path for path, (_commit, prefix) in entries.items()
                   if prefix != " "]
        if missing:
            raise RuntimeError(
                "expanded source bundle is missing locked source tree(s): " +
                ", ".join(sorted(missing)))
        return actual_hashes
    dirty = []
    revision_drift = [path for path, (_commit, prefix) in entries.items()
                      if prefix != " "]
    if revision_drift and not os.environ.get("BGS_ALLOW_TOOLCHAIN_DRIFT"):
        raise RuntimeError(
            "submodule revision differs from the committed gitlink or is "
            "uninitialized: " + ", ".join(sorted(revision_drift)) +
            ". Run `python run.py setup`.")
    for relative in sorted(entries):
        submodule = REPO_DIR / relative
        if not (submodule / ".git").exists():
            raise RuntimeError(
                f"submodule {relative} is not initialized; run `python "
                "run.py setup`")
        result = subprocess.run(
            ["git", "-C", str(submodule), "status", "--porcelain",
             "--untracked-files=all"],
            cwd=str(REPO_DIR), capture_output=True, text=True, check=True)
        if result.stdout.strip():
            dirty.append(relative)
    if dirty and not os.environ.get("BGS_ALLOW_DIRTY_SOURCES"):
        raise RuntimeError(
            "refusing non-reproducible generation from dirty submodule(s): " +
            ", ".join(dirty) + ". Stash/commit them, or set "
            "BGS_ALLOW_DIRTY_SOURCES=1 only for an explicit research build.")
    if dirty:
        print("  WARNING: explicit dirty-source research build: " +
              ", ".join(dirty))
    return {path: commit for path, (commit, _prefix) in entries.items()}


def _get_exe_fingerprints():
    fps = {}
    if EXES_ROOT.is_dir():
        for exe in EXES_ROOT.rglob("*.exe"):
            if "unpacked" in exe.name.lower() or _is_recovered_artifact(exe):
                continue
            rel = exe.relative_to(EXES_ROOT).as_posix()
            fps[rel] = canonical_identity(inspect_pe(str(exe)))
    return fps


def _load_state():
    if STATE_FILE.is_file():
        try:
            return json.loads(STATE_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def _save_state(submodules, exes):
    payload = json.dumps(
        {"submodules": submodules, "exes": exes}, indent=2) + "\n"
    fd, temp_name = tempfile.mkstemp(
        prefix=STATE_FILE.name + ".", suffix=".tmp", dir=str(REPO_DIR))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, STATE_FILE)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


# =====================================================================
#  Actions
# =====================================================================

def _ensure_python_packages(*, announce=False):
    """Install the locked runtime into the interpreter running this CLI.

    ``run.bat`` deliberately selects a supported Python version, not a
    particular global site-packages directory.  Every selected interpreter
    therefore has to be bootstrapped before the interactive menu can launch a
    PyGhidra subprocess.
    """
    missing = [pkg for imp, pkg in REQUIRED_PACKAGES.items()
               if not _requirement_satisfied(imp, pkg)]
    if announce or missing:
        _header("Python runtime")
        print(f"  Python {sys.version.split()[0]}")
    if missing:
        print(f"  Installing: {', '.join(missing)} ...")
        # Every direct and transitive runtime dependency is listed explicitly
        # in requirements.lock.txt.  --no-deps is intentional: PyGhidra 3.1.0
        # hard-pins JPype 1.5.2 (no cp314 wheel), and pip must not replace the
        # locked JPype/NumPy builds with untested ones.
        command = [
            sys.executable, "-m", "pip", "install", "--quiet", "--no-deps",
            "--only-binary=:all:", *missing]
        try:
            # uv/python-build-standalone interpreters register with the py
            # launcher but ship without pip; bootstrap it before using it.
            try:
                import pip  # noqa: F401
            except ImportError:
                subprocess.check_call(
                    [sys.executable, "-m", "ensurepip", "--upgrade"])
            subprocess.check_call(command)
        except (OSError, subprocess.CalledProcessError) as exc:
            quoted = subprocess.list2cmdline(command)
            raise RuntimeError(
                "Unable to prepare the selected Python interpreter {}. "
                "Check network/write access, or run this command manually:\n"
                "  {}".format(sys.executable, quoted)) from exc
        remaining = [pkg for imp, pkg in REQUIRED_PACKAGES.items()
                     if not _requirement_satisfied(imp, pkg)]
        if remaining:
            raise RuntimeError(
                "Python dependency installation did not produce the locked "
                "runtime: " + ", ".join(remaining))
    if announce or missing:
        print("  Python packages: OK")


def check_prerequisites():
    _require_supported_python()
    _ensure_python_packages(announce=True)
    # Warn early on Windows if MSVC C++ / Windows SDK headers are missing.
    from clang_types import check_msvc_build_tools
    missing_vc = check_msvc_build_tools()
    if missing_vc:
        print(
            "  WARNING: missing {} -- CommonLib header parsing needs Visual "
            "Studio Build Tools ('Desktop development with C++') + Windows SDK."
            .format(", ".join(missing_vc)))


def setup_venv(python_executable=None):
    """Create or verify an isolated repo-local ``.venv`` (cross-platform, opt-in)."""
    _header("Virtual environment (.venv)")
    base_py = (
        python_executable
        or os.environ.get("BGS_PYTHON")
        or sys.executable
    )
    venv_py = (
        VENV_DIR / "Scripts" / "python.exe"
        if sys.platform == "win32" else VENV_DIR / "bin" / "python"
    )
    if not venv_py.is_file():
        print(f"  Creating {VENV_DIR} using {base_py} ...")
        subprocess.check_call([str(base_py), "-m", "venv", str(VENV_DIR)])
    print(f"  Installing locked packages into {VENV_DIR} ...")
    subprocess.check_call([
        str(venv_py), "-m", "pip", "install", "--quiet", "--no-deps",
        "--only-binary=:all:", *REQUIRED_PACKAGES.values(),
    ])
    print(f"  Ready: {venv_py}")
    return venv_py


def setup_jdk(feature_version=21):
    """Install Adoptium Temurin JDK (cross-platform, SHA-256 verified) into tools/jdk."""
    _header(f"Temurin JDK {feature_version}")
    if os.environ.get("BGS_JDK_DIR"):
        home = _configure_java_home_override()
        print(f"  Using BGS_JDK_DIR: {home}")
        return home
    java_name = "java.exe" if sys.platform == "win32" else "java"
    if (JDK_DIR / "bin" / java_name).is_file():
        major = _java_major(JDK_DIR)
        if major is not None and major >= feature_version:
            print(f"  JDK {major} already installed in {JDK_DIR}")
            return JDK_DIR

    os_name = {"win32": "windows", "darwin": "mac"}.get(sys.platform, "linux")
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x64"
    meta_url = (
        f"https://api.adoptium.net/v3/assets/latest/{feature_version}/hotspot"
        f"?architecture={arch}&image_type=jdk&os={os_name}&vendor=eclipse"
    )
    req = urllib.request.Request(meta_url, headers=API_HEADERS)
    with urllib.request.urlopen(req) as resp:
        assets = json.loads(resp.read())
    if not assets:
        raise RuntimeError(f"No Temurin JDK {feature_version} asset found for {os_name}/{arch}")
    pkg = assets[0]["binary"]["package"]
    url = pkg["link"]
    expected = "sha256:" + pkg["checksum"]
    ext = ".zip" if url.endswith(".zip") else ".tar.gz"
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        archive = Path(tmp.name)
    try:
        _download(url, archive, label=f"Temurin JDK {feature_version}", expected_digest=expected)
        TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".jdk-stage-",
                                         dir=str(TOOLS_DIR)) as extract_dir:
            if ext == ".zip":
                with zipfile.ZipFile(archive) as zf:
                    _safe_extract_zip(zf, extract_dir)
            else:
                with tarfile.open(archive, "r:gz") as tf:
                    _safe_extract_tar(tf, extract_dir)
            hits = [p.parent.parent for p in Path(extract_dir).rglob(java_name)
                    if p.parent.name == "bin" and p.is_file()]
            if not hits:
                raise RuntimeError("Downloaded JDK archive does not contain bin/" + java_name)
            root = hits[0]
            if JDK_DIR.exists():
                _safe_rmtree(TOOLS_DIR, JDK_DIR, "JDK installation")
            shutil.move(str(root), str(JDK_DIR))
    finally:
        archive.unlink(missing_ok=True)
    print(f"  Installed Temurin JDK {feature_version} into {JDK_DIR}")
    return JDK_DIR


def discover_installed_games(copy=False):
    """Opt-in Windows registry scan for installed Bethesda games (never creates shortcuts)."""
    _header("Discover Installed Games")
    from games import detect_installed, import_installed
    found = detect_installed(EXES_ROOT)
    if not found:
        print("  No installed supported Bethesda games found via registry.")
        return []
    for title, exe, version, subdir in found:
        ver_text = ".".join(str(x) for x in version) if version else "unknown"
        dest = f"exes/{title.game}/{subdir}/" if subdir else "(unsupported version)"
        print(f"  - {title.label:<26} {ver_text:<14} -> {dest}  [{exe}]")
        if copy and subdir:
            import_installed(title, exe, EXES_ROOT)
    if not copy:
        print("\n  Re-run with `python run.py discover-games --copy` to stage detected exes.")
    return found


def update_submodules():
    _header("Update Submodules")
    if not (REPO_DIR / ".git").exists():
        revisions = _assert_submodules_clean()
        print("  Expanded source bundle: {} locked source trees are present; "
              "no Git update is required.".format(len(revisions)))
        return
    # If an uninitialized submodule directory is already populated without
    # .git metadata (e.g. from an expanded source archive dropped into a git
    # checkout), git refuses to clone into a non-empty directory.  Temporarily
    # set those trees aside, run the git update, and restore them on failure.
    moved = []
    backup_root = None
    try:
        entries = _get_submodule_entries()
        non_git = [
            rel for rel, (_commit, prefix) in sorted(entries.items())
            if prefix == "-"
            and (REPO_DIR / rel).is_dir()
            and not (REPO_DIR / rel / ".git").exists()
            and any((REPO_DIR / rel).iterdir())
        ]
        if non_git:
            backup_root = Path(tempfile.mkdtemp(
                prefix=".submod-backup-", dir=str(REPO_DIR)))
            for rel in non_git:
                src = REPO_DIR / rel
                dst = backup_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src), str(dst))
                src.mkdir(parents=True, exist_ok=True)
                moved.append((src, dst))
            print(f"  Replacing {len(moved)} uninitialized non-git submodule "
                  f"tree(s) with committed Git checkouts ...")
        subprocess.run(
            ["git", "submodule", "update", "--init", "--recursive"],
            cwd=str(REPO_DIR), check=True)
        _assert_submodules_clean()
    except Exception:
        for src, dst in reversed(moved):
            if src.exists():
                shutil.rmtree(src, ignore_errors=True)
            if dst.exists():
                shutil.move(str(dst), str(src))
        raise
    finally:
        if backup_root is not None and backup_root.exists():
            shutil.rmtree(backup_root, ignore_errors=True)
    print("  Checked out committed submodule revisions.")


def setup_ghidra():
    _header("Ghidra")

    old_ghidra = REPO_DIR / "ghidra"
    if not GHIDRA_DIR.exists() and old_ghidra.exists() and _ghidra_version(old_ghidra):
        print("  Migrating Ghidra to tools/ ...")
        TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        shutil.move(str(old_ghidra), str(GHIDRA_DIR))

    ver = _ghidra_version(GHIDRA_DIR)
    if ver:
        if (ver != PINNED_GHIDRA_VERSION and
                not os.environ.get("BGS_ALLOW_TOOLCHAIN_DRIFT")):
            raise RuntimeError(
                f"Ghidra {ver} is installed in {GHIDRA_DIR}, but this "
                f"repository is pinned to {PINNED_GHIDRA_VERSION}. To upgrade, "
                "rename or delete that folder (and unset GHIDRA_INSTALL_DIR if "
                "you set it), then run this step again. To keep "
                f"{ver} instead, set BGS_ALLOW_TOOLCHAIN_DRIFT=1, but only after "
                "running the tests.")
        print(f"  Ghidra {ver} (installed)")
        return

    print(f"  Fetching pinned Ghidra {PINNED_GHIDRA_VERSION} ...")
    req = urllib.request.Request(GHIDRA_RELEASES_URL, headers=API_HEADERS)
    with urllib.request.urlopen(req) as resp:
        release = json.loads(resp.read())

    asset = next((a for a in release.get("assets", [])
                  if a["name"] == "ghidra_12.1.4_PUBLIC_20260921.zip"), None)
    if not asset:
        print("  ERROR: no Ghidra zip found in pinned release")
        sys.exit(1)

    size_mb = asset.get("size", 0) / 1024 / 1024
    print(f"  {asset['name']} ({size_mb:.0f} MB)")

    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        _download(asset["browser_download_url"], tmp_path,
                  expected_digest=LOCKED_ASSET_DIGESTS[asset["name"]])
        print("  Extracting ...")
        TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".ghidra-stage-",
                                         dir=str(TOOLS_DIR)) as tmpdir:
            with zipfile.ZipFile(tmp_path) as zf:
                _safe_extract_zip(zf, tmpdir)
            roots = [p for p in Path(tmpdir).iterdir() if p.is_dir()]
            src = roots[0] if len(roots) == 1 else Path(tmpdir)
            if GHIDRA_DIR.exists():
                _safe_rmtree(TOOLS_DIR, GHIDRA_DIR, "Ghidra installation")
            shutil.move(str(src), str(GHIDRA_DIR))
    finally:
        tmp_path.unlink(missing_ok=True)

    ver = _ghidra_version(GHIDRA_DIR)
    if ver != PINNED_GHIDRA_VERSION:
        raise RuntimeError(
            f"downloaded Ghidra version {ver!r}; expected {PINNED_GHIDRA_VERSION}")
    print(f"  Ghidra {ver or '?'} installed")


def setup_steamless():
    if sys.platform != "win32":
        return

    _header("Steamless")
    cli = STEAMLESS_DIR / "Steamless.CLI.exe"
    if cli.is_file():
        cli_manifest = inspect_pe(str(cli))
        # The SHA-256 IS the identity.  atom0s ships release v3.1.0.5 with a
        # 3.1.0.0 version resource, so the embedded version is advisory only
        # -- gating on it rejects the exact pinned binary.
        mismatch = (cli_manifest.get("sha256", "").lower() !=
                    PINNED_STEAMLESS_CLI_SHA256)
        if mismatch and not os.environ.get("BGS_ALLOW_TOOLCHAIN_DRIFT"):
            raise RuntimeError(
                "Steamless.CLI.exe SHA-256 {} is installed; expected the "
                "pinned {} binary ({}...).  Delete tools/Steamless to "
                "re-fetch it.".format(
                    (cli_manifest.get("sha256") or "unknown")[:12],
                    PINNED_STEAMLESS_VERSION, PINNED_STEAMLESS_CLI_SHA256[:12]))
        print("  Steamless CLI: OK ({}...)".format(
            PINNED_STEAMLESS_CLI_SHA256[:12]))
        return

    print(f"  Fetching pinned Steamless {PINNED_STEAMLESS_VERSION} ...")
    req = urllib.request.Request(STEAMLESS_RELEASES_URL, headers=API_HEADERS)
    try:
        with urllib.request.urlopen(req) as resp:
            release = json.loads(resp.read())
    except Exception as e:
        raise RuntimeError(f"could not fetch pinned Steamless release: {e}") from e

    asset = next((a for a in release.get("assets", [])
                  if a["name"] == "Steamless.v3.1.0.5.-.by.atom0s.zip"), None)
    if not asset:
        raise RuntimeError("pinned Steamless asset is absent from its release")

    print(f"  {asset['name']}")
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        _download(asset["browser_download_url"], tmp_path,
                  expected_digest=LOCKED_ASSET_DIGESTS[asset["name"]])
        with tempfile.TemporaryDirectory() as tmpdir:
            with zipfile.ZipFile(tmp_path) as zf:
                _safe_extract_zip(zf, tmpdir)
            hits = list(Path(tmpdir).rglob("Steamless.CLI.exe"))
            if len(hits) != 1:
                raise RuntimeError(
                    "pinned Steamless archive contains {} CLI candidates; "
                    "expected exactly one".format(len(hits)))
            src = hits[0].parent
            STEAMLESS_DIR.mkdir(parents=True, exist_ok=True)
            shutil.copytree(str(src), str(STEAMLESS_DIR), dirs_exist_ok=True)
    finally:
        tmp_path.unlink(missing_ok=True)

    installed = inspect_pe(str(STEAMLESS_DIR / "Steamless.CLI.exe"))
    if installed.get("sha256", "").lower() != PINNED_STEAMLESS_CLI_SHA256:
        raise RuntimeError("installed Steamless CLI hash does not match lock")
    print("  Steamless CLI installed")
    (STEAMLESS_DIR / ".bgs-version").write_text(
        PINNED_STEAMLESS_VERSION + "\n", encoding="utf-8")


def setup_fakepdb():
    """Install the stable, hash-pinned public-symbol PDB generator."""
    if sys.platform != "win32":
        print("  FakePDB generation is available only on Windows")
        return
    _header("FakePDB")
    try:
        executable = validate_fakepdb_install(REPO_DIR)
        print(f"  FakePDB {PINNED_FAKEPDB_VERSION}: {executable} (verified)")
        return
    except FakePDBToolError as exc:
        print(f"  Local FakePDB is absent/unverified: {exc}")

    req = urllib.request.Request(FAKEPDB_RELEASES_URL, headers=API_HEADERS)
    with urllib.request.urlopen(req) as resp:
        release = json.loads(resp.read())
    asset_name = "fakepdb_v0.3.zip"
    asset = next((candidate for candidate in release.get("assets", [])
                  if candidate.get("name") == asset_name), None)
    if asset is None:
        raise RuntimeError("pinned FakePDB asset is absent from release v0.3")
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as temporary:
        archive = Path(temporary.name)
    try:
        archive_hash = _download(
            asset["browser_download_url"], archive,
            expected_digest=LOCKED_ASSET_DIGESTS[asset_name])
        with tempfile.TemporaryDirectory() as extract_dir:
            with zipfile.ZipFile(archive) as zipped:
                _safe_extract_zip(zipped, extract_dir)
            hits = list(Path(extract_dir).rglob("fakepdb.exe"))
            if len(hits) != 1:
                raise RuntimeError(
                    "pinned FakePDB archive contains {} executable candidates; "
                    "expected exactly one".format(len(hits)))
            actual_hash = hashlib.sha256(hits[0].read_bytes()).hexdigest()
            if actual_hash != PINNED_FAKEPDB_EXE_SHA256:
                raise RuntimeError(
                    "FakePDB executable hash does not match toolchain lock")
            if FAKEPDB_DIR.exists():
                _safe_rmtree(TOOLS_DIR, FAKEPDB_DIR, "FakePDB installation")
            FAKEPDB_DIR.mkdir(parents=True)
            shutil.copy2(str(hits[0]), str(FAKEPDB_DIR / "fakepdb.exe"))
        write_fakepdb_receipt(REPO_DIR, archive_hash)
        validate_fakepdb_install(REPO_DIR)
    finally:
        archive.unlink(missing_ok=True)
    print(f"  FakePDB {PINNED_FAKEPDB_VERSION} installed (receipt verified)")


def _ensure_clang():
    clang_name = "clang.exe" if sys.platform == "win32" else "clang"
    if os.environ.get("BGS_LLVM_DIR"):
        override_clang = LLVM_DIR / "bin" / clang_name
        if not override_clang.is_file():
            raise RuntimeError(
                f"BGS_LLVM_DIR does not contain bin/{clang_name}: {LLVM_DIR}")
        os.environ["PATH"] = (str(LLVM_DIR / "bin") + os.pathsep +
                              os.environ.get("PATH", ""))
        print(f"  {_clang_version(override_clang)} (BGS_LLVM_DIR)")
        return
    local_clang = LLVM_DIR / "bin" / clang_name

    if local_clang.is_file():
        try:
            validate_repo_llvm_install(REPO_DIR)
            ver = _clang_version(local_clang)
            if _accept_clang_version(ver):
                os.environ["PATH"] = (str(LLVM_DIR / "bin") + os.pathsep +
                                      os.environ.get("PATH", ""))
                print(f"  {ver} (receipt verified)")
                return
        except PDBIdentityError as exc:
            print(f"  Local LLVM is unverified: {exc}")

    if os.environ.get("BGS_ALLOW_TOOLCHAIN_DRIFT"):
        ver = _clang_version()
        if _accept_clang_version(ver):
            print(f"  {ver}")
            print("  WARNING: repo llvm-pdbutil remains unavailable until "
                  "the pinned LLVM receipt is installed")
            return

    _download_llvm()
    validate_repo_llvm_install(REPO_DIR)
    os.environ["PATH"] = (str(LLVM_DIR / "bin") + os.pathsep +
                          os.environ.get("PATH", ""))
    ver = _clang_version(local_clang)
    if _accept_clang_version(ver):
        print(f"  {ver}")
    else:
        print("  ERROR: clang not working after LLVM install")
        sys.exit(1)


def _download_llvm():
    print(f"  clang not found; downloading pinned LLVM {PINNED_LLVM_VERSION} ...")

    req = urllib.request.Request(LLVM_RELEASES_URL, headers=API_HEADERS)
    with urllib.request.urlopen(req) as resp:
        release = json.loads(resp.read())

    if sys.platform == "win32":
        machine = platform.machine().lower()
        arch = "x86_64" if machine in ("amd64", "x86_64") else "aarch64"
        platform_key = "windows_" + arch
        suffix = f"{arch}-pc-windows-msvc.tar.xz"
    elif sys.platform == "darwin":
        machine = platform.machine().lower()
        arch = "ARM64" if machine == "arm64" else "X64"
        suffix = f"macOS-{arch}.tar.xz"
    else:
        machine = platform.machine().lower()
        arch = "ARM64" if machine == "aarch64" else "X64"
        suffix = f"Linux-{arch}.tar.xz"

    asset = next(
        (a for a in release.get("assets", [])
         if a["name"].endswith(suffix) and a["name"] in LOCKED_ASSET_DIGESTS),
        None)
    if not asset:
        print(f"  ERROR: no LLVM asset matching *{suffix}")
        print("  Install LLVM/Clang manually and add clang to PATH.")
        sys.exit(1)

    size_mb = asset.get("size", 0) / 1024 / 1024
    print(f"  {asset['name']} ({size_mb:.0f} MB)")

    with tempfile.NamedTemporaryFile(suffix=".tar.xz", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        _download(asset["browser_download_url"], tmp_path,
                  expected_digest=LOCKED_ASSET_DIGESTS[asset["name"]])
        print("  Extracting required Clang/LLVM binaries and headers ...")
        TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".llvm-stage-",
                                         dir=str(TOOLS_DIR)) as extract_dir:
            with tarfile.open(tmp_path, "r:xz") as tar:
                _safe_extract_tar(tar, extract_dir, predicate=_llvm_wanted)
            clang_name = "clang.exe" if sys.platform == "win32" else "clang"
            candidates = [p.parent.parent for p in Path(extract_dir).rglob(clang_name)
                          if p.parent.name == "bin" and p.is_file()]
            roots = sorted(set(path.resolve() for path in candidates))
            if len(roots) != 1:
                raise RuntimeError(
                    f"pinned LLVM archive contains {len(roots)} candidate "
                    "toolchain roots; expected exactly one")
            if LLVM_DIR.exists():
                _safe_rmtree(TOOLS_DIR, LLVM_DIR, "LLVM installation")
            shutil.move(str(roots[0]), str(LLVM_DIR))
    finally:
        tmp_path.unlink(missing_ok=True)

    clang_name = "clang.exe" if sys.platform == "win32" else "clang"
    if not (LLVM_DIR / "bin" / clang_name).is_file():
        print("  ERROR: clang not found after LLVM extraction")
        sys.exit(1)
    if sys.platform != "win32":
        raise RuntimeError(
            "the current toolchain lock has no receipt identity for this platform")
    _algorithm, _separator, archive_sha256 = \
        LOCKED_ASSET_DIGESTS[asset["name"]].partition(":")
    write_llvm_install_receipt(
        LLVM_DIR, TOOLCHAIN_LOCK_FILE, platform_key,
        asset["name"], archive_sha256)
    validate_repo_llvm_install(REPO_DIR)
    print("  LLVM installed (binary receipt verified)")


def _generate_true_vr_scripts(only_version):
    """Emit the CommonLibVR (true-VR-layout) Skyrim VR importer, if VR is staged.

    Skipped rather than failed when no VR executable is present: the powerof3
    Skyrim scripts must still generate for whichever runtimes the user does have.
    """
    if only_version not in (None, "vr", "svr"):
        return
    svr = entry_for_importer("CommonLibImport_VR.py")
    if not svr or not _version_status(svr)[0]:
        print("  Skyrim VR (CommonLibVR true-VR layouts) ... skipped "
              "(no Skyrim VR executable staged under exes/skyrim/vr/)")
        return
    print("  Skyrim VR (CommonLibVR true-VR layouts) ...")
    subprocess.run(
        [sys.executable,
         str(SCRIPTS_DIR / "commonlibvr" / "parse_commonlib_types.py"), "svr"],
        cwd=str(REPO_DIR), check=True)


def _generate_true_f4vr_scripts(only_version):
    """Emit the CommonLibF4VR (true-VR-layout) Fallout 4 VR importer, if staged.

    Skipped rather than failed when no F4VR executable is present, so the
    CommonLibF4 scripts still generate for the runtimes the user does have.
    """
    if only_version not in (None, "vr"):
        return
    f4vr = entry_for_importer("CommonLibImport_F4_VR.py")
    if not f4vr or not _version_status(f4vr)[0]:
        print("  Fallout 4 VR (CommonLibF4VR true-VR layouts) ... skipped "
              "(no Fallout 4 VR executable staged under exes/f4/vr/)")
        return
    print("  Fallout 4 VR (CommonLibF4VR true-VR layouts) ...")
    subprocess.run(
        [sys.executable,
         str(SCRIPTS_DIR / "commonlibf4vr" / "parse_commonlib_types.py")],
        cwd=str(REPO_DIR), check=True)


def _finish_layout_check(check):
    if check is None:
        return
    try:
        import layout_baseline
        layout_baseline.finish(
            check, REPO_DIR / "build" / "evidence" / "layout_diff", top=3)
    except Exception as exc:
        print(f"  WARNING: layout check skipped: {type(exc).__name__}: {exc}")


@contextlib.contextmanager
def _layout_check(game, only_version=None):
    """Report what one generation step changed in its importers' layouts.

    Each importer the step may rewrite is baselined first (a JSON snapshot in
    build/layout_baselines/); afterwards every rewritten importer is diffed
    against it, a summary is printed and the full list goes to
    build/evidence/layout_diff/.  Advisory only: a failing check is a warning
    and never blocks or fails generation.
    """
    check = None
    try:
        import layout_baseline
        check = layout_baseline.begin(
            layout_baseline.importers_for(game, only_version, GHIDRA_SCRIPTS_DIR),
            REPO_DIR / "build" / "layout_baselines")
    except Exception as exc:
        print(f"  WARNING: layout check skipped: {type(exc).__name__}: {exc}")
    try:
        yield
    except Exception:
        # A step that failed part-way may still have rewritten some importers.
        _finish_layout_check(check)
        raise
    _finish_layout_check(check)


def generate_scripts(games=None, only_version=None):
    """Generate import scripts.

    ``only_version`` (e.g. ``"og"``, ``"se"``) restricts the Skyrim/F4 parsers
    to that single runtime.  Each runtime costs a full clang AST + layout
    cycle, so the per-version menu passes it rather than rebuilding every
    sibling of the chosen game.
    """
    if games is None:
        games = _discover_games()
    if not games:
        print("  No executables found -- nothing to generate.")
        return
    # A header-less runtime (Fallout 76) has no importer to generate; the
    # headless step runs its generic pipeline.
    header_less = set(games) & _generic_games()
    games = set(games) - header_less
    if not games:
        print("  {}: no CommonLib headers -- nothing to generate.".format(
            ", ".join(sorted(header_less))))
        return

    _assert_submodules_clean()

    _prepare_binary_artifacts(games)
    prep_rc = _prepare_generation(
        games, only_version if "starfield" in games else None)
    if prep_rc != 0:
        raise RuntimeError(
            f"generation prerequisites failed (exit {prep_rc}); no import "
            "scripts were emitted")

    _header("Generating Import Scripts")
    _ensure_clang()

    only = ["--only", only_version] if only_version else []

    if "skyrim" in games:
        print("  Skyrim {} ...".format(only_version.upper() if only_version
                                       else "SE / AE / VR"))
        with _layout_check("skyrim", only_version):
            subprocess.run(
                [sys.executable,
                 str(SCRIPTS_DIR / "commonlibsse" / "parse_commonlib_types.py"),
                 *only],
                cwd=str(REPO_DIR), check=True)
            # CommonLibVR: compiles each runtime with its own ENABLE_SKYRIM_*
            # define.  Only VR diverges from the powerof3 result, and only VR
            # has anchors to verify the layout against, so that is the one
            # runtime emitted here -- it is the only source of true VR structs
            # and vtable slots.
            _generate_true_vr_scripts(only_version)
    if "f4" in games:
        print("  Fallout 4 {} ...".format(only_version.upper() if only_version
                                          else "OG / NG / AE / VR"))
        with _layout_check("f4", only_version):
            subprocess.run(
                [sys.executable,
                 str(SCRIPTS_DIR / "commonlibf4" / "parse_commonlib_types.py"),
                 *only],
                cwd=str(REPO_DIR), check=True)
            # F4 OG and VR use disjoint ID namespaces from NG/AE -- CommonLibF4
            # IDs don't resolve there.  When AE (or NG) and OG/VR binaries are
            # both present, port AE-known function names across via masked
            # byte-signature matching so OG/VR scripts apply function names
            # instead of types-only.  Skipped when the helper script isn't
            # present (e.g. on a branch where the F4 OG/NG/VR support hasn't
            # landed yet); no-op when AE/NG inputs aren't installed.
            bytesig_port = SCRIPTS_DIR / "commonlibf4" / "run_bytesig_port.py"
            if bytesig_port.is_file():
                print("  Fallout 4 cross-version byte-signature port ...")
                subprocess.run(
                    [sys.executable, str(bytesig_port)],
                    cwd=str(REPO_DIR), check=True)
            # CommonLibF4VR: the only source of true F4VR struct + vtable layouts.
            _generate_true_f4vr_scripts(only_version)
    if "starfield" in games:
        for runtime in _sf_runtimes_for(only_version):
            print("  Starfield 1.16.{} ...".format(runtime.key))
            with _layout_check("starfield", runtime.key):
                subprocess.run(
                    [sys.executable,
                     str(SCRIPTS_DIR / "commonlibsf" / "parse_commonlib_types.py"),
                     "--only", runtime.key],
                    cwd=str(REPO_DIR), check=True)
    if "fnv" in games:
        debug_symbols = _fnv_debug_symbols()
        print("  Fallout New Vegas 1.4.0.525 (x86), Xbox debug symbols {} ...".format(
            "on" if debug_symbols else "off"))
        with _layout_check("fnv", only_version):
            subprocess.run(
                [sys.executable,
                 str(SCRIPTS_DIR / "commonlibnvse" / "parse_commonlib_types.py")]
                + ([] if debug_symbols else ["--no-debug-symbols"]),
                cwd=str(REPO_DIR), check=True)


# Set by the interactive menu; ``build``/``all`` never prompt.
_INTERACTIVE = False


def _fnv_debug_symbols():
    """Whether the FNV importer may use names and types from the Xbox debug builds.

    ``BGS_FNV_DEBUG_SYMBOLS`` (or ``--no-fnv-debug-symbols``) decides when set;
    otherwise the interactive menu asks, and a non-interactive run keeps them.
    """
    value = os.environ.get("BGS_FNV_DEBUG_SYMBOLS")
    if value is not None:
        return value.strip().lower() not in ("0", "no", "false", "off")
    if not _INTERACTIVE:
        return True
    try:
        answer = input("  Fallout NV: also use names and types recovered from the "
                       "Xbox debug builds? (Y/n) > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    choice = answer not in ("n", "no")
    # Ask once per session.
    os.environ["BGS_FNV_DEBUG_SYMBOLS"] = "1" if choice else "0"
    return choice


def _headless_targets(game=None, version=None):
    """``(importer targets, header-less targets)`` among the staged exes.

    Importer targets are ``(game, version, exe)`` for run_headless.py (which
    applies a generated CommonLib importer); header-less targets are
    ``(catalog entry, exe)`` for scripts/generic_pipeline.py.  A folder of a
    header-less game that the catalog does not list (the 32-bit 2014 ESO
    client) has neither and is skipped.
    """
    importer, generic = [], []
    header_less_games = _generic_games()
    for staged_game, staged_version, exe in _discover_exes():
        if (game and staged_game != game) or (version and staged_version != version):
            continue
        entry = entry_for_exe_dir(staged_game, staged_version)
        if entry is not None and not has_importer(entry):
            generic.append((entry, exe))
        elif entry is None and staged_game in header_less_games:
            print(f"  exes/{staged_game}/{staged_version}: not a supported version; skipped")
        else:
            importer.append((staged_game, staged_version, exe))
    return importer, generic


def _generic_pipeline_command(entry, exe):
    """Import, analyze and improve a header-less runtime in the pipeline
    project, the way run_headless.py imports and improves the others."""
    return [sys.executable, str(SCRIPTS_DIR / "generic_pipeline.py"),
            "--runtime", entry[0], "--exe", str(exe),
            "--project-dir", str(PROJECTS_DIR / GHIDRA_PROJECT_NAME),
            "--project-name", GHIDRA_PROJECT_NAME,
            "--program-path", pipeline_program_path(entry, Path(exe).name),
            "--import", "--create-project", "--apply"]


def run_headless(game=None, version=None, import_only=False):
    _header("Headless Ghidra Import")
    _configure_java_home_override()
    if version and not game:
        raise ValueError("a version filter requires a game filter")
    importer, generic = _headless_targets(game, version)
    rc = 0
    # With nothing staged at all, run_headless.py still reports that itself.
    if importer or not generic:
        args = [sys.executable, str(SCRIPTS_DIR / "run_headless.py")]
        if game:
            args.append(str(game))
        if version:
            args.append(str(version))
        if import_only:
            args.append("--import-only")
        rc = subprocess.run(
            args,
            cwd=str(REPO_DIR)).returncode
    if import_only:
        return rc
    project_dir = PROJECTS_DIR / GHIDRA_PROJECT_NAME
    for entry, exe in generic:
        _header(f"{entry[2]}: generic pipeline (no CommonLib headers)")
        if not _wait_for_unlock(project_dir, GHIDRA_PROJECT_NAME,
                                f"the {entry[2]} pipeline"):
            rc = rc or PROJECT_LOCKED_EXIT
            continue
        step_rc = _run_project_step(
            _generic_pipeline_command(entry, exe), project_dir,
            GHIDRA_PROJECT_NAME, f"the {entry[2]} pipeline", cwd=str(REPO_DIR))
        rc = rc or step_rc
    return rc


def _prepare_binary_artifacts(games):
    """Materialize exact Steamless artifacts/lineage before generation."""
    for game, _version, binary in _discover_exes():
        if game not in games:
            continue
        result = _ensure_unpacked(binary, STEAMLESS_DIR / "Steamless.CLI.exe")
        if result != binary:
            print(f"  Prepared identity-bound artifact: {result.name}")


def _sf_runtime(only_version=None):
    """The Starfield runtime a generation step targets (1.16.244 by default);
    accepts either a runtime key ('244'/'236') or an exe subdir ('244'/'sf')."""
    sys.path.insert(0, str(SCRIPTS_DIR / "commonlibsf"))
    import sf_runtimes
    if only_version in sf_runtimes.KEYS:
        return sf_runtimes.get(only_version)
    if only_version:
        by_dir = sf_runtimes.for_exe_dir(("starfield", str(only_version)))
        if by_dir is not None:
            return by_dir
    return sf_runtimes.default()


def _sf_runtimes_for(only_version=None):
    """Starfield runtime(s) to prepare/generate: one when *only_version* is
    given, otherwise every runtime whose executable is staged under exes/."""
    if only_version:
        return [_sf_runtime(only_version)]
    sys.path.insert(0, str(SCRIPTS_DIR / "commonlibsf"))
    import sf_runtimes
    staged = [
        rt for rt in sf_runtimes.RUNTIMES
        if (EXES_ROOT.joinpath(*rt.exe_dir)).is_dir()
        and any(f for f in EXES_ROOT.joinpath(*rt.exe_dir).glob("*.exe")
                if "unpacked" not in f.name.lower())
    ]
    return staged or [sf_runtimes.default()]


def sf_shift_check(preflight=False, only_version=None):
    """Pre-generation SF shift-map check.

    Idempotent: cheap no-op when the target's SF PE version already has
    matching reference + shift artifacts.  First run on a non-1.16.236
    build creates a clean generic Ghidra analysis, dumps target-bound vtable
    layouts, and builds a versioned map before any CommonLib importer exists.
    """
    runtime = _sf_runtime(only_version)
    sf_dir = EXES_ROOT.joinpath(*runtime.exe_dir)
    if not sf_dir.is_dir() or not any(sf_dir.glob("*.exe")):
        return 0  # No SF binary, skip entirely
    _header("SF Shift-Map Check")
    args = [sys.executable,
            str(SCRIPTS_DIR / "commonlibsf" / "sf_shift_check.py"),
            "--only", runtime.key]
    if preflight:
        args.append("--preflight")
    return subprocess.run(
        args,
        cwd=str(REPO_DIR), check=False).returncode


def _prepare_generation(games, only_version=None):
    """Build/validate derived prerequisites before emitting import scripts."""
    if "starfield" not in games:
        return 0
    # Fast path: a version/hash/layout-bound map (or the anchor reference) is
    # already ready.  Exit 2 asks us to create a clean generic program first.
    for runtime in _sf_runtimes_for(only_version):
        rc = sf_shift_check(preflight=True, only_version=runtime.key)
        if rc == 0:
            continue
        if rc != 2:
            return rc
        rc = run_headless("starfield", runtime.exe_dir[1], import_only=True)
        if rc != 0:
            return rc
        rc = sf_shift_check(preflight=True, only_version=runtime.key)
        if rc != 0:
            return rc
    return 0


def _finalize_build(rc, games):
    """Run required postconditions and persist state only for a full success."""
    if rc != 0:
        return rc
    _save_state(_get_submodule_hashes(), _get_exe_fingerprints())
    return 0


def launch_ghidra():
    _header("Launching Ghidra")
    _configure_java_home_override()
    if sys.platform == "win32":
        launcher = GHIDRA_DIR / "ghidraRun.bat"
    else:
        launcher = GHIDRA_DIR / "ghidraRun"
    if not launcher.is_file():
        print(f"  WARNING: {launcher.name} not found")
        return

    project_dir = PROJECTS_DIR / GHIDRA_PROJECT_NAME
    gpr = project_dir / f"{GHIDRA_PROJECT_NAME}.gpr"

    locks = _project_lock_files(project_dir, GHIDRA_PROJECT_NAME)
    if locks:
        print("  Refusing to remove an active/stale Ghidra lock automatically.")
        for lock in locks:
            print(f"    {lock}")
        print("  Close the owning Ghidra/PyGhidra process and retry. If the lock")
        print("  is genuinely stale, remove it manually after verifying no owner exists.")
        return False

    print(f"  Project: {project_dir.relative_to(REPO_DIR)}/")
    if sys.platform == "win32":
        subprocess.Popen(
            [str(launcher), str(gpr)],
            cwd=str(GHIDRA_DIR),
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
    else:
        subprocess.Popen(
            [str(launcher), str(gpr)],
            cwd=str(GHIDRA_DIR),
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
    return True


def _requirement_satisfied(import_name, requirement):
    if "==" not in requirement:
        return _can_import(import_name)
    distribution, expected = requirement.split("==", 1)
    try:
        if importlib.metadata.version(distribution) != expected:
            return False
    except importlib.metadata.PackageNotFoundError:
        return False
    # Check the native import only after the distribution version is known to
    # be the tested one.  Importing an arbitrary JPype build can terminate the
    # process on Windows before setup gets a chance to replace it.
    return _can_import(import_name)


def _confirm_clean():
    """Interactive guard for menu option 8: deleting the project is final."""
    project_dir = PROJECTS_DIR / GHIDRA_PROJECT_NAME
    print()
    print("  This permanently DELETES the generated pipeline project:")
    print(f"    {project_dir}")
    print("  including every analysis result and anything saved into it by hand.")
    try:
        answer = input("  Type 'yes' to delete it: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        answer = ""
    if answer != "yes":
        print("  Cancelled; nothing was removed.")
        return False
    return True


def clean_project():
    _header("Clean Ghidra Project")
    project_dir = PROJECTS_DIR / GHIDRA_PROJECT_NAME
    locks = _project_lock_files(project_dir, GHIDRA_PROJECT_NAME)
    if locks:
        # A lock means Ghidra (GUI or a pipeline step) has the project open:
        # deleting it underneath corrupts that session and loses its work.
        raise RuntimeError(
            "refusing to clean: the pipeline project is locked ({}).  Close "
            "Ghidra / wait for the running step, or remove a stale lock by "
            "hand after checking nothing uses it.".format(
                ", ".join(str(lock) for lock in locks)))
    if project_dir.exists():
        _safe_rmtree(PROJECTS_DIR, project_dir, "generated Ghidra project")
        print("  Removed project directory.")
    if STATE_FILE.is_file():
        STATE_FILE.unlink()
        print("  Removed state file.")
    print("  Done. Next import will start fresh.")


# =====================================================================
#  Status display
# =====================================================================

def _version_status(entry):
    """Return (exe_present, script_present, exe_path) for a catalog entry.

    ``script_present`` is None for a header-less runtime: it has no importer.
    """
    _, game, _, subdir, script_name, _ = entry
    ver_dir = EXES_ROOT / subdir
    exe = None
    if ver_dir.is_dir():
        exes = [f for f in sorted(ver_dir.glob("*.exe"))
                if "unpacked" not in f.name.lower()]
        if exes:
            exe = exes[0]
    script_present = ((GHIDRA_SCRIPTS_DIR / script_name).is_file()
                      if script_name else None)
    return (exe is not None), script_present, exe


def _script_mark(script_ok):
    """Status column: generated importer present, missing, or none needed."""
    if script_ok is None:
        return "n/a"
    return "✓" if script_ok else "·"


def _print_status():
    """Print current environment status and return discovered games set."""
    print()
    print("=" * 60)
    print("  Bethesda Ghidra Scripts")
    print("=" * 60)

    # Tools
    ghidra_ver = _ghidra_version(GHIDRA_DIR)
    clang_ver = _installed_clang_version()
    steamless_ok = (STEAMLESS_DIR / "Steamless.CLI.exe").is_file()
    try:
        validate_fakepdb_install(REPO_DIR)
        fakepdb_ok = True
    except FakePDBToolError:
        fakepdb_ok = False
    pkgs_ok = all(_requirement_satisfied(imp, requirement)
                  for imp, requirement in REQUIRED_PACKAGES.items())

    print()
    print("  Tools:")
    print(f"    Ghidra      : {ghidra_ver or 'not installed'}")
    print(f"    Clang       : {clang_ver or 'not installed'}")
    if sys.platform == "win32":
        print(f"    Steamless   : {'OK' if steamless_ok else 'not installed'}")
        print(f"    FakePDB     : {'OK' if fakepdb_ok else 'not installed'}")
    print(f"    Python pkgs : {'OK' if pkgs_ok else 'missing'}")

    # Versions (catalog-driven)
    print()
    print("  Supported versions  (legend: + fork-added beyond doodlum upstream;")
    print("                       script n/a = no headers, generic pipeline)")
    print(f"    {'':<25} {'exe':<5} {'script':<7} src")
    for entry in VERSION_CATALOG:
        _, game, label, subdir, script_name, source = entry
        exe_ok, script_ok, _ = _version_status(entry)
        exe_mark    = "✓" if exe_ok else "·"
        script_mark = _script_mark(script_ok)
        src_mark    = "+ fork" if source == "fork" else "upstream"
        print(f"    {label:<25} {exe_mark:<5} {script_mark:<7} {src_mark}")

    # Generated scripts + project
    has_project = _project_exists()
    print()
    print("  Output:")
    print(f"    Ghidra project : {'OK' if has_project else 'not created'}")

    return {entry[1] for entry in VERSION_CATALOG
            if _version_status(entry)[0]}


# =====================================================================
#  Menu
# =====================================================================

MENU_ITEMS = [
    ("1", "Install prerequisites (Python packages, Ghidra, Clang, Steamless)"),
    ("2", "Restore committed CommonLib submodule revisions"),
    ("3", "Process a specific version (per-version menu)"),
    ("4", "Generate import scripts (all detected versions)"),
    ("5", "Run headless Ghidra import"),
    ("6", "Open Ghidra"),
    ("7", "Full rebuild (generate + import all)"),
    ("8", "Clean Ghidra project (start fresh)"),
    ("9", "Improve an existing Ghidra project (RTTI vtable pipeline)"),
    ("10", "Export symbols (JSON / .map / x64dbg / validated PDB)"),
    ("q", "Quit"),
]


# =====================================================================
#  Ghidra project discovery + RTTI vtable improvement menu
# =====================================================================

EXTERNAL_GHIDRA_ROOTS = [
    Path("C:/GhidraProjects"),
]


def _discover_ghidra_projects():
    """Find all .gpr Ghidra projects in known roots.

    Includes the in-repo project plus any under EXTERNAL_GHIDRA_ROOTS
    (e.g., C:/GhidraProjects/Combined.gpr if the user has a separate
    pre-analyzed corpus).  Returns a list of (display_name, project_dir,
    project_name) tuples.
    """
    out = []
    in_repo_gpr = PROJECTS_DIR / GHIDRA_PROJECT_NAME / f"{GHIDRA_PROJECT_NAME}.gpr"
    if in_repo_gpr.is_file():
        out.append(("(this repo) " + GHIDRA_PROJECT_NAME,
                    str(PROJECTS_DIR / GHIDRA_PROJECT_NAME),
                    GHIDRA_PROJECT_NAME))
    # Multiple Ghidra projects can legitimately share one project directory.
    # Deduplicate by the .gpr file, not its parent directory, otherwise only
    # the alphabetically first project in each directory is displayed.
    seen = {in_repo_gpr.resolve()}
    for root in EXTERNAL_GHIDRA_ROOTS:
        if not root.is_dir():
            continue
        for gpr in sorted(root.glob("*.gpr")):
            project_id = gpr.resolve()
            project_dir = gpr.parent.resolve()
            if project_id in seen:
                continue
            seen.add(project_id)
            out.append((gpr.stem, str(project_dir), gpr.stem))
        # Also probe one level down (e.g., C:/GhidraProjects/Fallout/F4VR.gpr)
        for sub in sorted(root.iterdir()):
            if not sub.is_dir():
                continue
            for gpr in sorted(sub.glob("*.gpr")):
                project_id = gpr.resolve()
                project_dir = gpr.parent.resolve()
                if project_id in seen:
                    continue
                seen.add(project_id)
                out.append((f"{sub.name}/{gpr.stem}", str(project_dir), gpr.stem))
    return out


def _project_lock_files(project_dir, project_name):
    """Any Ghidra lock files present for the project (see scripts/core/ghidra_project.py)."""
    return lock_files(project_dir, project_name)


def _wait_for_unlock(project_dir, project_name, step_label):
    """Block until no lock *file* is present (or the user skips).

    This is the cheap pre-flight check: it catches the common case (a Ghidra
    window is open) before spending 30 seconds starting a JVM.  It cannot catch
    a lock held by a JVM that is still shutting down -- that one is only visible
    when the open actually fails, and ``_run_project_step`` handles it.

    Returns True to proceed, False if the user skipped the step.
    """
    while True:
        locks = _project_lock_files(project_dir, project_name)
        if not locks:
            return True
        print()
        print("=" * 60)
        print(f"  Cannot run {step_label}:")
        print()
        for line in lock_message(project_dir, project_name).splitlines():
            print(f"  {line}" if line else "")
        print("=" * 60)
        print()
        try:
            ans = input("  Press Enter to retry, or 's' to skip this step > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if ans == 's':
            return False


def _run_project_step(cmd, project_dir, project_name, step_label, **kwargs):
    """Run a pyghidra subprocess, offering a retry when the project was locked.

    The child exits with ``PROJECT_LOCKED_EXIT`` after printing what holds the
    lock and what to do about it.  The usual holder is the *previous* step's JVM,
    which is still exiting -- no lock file exists by the time we look, so the
    file check in ``_wait_for_unlock`` sees nothing and lets the step run
    straight into the race.  Retrying a few seconds later just works, so offer
    exactly that instead of reporting the step as failed.

    Returns the child's exit code (``PROJECT_LOCKED_EXIT`` if the user gave up).
    """
    _configure_java_home_override()
    kwargs.setdefault("check", False)
    while True:
        result = subprocess.run(cmd, **kwargs)
        if result.returncode != PROJECT_LOCKED_EXIT:
            return result.returncode
        print()
        try:
            ans = input(f"  Retry {step_label}? [Y/n] > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return PROJECT_LOCKED_EXIT
        if ans and ans != "y":
            return PROJECT_LOCKED_EXIT


def _list_programs_in_project(project_dir, project_name):
    """Return list of (program_path, ...) tuples, or {"locked": "<reason>"}
    on lock detection, or None on any other failure.
    """
    if _project_lock_files(project_dir, project_name):
        return {"locked": lock_message(project_dir, project_name)}

    if not _ghidra_version(GHIDRA_DIR):
        print(f"  Ghidra is not installed or valid at: {GHIDRA_DIR}")
        print("  Run menu option 1, or set GHIDRA_INSTALL_DIR to a valid "
              "Ghidra installation before starting run.py.")
        return None

    _configure_java_home_override()
    os.environ.setdefault("GHIDRA_INSTALL_DIR", str(GHIDRA_DIR))
    try:
        import pyghidra
        pyghidra.start(install_dir=GHIDRA_DIR)
        import java.lang  # noqa: F401
        from ghidra.util.task import ConsoleTaskMonitor  # noqa: F401
    except Exception as e:
        print(f"  ERROR starting pyghidra: {e}")
        return None

    programs = []
    try:
        with pyghidra.open_project(project_dir, project_name, create=False) as project:
            root_folder = project.getProjectData().getRootFolder()
            def walk(folder, prefix=""):
                for f in folder.getFiles():
                    if f.getContentType() == "Program":
                        programs.append((prefix + "/" + f.getName(), None))
                for sub in folder.getFolders():
                    walk(sub, prefix + "/" + sub.getName())
            walk(root_folder, "")
    except Exception as e:
        if is_lock_error(e):
            return {"locked": lock_message(project_dir, project_name)}
        print(f"  ERROR opening project: {e}")
        return None
    return programs


def _pause(prompt="  Press Enter to return to main menu ... "):
    try:
        input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()


def _enrich_menu():
    """Submenu: pick a Ghidra project + program, run RTTI vtable pipeline.

    Detects pre-analyzed projects (this repo + C:/GhidraProjects).  Useful
    when you already have a fully-analyzed binary somewhere and just want
    to apply our RTTI-driven vtable expansion to bump its named-function
    count.

    Returns False when the project could not be opened or the sequence
    failed, the sequence's True on success, and None when the user backed out.
    """
    projects = _discover_ghidra_projects()
    if not projects:
        print("  No Ghidra projects discovered.")
        return

    print()
    print("-" * 60)
    print("  Improve existing Ghidra project — RTTI vtable pipeline")
    print("-" * 60)
    print("  Discovered Ghidra projects:")
    for i, (label, _, _) in enumerate(projects, 1):
        print(f"    {i}) {label}")
    print("    b) Back")
    print("-" * 60)
    try:
        sel = input("\n  project > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if sel == "b" or not sel.isdigit():
        return
    idx = int(sel)
    if not (1 <= idx <= len(projects)):
        print("  Invalid choice.")
        return
    label, pdir, pname = projects[idx - 1]
    print(f"\n  Opening {label} to list programs ...")
    result = _list_programs_in_project(pdir, pname)

    if isinstance(result, dict) and result.get("locked"):
        print()
        print("=" * 60)
        for line in result["locked"].splitlines():
            print(f"  {line}" if line else "")
        print("=" * 60)
        print()
        _pause()
        return False
    if result is None:
        print()
        print("=" * 60)
        print(f"  Could not open project {label!r}.  See error above.")
        print("=" * 60)
        print()
        _pause()
        return False
    programs = result
    if not programs:
        print("  No programs in project.")
        _pause()
        return

    print()
    print("-" * 60)
    print(f"  Programs in {label}")
    print("-" * 60)
    for i, (path, _) in enumerate(programs, 1):
        print(f"    {i:>3}) {path}")
    print("    b) Back")
    print("-" * 60)
    try:
        sel = input("\n  program > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if sel == "b" or not sel.isdigit():
        return
    pidx = int(sel)
    if not (1 <= pidx <= len(programs)):
        print("  Invalid choice.")
        return
    program_path, _ = programs[pidx - 1]

    return _run_enrichment_sequence(label, pdir, pname, program_path)


def _run_enrichment_sequence(label, pdir, pname, program_path):
    """Run option 9's mutators in order, stopping at the first failure."""
    import_script_name = _preferred_importer(
        _infer_commonlib_script(Path(program_path).name))
    # Establish binary-ground-truth vtables before any address-library labels
    # are applied.  Newly-added runtime databases can otherwise place plausible
    # duplicate VTABLE_ labels at non-vtable addresses.
    if not _wait_for_unlock(pdir, pname, "RTTI vtable pipeline"):
        return False
    args = [sys.executable,
            str(SCRIPTS_DIR / "core" / "run_vtable_pipeline.py"),
            pdir, pname, program_path]
    for target in _local_target_pe_candidates(program_path):
        args.extend(("--target-pe", str(target)))
    _header(f"RTTI vtable pipeline: {label} {program_path}")
    rc = _run_project_step(args, pdir, pname, "the RTTI vtable pipeline")
    if rc == 3:
        extra = _prompt_for_target_pe(program_path, pdir, pname)
        if extra:
            rc = _run_project_step(args + ["--target-pe", extra], pdir, pname,
                                   "the RTTI vtable pipeline")
    if rc != 0:
        print(f"  RTTI pipeline failed (exit {rc}); "
              "CommonLib apply and reconciler were not started.")
        return False

    # A header-less runtime has no CommonLib importer to apply or reconcile;
    # its own passes (name tables, Function ID, discovery) follow instead.
    generic = (None if import_script_name else
               generic_entry_for_program(program_path))
    if generic is not None:
        return _offer_generic_passes(generic, pdir, pname, program_path)

    # CommonLib is now safe to add its broader type/name coverage.  A failed
    # apply must not cascade into reconciliation against a partial program.
    if not _offer_commonlib_apply(
            pdir, pname, program_path, import_script_name=import_script_name):
        print("  CommonLib apply did not complete; reconciler was not started.")
        return False

    # Reconcile against the same exact importer chosen above.  The helper
    # preflight-skips importers with no AST slot map or no target binding, so
    # the guided path needs no script-selection or dry-run questions.
    return _run_vtable_reconciler(
        pdir, pname, program_path, import_script_name=import_script_name)


def _export_menu():
    """Submenu: pick a Ghidra project + program, export its symbols to
    distributable formats (JSON map, plain .map, x64dbg .dd64, synthetic PDB).

    Synthetic PDB generation is public-symbol-only; the richer JSON remains the
    lossless exchange format for prototypes, provenance, and classifications.
    READ-ONLY against the project.
    """
    projects = _discover_ghidra_projects()
    if not projects:
        print("  No Ghidra projects discovered.")
        return

    print()
    print("-" * 60)
    print("  Export symbols from an improved Ghidra project")
    print("-" * 60)
    print("  Discovered Ghidra projects:")
    for i, (label, _, _) in enumerate(projects, 1):
        print(f"    {i}) {label}")
    print("    b) Back")
    print("-" * 60)
    try:
        sel = input("\n  project > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if sel == "b" or not sel.isdigit():
        return
    idx = int(sel)
    if not (1 <= idx <= len(projects)):
        print("  Invalid choice.")
        return
    label, pdir, pname = projects[idx - 1]
    print(f"\n  Opening {label} to list programs ...")
    result = _list_programs_in_project(pdir, pname)
    if isinstance(result, dict) and result.get("locked"):
        print()
        for line in result["locked"].splitlines():
            print(f"  {line}" if line else "")
        _pause("\n  Press Enter to return to main menu ... ")
        return False
    if result is None:
        print(f"\n  Could not open project {label!r}.  See error above.")
        _pause()
        return False
    programs = result
    if not programs:
        print("  No programs in project.")
        _pause()
        return

    print()
    print("-" * 60)
    print(f"  Programs in {label}")
    print("-" * 60)
    for i, (path, _) in enumerate(programs, 1):
        print(f"    {i:>3}) {path}")
    print("    b) Back")
    print("-" * 60)
    try:
        sel = input("\n  program > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if sel == "b" or not sel.isdigit():
        return
    pidx = int(sel)
    if not (1 <= pidx <= len(programs)):
        print("  Invalid choice.")
        return
    program_path, _ = programs[pidx - 1]

    default_out = str(Path(__file__).resolve().parent / "symbols")
    try:
        out_dir = input(f"\n  output dir [{default_out}] > ").strip() or default_out
        sig_ans = input("  include function prototypes? (slower) (y/N) > ").strip().lower()
        pdb_ans = input("  build a validated shareable PDB package? (y/N) > ").strip().lower()
        analysis_ans = "n"
        if pdb_ans == "y":
            analysis_ans = input(
                "  include lower-confidence ANALYSIS names in PDB? (y/N) > "
            ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return

    if not _wait_for_unlock(pdir, pname, "symbol export"):
        return
    args = [sys.executable,
            str(SCRIPTS_DIR / "core" / "symbol_export.py"),
            pdir, pname, program_path, out_dir]
    # A project commonly outlives the import path (moved game install, deleted
    # Steamless temp).  Offer the local exes; the exporter only trusts one
    # whose SHA-256 matches the Program's import hash.
    for target in _local_target_pe_candidates(program_path):
        args.extend(("--target-pe", str(target)))
    if sig_ans == "y":
        args.append("--signatures")
    if pdb_ans == "y":
        setup_fakepdb()
        args.extend(("--pdb", "--package"))
        if analysis_ans == "y":
            args.append("--include-analysis")
    _header(f"Symbol export: {label} {program_path}")
    rc = _run_project_step(args, pdir, pname, "the symbol export")
    _pause("\n  Press Enter to return to main menu ... ")
    return rc == 0


# Exact-build Skyrim AE runtimes with their own importer.  Every one of these
# names also matches the generic ``skyrimae`` / ``_ae`` hints, so they must be
# tested before falling back to the 1.6.1170 importer.
_SKYRIM_AE_EXACT_BUILDS = (
    (('1_7_104', '1.7.104', '_17104'), '17104.exe',
     'CommonLibImport_AE_1_7_104.py'),
    (('1_6_640', '1.6.640', '_16640'), '16640.exe',
     'CommonLibImport_AE_1_6_640.py'),
)


def _skyrim_ae_exact_build_script(n):
    """Importer for an exact-build AE tag in lower-cased name ``n``, or None."""
    for tags, suffix, script in _SKYRIM_AE_EXACT_BUILDS:
        if any(tag in n for tag in tags) or n.endswith(suffix):
            return script
    return None


def _infer_commonlib_script(program_name):
    """Return the best-fit ``CommonLibImport_*.py`` basename for a program.

    Order is specific-to-generic so e.g. ``Fallout4_1_11_221.exe`` resolves
    to the 221 script rather than the catch-all AE one.
    """
    n = program_name.lower()
    if 'starfieldvr' in n or 'starfield_vr' in n:
        return None
    if 'starfield' in n:
        # 1.16.244 is the default Starfield importer; 1.16.236 has its own.
        if re.search(r'1[._-]?16[._-]?236', n):
            return 'CommonLibImport_SF_236.py'
        return 'CommonLibImport_SF.py'
    if 'fallout4vr' in n or 'fallout4_vr' in n:
        return 'CommonLibImport_F4_VR.py'
    if 'falloutnv' in n:
        return 'CommonLibImport_FNV.py'
    if 'skyrimae' in n and 'gog' in n:
        # A re-keyed address database is not binary identity.  No importer is
        # emitted until an exact GOG executable is present and bound.
        return None
    if 'skyrimae' in n:
        return _skyrim_ae_exact_build_script(n) or 'CommonLibImport_AE.py'
    if 'skyrimse' in n:
        # Bethesda names both SE and AE binaries SkyrimSE.exe.  Automatic
        # mutation requires an explicit version tag; never guess that a bare
        # basename is whichever Steam build happens to be current.
        if '1_5_97' in n or '1.5.97' in n:
            return 'CommonLibImport_SE.py'
        exact_build = _skyrim_ae_exact_build_script(n)
        if exact_build:
            return exact_build
        if ('1_6_1170' in n or '1.6.1170' in n or
                '_ae' in n or ' ae' in n):
            return 'CommonLibImport_AE.py'
        return None
    if 'skyrimvr' in n:
        return 'CommonLibImport_VR.py'
    if 'fallout4' in n:
        # Disambiguate by version tag embedded in the name.
        if ('1_11_240' in n or '1.11.240' in n or '_240' in n or
                n.endswith('240.exe')):
            return 'CommonLibImport_F4_240.py'
        if '1_11_221' in n or '1.11.221' in n or '_221' in n or n.endswith('221.exe'):
            return 'CommonLibImport_F4_221.py'
        if '1_11_191' in n or '1.11.191' in n or '_ae' in n or ' ae' in n:
            return 'CommonLibImport_F4_AE.py'
        if '1_10_984' in n or '1.10.984' in n or '_ng' in n:
            return 'CommonLibImport_F4_NG.py'
        if '1_10_163' in n or '1.10.163' in n or '_og' in n:
            return 'CommonLibImport_F4_OG.py'
        # Never guess a build from its basename; the offsets are versioned.
        return None
    return None


# A runtime can have a better importer than the one its name infers.  Skyrim VR
# is the case that matters: the powerof3 parse compiles VR with the SE define
# set, so it emits SE-shaped structs and -- by its own vtable policy -- no
# vtables at all, which is why an RTTI walk over VR finds 8,000 vtables and can
# name none of them.  CommonLibVR compiles VR with ENABLE_SKYRIM_VR, so its
# layouts and vtable slots are the real ones (anchor-verified against the
# binary).  Prefer it whenever it has actually been generated.
_PREFERRED_IMPORTERS = {
    "CommonLibImport_VR.py": "CommonLibImport_CLVR_VR.py",
    # Fallout 4 VR is the same story: CommonLibF4 models flatscreen F4, so its
    # VR vtables are refused by policy, while CommonLibF4VR (parsed with
    # -DENABLE_FALLOUT_VR, plus the 0xD1 virtual it omits) is anchor-verified.
    "CommonLibImport_F4_VR.py": "CommonLibImport_CLF4VR_VR.py",
}


def _preferred_importer(script_name):
    """Upgrade an inferred importer to a truer one for the same runtime."""
    better = _PREFERRED_IMPORTERS.get(script_name)
    if better and (GHIDRA_SCRIPTS_DIR / better).is_file():
        return better
    return script_name


def _catalog_entry_for_program(program_path):
    """The catalog entry an option 9 program belongs to, or None: by the
    importer its name infers, else by a header-less runtime's own hints."""
    name = Path(program_path).name
    suggested = _infer_commonlib_script(name)
    if suggested is None:
        return generic_entry_for_program(name)
    matches = [entry for entry in VERSION_CATALOG if entry[4] == suggested]
    return matches[0] if len(matches) == 1 else None


def _local_target_pe_candidates(program_path):
    """Return local exact-identity candidates for an option 9 program.

    These paths are evidence candidates, not trusted selections.  The RTTI
    subprocess inspects each PE, then requires one candidate's SHA, anchors,
    sections, image base, and pointer width to attest the live Program.  Both
    packed and identity-bound unpacked files are passed because a Combined
    project commonly records a deleted temporary Steamless path.
    """
    entry = _catalog_entry_for_program(program_path)
    if entry is not None:
        target_dir = EXES_ROOT / entry[3]
        if target_dir.is_dir():
            found = sorted(path for path in target_dir.glob("*.exe")
                           if path.is_file())
            # A recovered build is kept in a subfolder (see _recovery_dir).
            found += sorted(path for path in
                            (target_dir / RECOVERED_DIR_NAME).glob("*.exe")
                            if path.is_file())
            if found:
                return found
    # No inferred runtime (e.g. a GOG build, or a program named off-catalog):
    # offer every local executable.  These are candidates, not selections --
    # the consumer accepts one only when its SHA-256 attests the Program, so a
    # wider list costs a few hashes and never mis-binds.
    if not EXES_ROOT.is_dir():
        return []
    return sorted(path for path in EXES_ROOT.rglob("*.exe") if path.is_file())


# Recovered executables that would sit next to a staged original live here.
# Every "one original .exe per version folder" discovery (run.py, the parsers,
# run_headless) only globs the folder itself, so a second .exe never makes a
# version directory ambiguous.
RECOVERED_DIR_NAME = "recovered"


def _is_recovered_artifact(path):
    """An exe written by option 9's recovery, not a staged original."""
    try:
        parts = Path(path).resolve().relative_to(EXES_ROOT.resolve()).parts
    except (OSError, ValueError):
        return False
    return RECOVERED_DIR_NAME in parts[:-1]


def _recovery_dir(program_path):
    """Where ``_recover_target_pe`` writes the exact imported executable.

    The catalog version folder only while it holds no original .exe: there the
    recovered file IS the staged target that regeneration needs.  Next to a
    staged original it would be a second ".exe" and make every
    one-original-per-folder discovery ambiguous, so it goes in a
    ``recovered/`` subfolder that discovery never globs (but that
    ``_local_target_pe_candidates`` offers).
    """
    entry = _catalog_entry_for_program(program_path)
    if entry is None:
        return EXES_ROOT / RECOVERED_DIR_NAME
    ver_dir = EXES_ROOT / entry[3]
    staged = ([f for f in ver_dir.glob("*.exe")
               if f.is_file() and "unpacked" not in f.name.lower()]
              if ver_dir.is_dir() else [])
    return ver_dir / RECOVERED_DIR_NAME if staged else ver_dir


def _unused_recovery_path(wanted):
    """``wanted`` when free, else ``<stem>.recovered[-N].exe`` beside it."""
    wanted = Path(wanted)
    if not wanted.exists():
        return wanted
    for index in range(1, 1000):
        suffix = ".recovered" if index == 1 else ".recovered-{}".format(index)
        candidate = wanted.with_name(wanted.stem + suffix + (wanted.suffix or ".exe"))
        if not candidate.exists():
            return candidate
    raise RuntimeError("no free recovery file name next to {}".format(wanted))


def _recover_target_pe(program_path, pdir, pname):
    """Export the Program's original imported bytes into ``exes/``.

    Returns the recovered path, or None.  The helper keeps the file only when
    it hashes to the SHA-256 the Program recorded at import time.
    """
    out_dir = _recovery_dir(program_path)
    # The helper never overwrites: a file already staged under that name is
    # the user's (and evidently not the imported build), so recover NEXT to it.
    out = _unused_recovery_path(out_dir / Path(program_path).name)
    out.parent.mkdir(parents=True, exist_ok=True)
    if not _wait_for_unlock(pdir, pname, "original-executable recovery"):
        return None
    rc = _run_project_step(
        [sys.executable, str(SCRIPTS_DIR / "core" / "recover_original_exe.py"),
         "--project-dir", str(pdir), "--project-name", str(pname),
         "--program-path", program_path, "--out", str(out)],
        pdir, pname, "the original-executable recovery")
    if rc != 0 or not out.is_file():
        print("  Recovery failed; no executable was written.")
        return None
    return str(out)


def _prompt_for_target_pe(program_path, pdir=None, pname=None):
    """Offer to recover the exact backing .exe, or take one from the user.

    For a Steam build the imported file was usually a temporary Steamless
    unpack that nobody kept, and re-unpacking does not reproduce it: Steamless
    versions differ in whether they strip the dead ``.bind`` section, so the
    new file has a different size and hash.  Ghidra stores the imported bytes
    in the program database, so the exact file can be recovered from the
    project itself and proven against the Program's import-time SHA-256.
    """
    name = Path(program_path).name
    print()
    print(f"  The binary {name!r} was imported from was not found on disk, and")
    print("  no staged exe under exes/ matched it.")
    can_recover = bool(pdir and pname)
    if can_recover:
        print()
        print("  Ghidra kept the imported bytes inside the project, so the exact")
        print("  .exe can be recovered from it -- and verified against the hash")
        print("  the program recorded when it was imported.")
        print()
        print("    [r]  recover it from the project  (recommended)")
        print("    or   enter the full path to the exact .exe, blank to cancel")
    else:
        print("  If you still have the exact .exe this program was imported from,")
        print("  enter its full path below (for a Steam build, the Steamless-")
        print("  unpacked .exe); blank to cancel.")
    try:
        raw = input("  target .exe > ").strip().strip('"')
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if not raw:
        return None
    if can_recover and raw.lower() == "r":
        return _recover_target_pe(program_path, pdir, pname)
    candidate = Path(raw)
    if not candidate.is_file():
        print(f"  Not a file: {candidate}")
        return None
    return str(candidate)


# Per-version pyghidra applier in scripts/.  Each takes
# ``--project-dir``, ``--project-name`` and ``--program-path``.  Values are
# (applier_basename, [extra args]); the unified F4 applier accepts
# ``--version`` so all six F4 variants share one entry point.
_COMMONLIB_APPLY_SCRIPTS = {
    'CommonLibImport_SE.py':     ('apply_skyrim_to_user_project.py', ['--version', 'se']),
    'CommonLibImport_AE.py':     ('apply_skyrim_to_user_project.py', ['--version', 'ae']),
    'CommonLibImport_AE_1_6_640.py': ('apply_skyrim_to_user_project.py', ['--version', '16640']),
    'CommonLibImport_AE_1_7_104.py': ('apply_skyrim_to_user_project.py', ['--version', '17104']),
    'CommonLibImport_VR.py':     ('apply_skyrim_to_user_project.py', ['--version', 'vr']),
    # Same applier and runtime; the script itself is passed with --script.
    'CommonLibImport_CLVR_VR.py': ('apply_skyrim_to_user_project.py', ['--version', 'vr']),
    'CommonLibImport_F4_OG.py':  ('apply_f4_to_user_project.py',  ['--version', 'og']),
    'CommonLibImport_F4_NG.py':  ('apply_f4_to_user_project.py',  ['--version', 'ng']),
    'CommonLibImport_F4_AE.py':  ('apply_f4_to_user_project.py',  ['--version', 'ae']),
    'CommonLibImport_F4_VR.py':  ('apply_f4_to_user_project.py',  ['--version', 'vr']),
    # Same applier and runtime; the script itself is passed with --script.
    'CommonLibImport_CLF4VR_VR.py': ('apply_f4_to_user_project.py', ['--version', 'vr']),
    'CommonLibImport_F4_221.py': ('apply_f4_to_user_project.py',  ['--version', '221']),
    'CommonLibImport_F4_240.py': ('apply_f4_to_user_project.py',  ['--version', '240']),
    'CommonLibImport_FNV.py':    ('apply_fnv_to_user_project.py', []),
    'CommonLibImport_SF.py':     ('apply_sf_to_user_project.py',  []),
    # Same applier; the script itself is passed with --script.
    'CommonLibImport_SF_236.py': ('apply_sf_to_user_project.py',  []),
}


def _ensure_importer_bound(suggested, import_script, pdir, pname, program_path):
    """Bind a legacy importer to this build, recovering its .exe if it is gone.

    An importer with no ``TARGET_MANIFESTS`` cannot be applied: nothing proves
    it was generated for the program in front of it.  Regenerating needs the
    exact executable -- which, for a Steam build, was usually a temporary
    Steamless unpack that no longer exists and cannot be reproduced.  Ghidra
    stores the imported bytes in the program database, so offer to recover it
    from the project rather than send the user hunting for a deleted file.
    """
    bound = False
    try:
        extract_target_manifests(import_script)
        bound = True
        require_current_importer(import_script)
        return True
    except ImporterBindingError:
        pass

    entry = entry_for_importer(suggested)
    print()
    print("-" * 60)
    if bound:
        print(f"  {suggested} was generated for an older Ghidra")
        print("-" * 60)
        print("  Every function signature in it would fail on Ghidra 12.2, so it")
        print("  has to be regenerated against the exact executable this program")
        print("  was imported from.")
    else:
        print(f"  {suggested} is not bound to a game build")
        print("-" * 60)
        print("  It records no TARGET_MANIFESTS, so there is no way to check it was")
        print("  generated for this program.  Applying it unchecked could stamp")
        print("  thousands of confidently wrong names, so it has to be regenerated")
        print("  against the exact executable this program was imported from.")
    print()

    exe_present = bool(entry) and _version_status(entry)[0]
    if exe_present:
        print(f"  That executable is staged under exes/{entry[3]}/.")
        prompt = "  Regenerate the importer now? (Y/n) > "
    else:
        subdir = entry[3] if entry else "<game>/<version>"
        print(f"  Nothing is staged under exes/{subdir}/, but Ghidra kept the")
        print("  imported bytes inside this project, so the exact .exe can be")
        print("  recovered from it and verified against the program's hash.")
        prompt = "  Recover the executable and regenerate? (Y/n) > "

    try:
        ans = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if ans == 'n':
        return False

    if not exe_present and not _recover_target_pe(program_path, pdir, pname):
        return False

    target = generation_target(suggested)
    if target is None:
        print(f"  {suggested} is not a known importer; cannot regenerate it.")
        return False
    game, only_version = target
    try:
        generate_scripts(games={game}, only_version=only_version)
    except (subprocess.CalledProcessError, RuntimeError) as exc:
        print(f"  Generation failed: {exc}")
        return False

    try:
        extract_target_manifests(import_script)
    except ImporterBindingError as exc:
        print(f"  {suggested} is still unbound after regeneration:\n\n{exc}\n")
        return False
    print(f"  {suggested} is now bound to this build.")
    return True


def _offer_commonlib_apply(
        pdir, pname, program_path, *, import_script_name=None):
    """Optional pre-step: apply CommonLibImport_<inferred>.py via pyghidra.

    Detects the matching import script from the program name and runs the
    per-version applier if one exists.  No-op only when the selected runtime
    has no standalone applier.
    """
    program_name = Path(program_path).name
    suggested = (import_script_name or
                 _infer_commonlib_script(program_name))
    if not suggested:
        return True
    import_script = GHIDRA_SCRIPTS_DIR / suggested
    if not import_script.is_file():
        return True
    entry = _COMMONLIB_APPLY_SCRIPTS.get(suggested)
    if not entry:
        # No standalone applier for this version yet.
        return True
    applier_name, extra_args = entry
    applier = SCRIPTS_DIR / applier_name
    if not applier.is_file():
        return True

    print()
    print("-" * 60)
    print(f"  Apply {suggested}? (recommended)")
    print("-" * 60)
    print(f"  Adds CommonLib enums + struct layouts + function/label names")
    print(f"  to this program.  Skip if you've already applied it to this")
    print(f"  project.")
    print()
    try:
        ans = input("  Apply now? (Y/n) > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if ans == 'n':
        return True

    if not _ensure_importer_bound(suggested, import_script,
                                  pdir, pname, program_path):
        return False

    if not _wait_for_unlock(pdir, pname, f"CommonLib apply ({suggested})"):
        return False
    cmd = [sys.executable, str(applier),
           *extra_args,
           '--script',       str(import_script),
           '--project-dir',  pdir,
           '--project-name', pname,
           '--program-path', program_path]
    _header(f"CommonLib apply ({suggested})")
    rc = _run_project_step(cmd, pdir, pname, f"the CommonLib apply ({suggested})")
    if rc != 0:
        print(f"  CommonLib apply failed (exit {rc}).")
        return False
    return True


def _offer_generic_passes(entry, pdir, pname, program_path):
    """Option 9 after the RTTI walk, for a header-less runtime (Fallout 76).

    Runs scripts/generic_pipeline.py on the program without its import and
    RTTI steps: false Function ID names reset, the PE-only name tables, Function
    ID names and the discovery drivers.  The steps verify the program against
    the staged executable.  A dry run changes no program; it writes only the
    PE-only tables and evidence.
    """
    print()
    print("-" * 60)
    print(f"  {entry[2]}: apply the header-less passes? (recommended)")
    print("-" * 60)
    print("  There are no CommonLib headers for this game.  These passes name")
    print("  functions from the executable itself: RTTI destructors and")
    print("  constructors, functions that print their own name, MSVC runtime")
    print("  functions (Function ID) and the discovery drivers.  Only")
    print("  placeholder names are replaced.")
    print()
    try:
        ans = input("  Apply now? (Y/n, d = dry run) > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if ans == "n":
        return True
    cmd = [sys.executable, str(SCRIPTS_DIR / "generic_pipeline.py"),
           "--runtime", entry[0], "--project-dir", str(pdir),
           "--project-name", str(pname), "--program-path", program_path,
           "--skip", "rtti"]
    if ans != "d":
        cmd.append("--apply")
    if not _wait_for_unlock(pdir, pname, f"the {entry[2]} passes"):
        return False
    _header(f"{entry[2]} header-less passes")
    rc = _run_project_step(cmd, pdir, pname, f"the {entry[2]} passes",
                           cwd=str(REPO_DIR))
    if rc != 0:
        print(f"  {entry[2]} passes failed (exit {rc}).")
        return False
    return True


def _run_vtable_reconciler(
        pdir, pname, program_path, *, import_script_name=None):
    """Reconcile stale CommonLib slot names with the inferred exact importer.

    The selected program already determines the exact generated importer.
    Never ask the user to choose another game's script or expose the backend's
    developer-only dry-run switch in the guided workflow.
    """
    program_name = Path(program_path).name
    suggested = (import_script_name or
                 _infer_commonlib_script(program_name))
    if not suggested:
        print("  Vtable reconciler skipped: game/version could not be inferred.")
        return True
    chosen = GHIDRA_SCRIPTS_DIR / suggested
    if not chosen.is_file():
        print(f"  Vtable reconciler skipped: {suggested} is not generated.")
        return True

    # Avoid a meaningless prompt when this importer has no AST-derived slot
    # table (currently true for F4 1.11.221).  The generic RTTI pass has still
    # completed; there is simply no older CommonLib slot map to reconcile.
    try:
        from vtable_name_reconciler import (
            _extract_target_manifests,
            _extract_vtables_from_import_script,
        )
        vtables = _extract_vtables_from_import_script(chosen)
    except (OSError, SyntaxError, TypeError, ValueError) as exc:
        print(f"  Vtable reconciler failed: cannot parse {suggested}: {exc}")
        return False
    if not vtables:
        print(f"  Vtable reconciliation not applicable: {suggested} has no "
              "VTABLES entries.")
        return True
    try:
        target_manifests = _extract_target_manifests(chosen)
    except (OSError, SyntaxError, TypeError, ValueError) as exc:
        print(f"  Vtable reconciler failed: cannot read target binding from "
              f"{suggested}: {exc}")
        return False
    if not target_manifests:
        print(f"  Vtable reconciler skipped safely: {suggested} has no exact "
              "TARGET_MANIFESTS binding.")
        return True

    if not _wait_for_unlock(pdir, pname, f"vtable reconciler ({chosen.name})"):
        return False
    cmd = [sys.executable,
           str(SCRIPTS_DIR / 'core' / 'vtable_name_reconciler.py'),
           '--project-dir',  pdir,
           '--project-name', pname,
           '--program',      program_path,
           '--import-script', str(chosen)]
    _header(f"Vtable name reconciler ({chosen.name})")
    rc = _run_project_step(cmd, pdir, pname,
                           f"the vtable reconciler ({chosen.name})")
    if rc != 0:
        print(f"  Vtable reconciler failed (exit {rc}).")
        return False
    return True


def _show_menu():
    print()
    print("-" * 40)
    for key, label in MENU_ITEMS:
        print(f"  {key}) {label}")
    print("-" * 40)


def _version_submenu():
    """Per-version action menu.  Lets the user pick one version from the
    catalog and process it end-to-end (generate import script + headless
    Ghidra import).  Useful when only one game/version exe is on disk and
    the user wants to process just that one.
    """
    while True:
        print()
        print("-" * 60)
        print("  Process a specific version")
        print("-" * 60)
        print(f"  {'#':<3} {'version':<25} {'exe':<5} {'script':<7} src")
        for i, entry in enumerate(VERSION_CATALOG, 1):
            _, game, label, subdir, script_name, source = entry
            exe_ok, script_ok, _ = _version_status(entry)
            exe_mark    = "✓" if exe_ok else "·"
            script_mark = _script_mark(script_ok)
            src_mark    = "+ fork" if source == "fork" else "upstream"
            print(f"  {i:<3} {label:<25} {exe_mark:<5} {script_mark:<7} {src_mark}")
        print(f"  a   Process all versions whose exe is present")
        print(f"  b   Back to main menu")
        print("-" * 60)

        try:
            choice = input("\n  version > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if choice == "b":
            return
        if choice == "a":
            present = {entry[1] for entry in VERSION_CATALOG
                       if _version_status(entry)[0]}
            if not present:
                print("  No executables present in exes/ — nothing to process.")
                continue
            generate_scripts(present)
            rc = run_headless()
            return _finalize_build(rc, present)
        if not choice.isdigit() or not (1 <= int(choice) <= len(VERSION_CATALOG)):
            print("  Invalid choice.")
            continue

        entry = VERSION_CATALOG[int(choice) - 1]
        _, game, label, subdir, script_name, source = entry
        exe_ok, script_ok, exe_path = _version_status(entry)
        if not exe_ok:
            print(f"  {label}: exe not found at exes/{subdir}/")
            print(f"  Drop the game's .exe in that subdir, then retry.")
            continue
        print(f"  Processing {label} ...")
        version = Path(subdir).name
        # Each runtime is a full clang AST + layout cycle, so generate only
        # the one the user picked (Starfield/FNV parsers are single-runtime
        # already and ignore the filter).  A header-less runtime has nothing
        # to generate; run_headless runs its generic pipeline.
        if has_importer(entry):
            generate_scripts({game}, only_version=version)
        rc = run_headless(game, version)
        return _finalize_build(rc, {game})


def _describe_command(cmd):
    if isinstance(cmd, (list, tuple)):
        return " ".join(str(part) for part in cmd)
    return str(cmd)


def _run_menu():
    global _INTERACTIVE
    _INTERACTIVE = True
    _print_status()
    _show_menu()
    exit_code = 0

    while True:
        try:
            choice = input("\n  > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if choice == "q":
            break
        try:
            if choice == "1":
                check_prerequisites()
                setup_ghidra()
                setup_steamless()
                setup_fakepdb()
                _ensure_clang()
            elif choice == "2":
                update_submodules()
            elif choice == "3":
                rc = _version_submenu()
                if rc:
                    raise RuntimeError(
                        f"per-version workflow failed (exit {rc})")
            elif choice == "4":
                games = _discover_games()
                generate_scripts(games)
            elif choice == "5":
                rc = run_headless()
                rc = _finalize_build(rc, _discover_games())
                if rc:
                    raise RuntimeError(f"headless import failed (exit {rc})")
            elif choice == "6":
                if launch_ghidra() is False:
                    raise RuntimeError("Ghidra could not be launched safely")
                break
            elif choice == "7":
                games = _discover_games()
                generate_scripts(games)
                rc = run_headless()
                rc = _finalize_build(rc, games)
                if rc:
                    raise RuntimeError(f"full rebuild failed (exit {rc})")
            elif choice == "8":
                if _confirm_clean():
                    clean_project()
            elif choice == "9":
                # A failed improvement sequence is a failed session, exactly
                # like a failed build: report it and end non-zero.
                if _enrich_menu() is False:
                    raise RuntimeError("improvement sequence did not complete")
            elif choice == "10":
                if _export_menu() is False:
                    raise RuntimeError("symbol export did not complete")
            else:
                print("  Invalid choice.")
                continue
        except RuntimeError as exc:
            # e.g. locked-runtime install failure or submodule drift; report
            # and return to the menu instead of crashing out of it.
            print(f"\n  ERROR: {exc}")
            exit_code = 1
        except subprocess.CalledProcessError as exc:
            # A failed child step (git, pip, a pipeline subprocess) is a
            # result to report, not a reason to lose the menu.
            print(f"\n  ERROR: command failed (exit {exc.returncode}): "
                  f"{_describe_command(exc.cmd)}")
            exit_code = 1
        except OSError as exc:
            print(f"\n  ERROR: {type(exc).__name__}: {exc}")
            exit_code = 1

        _print_status()
        _show_menu()
    return exit_code


# =====================================================================
#  CLI subcommands for non-interactive use
# =====================================================================

def _cmd_setup():
    check_prerequisites()
    update_submodules()
    setup_ghidra()
    setup_steamless()
    setup_fakepdb()
    _ensure_clang()


def _cmd_build():
    games = _discover_games()
    if not games:
        print("No executables found.")
        sys.exit(1)
    generate_scripts(games)
    rc = run_headless()
    rc = _finalize_build(rc, games)
    sys.exit(rc)


def _cmd_all():
    _cmd_setup()
    games = _discover_games()
    if not games:
        print("No executables found.")
        sys.exit(1)
    generate_scripts(games)
    rc = run_headless()
    rc = _finalize_build(rc, games)
    if rc != 0:
        print("Build failed; refusing to open a partial/stale project.")
        sys.exit(rc)
    if launch_ghidra() is not True:
        print("Build succeeded, but Ghidra could not be launched safely.")
        sys.exit(1)
    sys.exit(0)


def _enable_log_tee():
    """Tee stdout+stderr to .last_run.log via FD-level redirect so subprocess
    output (clang, pyghidra, headless import) is captured too.  Original
    streams stay on the terminal; the log is truncated each invocation.
    """
    import atexit
    import threading
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    log_path = REPO_DIR / ".last_run.log"
    try:
        log_file = open(log_path, "wb")
    except OSError:
        return  # No-op if the repo is read-only / log path inaccessible.

    fds = []
    try:
        orig_stdout = os.dup(1); fds.append(orig_stdout)
        orig_stderr = os.dup(2); fds.append(orig_stderr)
        out_r, out_w = os.pipe(); fds.extend((out_r, out_w))
        err_r, err_w = os.pipe(); fds.extend((err_r, err_w))
        os.dup2(out_w, 1); os.close(out_w); fds.remove(out_w)
        os.dup2(err_w, 2); os.close(err_w); fds.remove(err_w)
        sys.stdout = os.fdopen(1, "w", buffering=1, encoding="utf-8", errors="replace")
        sys.stderr = os.fdopen(2, "w", buffering=1, encoding="utf-8", errors="replace")
    except OSError:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        log_file.close()
        return

    log_lock = threading.Lock()

    def _write_all(fd, data):
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                break
            view = view[written:]

    def _pump(read_fd, term_fd):
        try:
            while True:
                chunk = os.read(read_fd, 4096)
                if not chunk:
                    break
                _write_all(term_fd, chunk)
                with log_lock:
                    log_file.write(chunk)
                    log_file.flush()
        except Exception:
            pass

    def _flush_log():
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        with log_lock:
            try:
                log_file.flush()
            except Exception:
                pass

    atexit.register(_flush_log)
    threading.Thread(target=_pump, args=(out_r, orig_stdout), daemon=True).start()
    threading.Thread(target=_pump, args=(err_r, orig_stderr), daemon=True).start()


def _configure_utf8_console():
    """Keep FD-level tee output readable on legacy Windows code pages."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        if kernel32.GetConsoleOutputCP():
            kernel32.SetConsoleOutputCP(65001)
        if kernel32.GetConsoleCP():
            kernel32.SetConsoleCP(65001)
    except (AttributeError, OSError):
        pass


def main():
    _require_supported_python()
    _configure_utf8_console()
    _enable_log_tee()
    args = sys.argv[1:]
    if "--no-fnv-debug-symbols" in args:
        args.remove("--no-fnv-debug-symbols")
        os.environ["BGS_FNV_DEBUG_SYMBOLS"] = "0"
    if not args:
        # A supported interpreter is not necessarily a prepared interpreter.
        # Bootstrap its exact locked wheels before any menu action can import
        # PyGhidra (or spawn a child using this same sys.executable).
        try:
            _ensure_python_packages()
        except RuntimeError as exc:
            print(f"\n  ERROR: {exc}")
            raise SystemExit(1)
        rc = _run_menu()
        if rc:
            raise SystemExit(rc)
    elif args[0] in ("setup", "build", "all", "clean", "setup-jdk", "venv", "discover-games"):
        try:
            if args[0] == "discover-games":
                discover_installed_games(copy="--copy" in args[1:])
            elif args[0] == "setup-jdk":
                setup_jdk()
            elif args[0] == "venv":
                setup_venv()
            else:
                {"setup": _cmd_setup, "build": _cmd_build,
                 "all": _cmd_all, "clean": clean_project}[args[0]]()
        except RuntimeError as exc:
            print(f"\n  ERROR: {exc}")
            raise SystemExit(1)
    else:
        print(f"Unknown command: {args[0]}")
        print("Usage: python run.py [setup|build|all|clean|setup-jdk|venv|discover-games [--copy]] [--no-fnv-debug-symbols]")
        sys.exit(1)


if __name__ == "__main__":
    main()
