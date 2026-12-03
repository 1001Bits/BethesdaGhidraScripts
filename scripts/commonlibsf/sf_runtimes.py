"""The Starfield builds the pipeline targets, and which one is the default.

1.16.244 is the current runtime and the default target: its executable is
staged in ``exes/starfield/244`` and its importer is ``CommonLibImport_SF.py``.
1.16.236 stays generatable (``parse_commonlib_types.py --only 236``) from
``exes/starfield/sf`` into ``CommonLibImport_SF_236.py``.  The environment
variable ``BGS_SF_RUNTIME`` (``244``/``236``) changes the default for tools that
take no selector.

``sha256`` is the exact executable a runtime's per-build evidence was
validated on (game sizes, BSReflection harvest, RTTI labels): an evidence pass
runs for a target only when its SHA-256 is one of these, with that runtime's
own evidence -- never another build's addresses.
"""
from __future__ import annotations

import os
from collections import namedtuple
from typing import Optional, Sequence, Tuple

SFRuntime = namedtuple('SFRuntime', 'key version exe_dir importer versionlib sha256')

RUNTIMES: Tuple[SFRuntime, ...] = (
    SFRuntime('244', (1, 16, 244, 0), ('starfield', '244'), 'CommonLibImport_SF.py',
              'versionlib-1-16-244-0.bin',
              '0a6ffdbf2d8bc8bca010dfcc0a5f953ee2fd8f2036edbb8bd6dd781bdca21dfc'),
    SFRuntime('236', (1, 16, 236, 0), ('starfield', 'sf'), 'CommonLibImport_SF_236.py',
              'versionlib-1-16-236-0.bin',
              '1d1409ca898ca596a3a605f3ebc5347f72cfd6e47e38020dec158ec9bdd7d351'),
)
DEFAULT_KEY = '244'
ENV_KEY = 'BGS_SF_RUNTIME'
KEYS = tuple(r.key for r in RUNTIMES)


class UnknownRuntime(ValueError):
    pass


def get(key: Optional[str] = None) -> SFRuntime:
    """The runtime ``key`` names (default: ``$BGS_SF_RUNTIME`` or 1.16.244)."""
    key = str(key or os.environ.get(ENV_KEY) or DEFAULT_KEY).strip()
    for runtime in RUNTIMES:
        if runtime.key == key:
            return runtime
    raise UnknownRuntime('unknown Starfield runtime {!r} (known: {})'.format(
        key, ', '.join(KEYS)))


def default() -> SFRuntime:
    return get(None)


def for_sha(sha256: Optional[str]) -> Optional[SFRuntime]:
    """The runtime whose validated executable has this SHA-256."""
    sha = (sha256 or '').lower()
    return next((r for r in RUNTIMES if r.sha256 == sha), None)


def for_version(version: Sequence[int]) -> Optional[SFRuntime]:
    """The runtime of a PE file version (``(1, 16, 244)`` or ``(1, 16, 244, 0)``)."""
    if not version:
        return None
    normalized = (tuple(int(v) for v in version) + (0, 0, 0, 0))[:4]
    return next((r for r in RUNTIMES if r.version == normalized), None)


def for_exe_dir(exe_dir: Sequence[str]) -> Optional[SFRuntime]:
    """The runtime staged in ``exes/<game>/<dir>``."""
    exe_dir = tuple(exe_dir)
    return next((r for r in RUNTIMES if r.exe_dir == exe_dir), None)


def for_importer(name: str) -> Optional[SFRuntime]:
    """The runtime of a generated importer (``CommonLibImport_SF_236.py`` ...)."""
    stem = os.path.splitext(os.path.basename(name))[0]
    return next((r for r in RUNTIMES if os.path.splitext(r.importer)[0] == stem), None)


def exe_dir_path(runtime: SFRuntime, repo_dir: str) -> str:
    return os.path.join(repo_dir, 'exes', *runtime.exe_dir)


def version_text(runtime: SFRuntime) -> str:
    return '.'.join(str(v) for v in runtime.version[:3])


def validated_shas() -> Tuple[str, ...]:
    return tuple(r.sha256 for r in RUNTIMES)


__all__ = ['DEFAULT_KEY', 'ENV_KEY', 'KEYS', 'RUNTIMES', 'SFRuntime', 'UnknownRuntime',
           'default', 'exe_dir_path', 'for_exe_dir', 'for_importer', 'for_sha',
           'for_version', 'get', 'validated_shas', 'version_text']
