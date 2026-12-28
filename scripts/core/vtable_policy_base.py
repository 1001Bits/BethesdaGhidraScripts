"""Shared fail-closed vtable-emission policy helper for natively parsed runtimes."""
from __future__ import annotations

import os
from typing import Iterable, Tuple


def allow_native_vtable_emission(
    version: str,
    anchors_csv: str,
    shift_map_path: str,
    *,
    native_runtimes: Iterable[str],
    unsupported_reason: str,
    shift_map_reason: str = 'shift map present for a natively-parsed runtime: {}',
    missing_anchors_reason: str = 'no hand-verified vtable anchors for {} at {}',
) -> Tuple[bool, str]:
    """Fail-closed 3-check policy shared across SSE, CommonLibVR, and CommonLibF4VR."""
    if version not in tuple(native_runtimes):
        return False, unsupported_reason.format(version)
    if os.path.isfile(shift_map_path):
        return False, shift_map_reason.format(shift_map_path)
    if not os.path.isfile(anchors_csv):
        return False, missing_anchors_reason.format(version, anchors_csv)
    return True, ''
