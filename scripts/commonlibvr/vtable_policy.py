"""Fail-closed vtable-emission policy for the CommonLibVR (true-VR) parse."""
from __future__ import annotations

import os
import sys

_CORE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'core')
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from vtable_policy_base import allow_native_vtable_emission  # noqa: E402

_NATIVE_RUNTIMES = ('se', 'ae', 'svr')


def allow_vtable_emission(version, anchors_csv, shift_map_path):
    """Return ``(allowed, reason_when_refused)``."""
    return allow_native_vtable_emission(
        version, anchors_csv, shift_map_path,
        native_runtimes=_NATIVE_RUNTIMES,
        unsupported_reason=(
            'CommonLibVR natively models ' + '/'.join(_NATIVE_RUNTIMES)
            + '; {} is not parsed here'),
    )
