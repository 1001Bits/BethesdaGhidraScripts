"""Fail-closed policy for Skyrim vtable overlay emission."""
from __future__ import annotations

import os
import sys

_CORE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'core')
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from vtable_policy_base import allow_native_vtable_emission  # noqa: E402


def allow_vtable_emission(version, anchors_csv, shift_map_path):
    """Allow only exact canonical header variants with required anchors."""
    return allow_native_vtable_emission(
        version, anchors_csv, shift_map_path,
        native_runtimes=('se', 'ae'),
        unsupported_reason=(
            'no exact identity-bound, coverage-valid vtable map is shipped for {}'),
        shift_map_reason='legacy/unbound shift map present for canonical runtime',
        missing_anchors_reason='required canonical vtable anchors are missing',
    )
