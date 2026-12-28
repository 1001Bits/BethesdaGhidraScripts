"""Unit tests for scripts/commonlibsf/address_library.py (V5 + V1/V2 decoding)."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from address_library import AddressLibrary  # noqa: E402


def _build_v5(version, module_name: bytes, entries: list[int]) -> bytes:
    header = struct.pack('<I4I', 5, *version)
    padded_name = module_name.ljust(64, b'\x00')[:64]
    meta = struct.pack('<QI', 8, len(entries))
    body = struct.pack('<{}I'.format(len(entries)), *entries)
    return header + padded_name + meta + body


def test_parse_v5_dense_table_and_version_check(tmp_path):
    blob = _build_v5((1, 16, 244, 0), b'Starfield.exe', [0, 0x1000, 0, 0x2500])
    path = tmp_path / 'versionlib-1-16-244-0.bin'
    path.write_bytes(blob)

    lib = AddressLibrary()
    db = lib.load_bin(str(path), expected_version=(1, 16, 244, 0))
    assert db == {1: 0x1000, 3: 0x2500}

    with pytest.raises(ValueError):
        lib.load_bin(str(path), expected_version=(1, 16, 236, 0))


def test_generated_v5_refuses_missing_identity_sidecar(tmp_path):
    blob = _build_v5((1, 16, 244, 0), b'Starfield.exe (generated)', [0, 0x1000])
    path = tmp_path / 'versionlib-1-16-244-0.bin'
    path.write_bytes(blob)

    lib = AddressLibrary()
    with pytest.raises(ValueError, match='identity'):
        lib.load_bin(str(path), expected_version=(1, 16, 244, 0))
