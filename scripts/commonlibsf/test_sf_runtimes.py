"""Starfield runtime registry (sf_runtimes) and shift-map row verification."""
from __future__ import annotations

import csv
import gzip
import importlib.util
import struct
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / 'core'
for path in (str(CORE), str(HERE)):
    if path not in sys.path:
        sys.path.append(path)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = _load('_sf_runtimes_under_test', HERE / 'sf_runtimes.py')
M = _load('_sf_shift_manifest_under_test', HERE / 'sf_shift_manifest.py')

SHA_244 = '0a6ffdbf2d8bc8bca010dfcc0a5f953ee2fd8f2036edbb8bd6dd781bdca21dfc'
SHA_236 = '1d1409ca898ca596a3a605f3ebc5347f72cfd6e47e38020dec158ec9bdd7d351'


def test_default_is_1_16_244_and_236_stays_selectable(monkeypatch):
    monkeypatch.delenv(R.ENV_KEY, raising=False)
    default = R.default()
    assert (default.key, default.version, default.exe_dir, default.importer) == (
        '244', (1, 16, 244, 0), ('starfield', '244'), 'CommonLibImport_SF.py')
    assert default.versionlib == 'versionlib-1-16-244-0.bin' and default.sha256 == SHA_244
    old = R.get('236')
    assert (old.exe_dir, old.importer, old.versionlib, old.sha256) == (
        ('starfield', 'sf'), 'CommonLibImport_SF_236.py', 'versionlib-1-16-236-0.bin', SHA_236)
    monkeypatch.setenv(R.ENV_KEY, '236')
    assert R.default().key == '236' and R.get('244').key == '244'
    with pytest.raises(R.UnknownRuntime):
        R.get('242')


def test_lookups():
    assert R.for_sha(SHA_244.upper()).key == '244' and R.for_sha('0' * 64) is None
    assert R.for_version((1, 16, 236)).key == '236'
    assert R.for_version((1, 16, 236, 0)).key == '236'
    assert R.for_version((1, 16, 242, 0)) is None and R.for_version(None) is None
    assert R.for_exe_dir(('starfield', 'sf')).key == '236'
    assert R.for_importer('ghidrascripts/CommonLibImport_SF.py').key == '244'
    assert R.for_importer('CommonLibImport_SF_236').key == '236'
    assert R.for_importer('CommonLibImport_SE.py') is None
    assert set(R.validated_shas()) == {SHA_244, SHA_236}
    assert R.version_text(R.get('244')) == '1.16.244'


def _layout(tmp_path, rows):
    path = tmp_path / 'sf_1-16-244-0_vtables.csv.gz'
    with gzip.open(path, 'wt', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle)
        writer.writerow(['class', 'vtable_id', 'subobject_offset', 'is_primary', 'vtable_addr',
                         'slot', 'func_addr', 'func_name', 'fingerprint'])
        writer.writerows(rows)
    return path


def _reader(memory):
    def read(rva, size):
        chunk = bytes(memory.get(rva + i, 0) for i in range(size))
        return chunk if all(rva + i in memory for i in range(size)) else None
    return read


def _image():
    """vtable at 0x5000 with slots -> 0x1000 / 0x1100; code bytes at both."""
    memory = {}
    for slot, target in enumerate((0x140001000, 0x140001100)):
        for i, byte in enumerate(struct.pack('<Q', target)):
            memory[0x5000 + 8 * slot + i] = byte
    for start, code in ((0x1000, b'\x40\x53\x48\x83'), (0x1100, b'\xC3\xCC\xCC\xCC')):
        for i, byte in enumerate(code):
            memory[start + i] = byte
    return memory


def test_layout_rows_must_hold_in_the_executable(tmp_path):
    good = _layout(tmp_path, [
        ['A', 'A@rva_5000:subobject_0', '0x0', '1', '0x140005000', '0', '0x140001000', '',
         '40 53 48 83'],
        ['A', 'A@rva_5000:subobject_0', '0x0', '1', '0x140005000', '1', '0x140001100', '',
         'C3 CC CC CC']])
    assert M.layout_matches_executable(good, _reader(_image()), 0x140000000) == (2, [])
    memory = _image()
    memory[0x1100] = 0x90                                    # code byte differs
    rows, problems = M.layout_matches_executable(good, _reader(memory), 0x140000000)
    assert rows == 2 and problems == ['row 2: A@rva_5000:subobject_0 slot 1 fingerprint differs']
    wrong = _layout(tmp_path, [
        ['A', 'A@rva_5000:subobject_0', '0x0', '1', '0x140005000', '1', '0x140001000', '', '']])
    rows, problems = M.layout_matches_executable(wrong, _reader(_image()), 0x140000000)
    assert problems == ['row 1: A@rva_5000:subobject_0 slot 1 is 0x140001100 not 0x140001000']


def test_rebind_refuses_a_layout_that_does_not_hold(tmp_path):
    layout = _layout(tmp_path, [
        ['A', 'A@rva_5000:subobject_0', '0x0', '1', '0x140005000', '0', '0x140009999', '', '']])
    with pytest.raises(ValueError, match='does not hold'):
        M.rebind_equivalent_target(layout, tmp_path / 'map.json.gz', (1, 16, 244, 0), SHA_244,
                                   _reader(_image()), 0x140000000, tmp_path / 'ref.csv.gz')
    assert not M.layout_identity_path(layout).exists()
