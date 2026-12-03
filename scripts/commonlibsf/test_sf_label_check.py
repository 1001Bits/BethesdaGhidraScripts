"""Starfield VTABLE_/RTTI_ labels are checked against Starfield.exe's own RTTI.

Regression for 2026-10-31: the 1.16.236 importer placed RTTI_SeenData /
RTTI_IntSeenData and RTTI_ReferenceEffect / RTTI_ModelReferenceEffect at each
other's TypeDescriptors (SFSE and the executable agree on the opposite).  The
Starfield generator never ran the RTTI check the Skyrim / Fallout 4 generators
run.  Everything here uses a synthetic PE -- no game executable needed.
"""
from __future__ import annotations

import csv
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / 'core'
if str(CORE) not in sys.path:
    sys.path.append(str(CORE))

import sf_label_check as check  # noqa: E402
from parse_commonlib_types import _make_symbols  # noqa: E402
from pe_layout import PELayout  # noqa: E402
from vtable_label_check import MISMATCH, LabelVerdict  # noqa: E402

IMAGE_BASE = 0x140000000
DATA = 0x1000


class _Image:
    """TypeDescriptors, COLs and vtables in one ``.data`` section."""

    def __init__(self):
        self.data = bytearray(0x40)

    def append(self, blob):
        while len(self.data) % 8:
            self.data.append(0)
        rva = DATA + len(self.data)
        self.data += blob
        return rva

    def type_descriptor(self, decorated):
        return self.append(struct.pack('<QQ', IMAGE_BASE + 0x999, 0)
                           + decorated.encode('latin-1') + b'\0')

    def vtable(self, decorated, offset=0):
        descriptor = self.type_descriptor(decorated)
        col = DATA + ((len(self.data) + 7) & ~7)
        self.append(struct.pack('<6I', 1, offset, 0, descriptor, descriptor, col))
        return self.append(struct.pack('<QQ', IMAGE_BASE + col, IMAGE_BASE + 0x500)) + 8

    def write(self, path):
        raw_offset = 0x400
        dos = bytearray(0x80)
        dos[:2] = b'MZ'
        struct.pack_into('<I', dos, 0x3C, 0x80)
        coff = struct.pack('<HHIIIHH', 0x8664, 1, 0, 0, 0, 240, 0x22)
        optional = bytearray(240)
        struct.pack_into('<H', optional, 0, 0x20B)
        struct.pack_into('<Q', optional, 24, IMAGE_BASE)
        struct.pack_into('<I', optional, 56, 0x100000)
        section = struct.pack('<8sIIIIIIHHI', b'.data', len(self.data), DATA,
                              len(self.data), raw_offset, 0, 0, 0, 0, 0xC0000040)
        blob = bytes(dos) + b'PE\0\0' + coff + bytes(optional) + section
        blob += b'\0' * (raw_offset - len(blob)) + bytes(self.data)
        path.write_bytes(blob)
        return PELayout.read(str(path))


def _label(name, rva):
    return {'n': name, 't': 'label', 'sig': '', 'sf': rva, 'src': 'CommonLibSF',
            'sections': {'sf': '.data'}}


def test_swapped_rtti_labels_move_to_their_own_type_descriptor(tmp_path):
    image = _Image()
    seen = image.type_descriptor('.?AVSeenData@@')
    int_seen = image.type_descriptor('.?AVIntSeenData@@')
    other = image.type_descriptor('.?AVTransferLinkWorkshopItem@@')
    actor = image.type_descriptor('.?AVActor@@')
    lambda_type = image.type_descriptor('.?AV<lambda_0123456789abcdef0123456789abcdef>@@')
    layout = image.write(tmp_path / 'Starfield.exe')
    symbols = [_label('RTTI_IntSeenData', seen),            # the address library's
               _label('RTTI_SeenData', int_seen),           # swapped pair
               _label('RTTI_PowerLinkWorkshopItem', other),  # wrong, no partner
               _label('RTTI_Actor', actor),
               _label('RTTI__lambda_0123456789abcdef0123456789abcdef_', lambda_type)]
    reports = tmp_path / 'reports'
    lines = []
    check.validate_labels(symbols, layout, ids={('RTTI_IntSeenData', seen): 840700},
                          report_dir=str(reports), log=lines.append)

    by_name = {s['n']: s for s in symbols}
    assert by_name['RTTI_IntSeenData']['sf'] == int_seen
    assert by_name['RTTI_IntSeenData']['corrected_offsets'] == {'sf': seen}
    assert by_name['RTTI_IntSeenData']['sections'] == {'sf': '.data'}
    assert 'rejected_offsets' not in by_name['RTTI_IntSeenData']
    assert by_name['RTTI_SeenData']['sf'] == seen
    lonely = by_name['RTTI_PowerLinkWorkshopItem']
    assert 'sf' not in lonely and lonely['rejected_offsets'] == {'sf': 'rtti_mismatch'}
    assert by_name['RTTI_Actor']['sf'] == actor
    # nothing to compare: kept, as on every runtime whose IDs the author made
    assert by_name['RTTI__lambda_0123456789abcdef0123456789abcdef_']['sf'] == lambda_type

    dropped = list(csv.DictReader(
        (reports / 'vtable_labels_dropped_sf_rtti.csv').open(encoding='utf-8')))
    assert [row['label'] for row in dropped] == ['RTTI_PowerLinkWorkshopItem']
    moved = list(csv.DictReader(
        (reports / 'rtti_labels_corrected_sf.csv').open(encoding='utf-8')))
    assert [(row['label'], row['id'], int(row['rva'], 16)) for row in moved] == [
        ('RTTI_SeenData', '', seen), ('RTTI_IntSeenData', '840700', int_seen)]
    assert any('1 dropped' in line for line in lines if line.startswith('RTTI_'))
    assert any('+ 2 permuted' in line for line in lines)


def test_a_contested_type_descriptor_moves_nobody():
    """Two refuted labels naming the same class: neither may take its slot."""
    def row(name, rva, decorated):
        return LabelVerdict(name, rva, MISMATCH, '', decorated, None)
    verdicts = [row('RTTI_A', 0x10, '.?AVB@@'), row('RTTI_A', 0x30, '.?AVC@@'),
                row('RTTI_B', 0x20, '.?AVA@@')]
    assert check.permuted_rtti_moves(verdicts) == {2: 0x10}


def test_vtable_labels_are_checked_by_their_header_class(tmp_path):
    image = _Image()
    primary = image.vtable('.?AVActor@@')
    secondary = image.vtable('.?AVActor@@', offset=0x10)
    wrong = image.vtable('.?AVTESForm@@')
    layout = image.write(tmp_path / 'Starfield.exe')
    labels = [{'name': 'VTABLE_Actor', 'sf_off': primary, 'vtable_class': 'Actor'},
              {'name': 'VTABLE_Actor_2', 'sf_off': secondary, 'vtable_class': 'Actor'},
              {'name': 'VTABLE_PlayerCharacter', 'sf_off': wrong,
               'vtable_class': 'PlayerCharacter'}]
    classes = {}
    symbols = _make_symbols([], labels, layout, classes)
    assert classes == {'VTABLE_Actor': 'Actor', 'VTABLE_Actor__sub_10': 'Actor',
                       'VTABLE_PlayerCharacter': 'PlayerCharacter'}
    check.validate_labels(symbols, layout, classes, report_dir=str(tmp_path),
                          log=lambda _line: None)
    by_name = {s['n']: s for s in symbols}
    assert by_name['VTABLE_Actor']['sf'] == primary
    assert by_name['VTABLE_Actor__sub_10']['sf'] == secondary
    assert by_name['VTABLE_PlayerCharacter']['rejected_offsets'] == {
        'sf': 'vtable_mismatch'}
    assert (tmp_path / 'vtable_labels_dropped_sf.csv').is_file()
