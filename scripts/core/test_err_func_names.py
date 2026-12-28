# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import err_func_names as efn  # noqa: E402


def lea(at, target, reg=0x0D):
    """``lea rcx, [rip+disp]`` at ``at`` loading ``target``."""
    return b"\x48\x8D" + bytes([reg]) + struct.pack("<i", target - (at + 7))


def test_a_file_and_a_function_string_loaded_together_make_one_report():
    files, idents = {0x9000: "crypto\\x509\\x509_vfy.c"}, {0x9100: "check_chain"}
    text = lea(0x1000, 0x9000) + b"\xBA\x10\x00\x00\x00" + lea(0x100C, 0x9100, 0x05)
    loads = efn.string_loads(0x1000, text, files, idents)
    assert [(kind, value) for _at, kind, value in loads] == [
        ("f", "crypto\\x509\\x509_vfy.c"), ("i", "check_chain")]
    assert efn.reports(loads) == [(0x1000, "crypto\\x509\\x509_vfy.c", "check_chain")]


def test_strings_far_apart_are_not_a_report():
    loads = [(0x1000, "f", "a.c"), (0x1100, "i", "far_away")]
    assert efn.reports(loads) == []


def test_strings_are_read_from_data_sections_only():
    data = b"\0" * 16 + b"\0ssl\\quic\\quic_demux.c\0\0ossl_quic_demux_pump\0Class::Method\0"
    files, idents = efn.strings_by_rva([(".rdata", 0x5000, len(data), 0, 0x40000040)], data)
    assert list(files.values()) == ["ssl\\quic\\quic_demux.c"]
    assert set(idents.values()) == {"ossl_quic_demux_pump", "Class::Method"}
    assert efn.strings_by_rva([(".text", 0x1000, len(data), 0, 0x60000020)], data) == ({}, {})


def test_fragments_count_for_the_function_they_belong_to():
    owner = efn.Owners([
        {"begin_rva": 0x1000, "end_rva": 0x1100, "unwind": {}},
        {"begin_rva": 0x8000, "end_rva": 0x8040, "unwind": {"chained": {"begin_rva": 0x1000}}},
    ])
    assert owner(0x1050) == 0x1000 and owner(0x8010) == 0x1000 and owner(0x2000) is None


def test_names_must_agree_and_be_unique():
    owner = efn.Owners([{"begin_rva": b, "end_rva": b + 0x100, "unwind": {}}
                        for b in (0x1000, 0x2000, 0x3000, 0x4000)])
    found = [(0x1010, "a.c", "alpha"), (0x1020, "a.c", "alpha"),     # agrees: named
             (0x2010, "b.c", "beta"), (0x2020, "b.c", "gamma"),      # disagrees
             (0x3010, "c.c", "inlined"), (0x4010, "c.c", "inlined")]  # inlined twice
    rows, stats = efn.attribute(found, owner)
    assert rows == [(0x1000, "alpha", "func", "file=a.c reports=2")]
    assert stats["several-names"] == 1 and stats["inlined-name"] == 2


def test_string_at_section_offset_zero_and_equidistant_tie_refused():
    data = b"crypto\\a.c\0my_func\0"
    files, idents = efn.strings_by_rva([(".rdata", 0x5000, len(data), 0, 0x40000040)], data)
    assert files == {0x5000: "crypto\\a.c"}
    assert idents == {0x500B: "my_func"}
    # Equidistant identifiers before and after the file load must refuse ambiguity.
    assert efn.reports([(0x1000, "i", "first_fn"), (0x1010, "f", "a.c"),
                        (0x1020, "i", "second_fn")]) == []
