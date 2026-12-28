# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import xor_string_names as xsn  # noqa: E402

pytest.importorskip("capstone")

TEXT_RVA, RDATA_RVA = 0x1000, 0x8000
REPORTER = 0x7000
KEY = 0xB7


def obfuscated(text, at):
    """x86 at ``at`` that builds ``text`` XOR-encoded at [rbp-0x60]: the first 16
    bytes through a key vector at RDATA_RVA, the rest through a byte loop (as ESO
    does)."""
    raw = text.encode() + b"\x00"
    head, tail = raw[:16].ljust(16, b"\x00"), raw[16:]
    enc = bytes(b ^ KEY for b in head)
    code = bytearray()
    for k in range(4):                                             # mov dword [rbp-0x60+4k], imm32
        code += b"\xC7\x45" + bytes([0xA0 + 4 * k]) + enc[4 * k:4 * k + 4]
    code += b"\xF3\x0F\x6F\x45\xA0"                                # movdqu xmm0, [rbp-0x60]
    code += b"\x66\x0F\x6F\x0D" + struct.pack("<i", RDATA_RVA - (at + len(code) + 8))  # movdqa xmm1, key
    code += b"\x66\x0F\xEF\xC8"                                    # pxor xmm1, xmm0
    code += b"\xF3\x0F\x7F\x4D\xA0"                                # movdqu [rbp-0x60], xmm1
    if tail:
        for k, byte in enumerate(tail):                            # mov byte [rbp-0x50+k], imm8
            code += b"\xC6\x45" + bytes([0xB0 + k, byte ^ KEY])
        code += b"\x48\x8D\x45\xB0"                                # lea rax, [rbp-0x50]
        code += b"\xB9" + struct.pack("<I", len(tail))             # mov ecx, n
        code += b"\x80\x30" + bytes([KEY])                         # xor byte [rax], key
        code += b"\x48\x8D\x40\x01\x48\x83\xE9\x01\x75\xF3"        # lea rax,[rax+1]; sub rcx,1; jne
    return bytes(code)


def function(at, name, arg):
    """A function passing ``arg`` (r8, under 16 bytes) and ``name`` (r9) to REPORTER."""
    code = bytearray(b"\x55\x48\x89\xE5")                           # push rbp; mov rbp, rsp
    code += obfuscated(arg, at + len(code))
    code += b"\xF3\x0F\x6F\x45\xA0\xF3\x0F\x7F\x45\xC0"             # copy [rbp-0x60] to [rbp-0x40]
    code += obfuscated(name, at + len(code))
    code += b"\x4C\x8D\x45\xC0"                                    # lea r8, [rbp-0x40]
    code += b"\x4C\x8D\x4D\xA0"                                    # lea r9, [rbp-0x60]
    code += b"\xE8" + struct.pack("<i", REPORTER - (at + len(code) + 5))
    code += b"\x5D\xC3"                                            # pop rbp; ret
    return bytes(code)


def image_with(functions):
    data = bytearray(0x9000)
    data[RDATA_RVA:RDATA_RVA + 16] = bytes([KEY]) * 16
    data[REPORTER:REPORTER + 1] = b"\xC3"
    spans = []
    for at, code in functions:
        data[at:at + len(code)] = code
        spans.append((at, at + len(code), None))
    spans.append((REPORTER, REPORTER + 1, None))
    sections = [(".text", TEXT_RVA, 0x7000, TEXT_RVA, 0x60000020),
                (".rdata", RDATA_RVA, 0x1000, RDATA_RVA, 0x40000040)]
    return xsn.Image(bytes(data), 0x140000000, sections, spans)


def test_reporters_are_found_after_byte_loops():
    image = image_with([(0x1000, function(0x1000, "GetUnitNameForTag_lua", "unitTag"))])
    assert xsn.find_reporters(image, min_sites=1) == {REPORTER: 1}
    assert xsn.find_reporters(image) == {}                        # too few sites by default


def test_obfuscated_names_are_decoded_at_the_reporter_call():
    image = image_with([(0x1000, function(0x1000, "GetUnitNameForTag_lua", "unitTag"))])
    [(_site, strings)] = xsn.decode(image, {REPORTER: 1})[0x1000]
    assert strings == {"r8": "unitTag", "r9": "GetUnitNameForTag_lua"}


def test_functions_are_named_by_the_string_common_to_their_calls():
    image = image_with([(0x1000, function(0x1000, "GetUnitNameForTag_lua", "unitTag")),
                        (0x1400, function(0x1400, "IsUnitDeadOrGhost_lua", "unitTagValue")),
                        (0x1800, function(0x1800, "SharedReporterName_lua", "x1")),
                        (0x1C00, function(0x1C00, "SharedReporterName_lua", "x2"))])
    rows, stats = xsn.attribute(image, xsn.decode(image, {REPORTER: 4}), suffix="_lua")
    assert [(rva, name) for rva, name, _k, _e in rows] == [(0x1000, "GetUnitNameForTag_lua"),
                                                           (0x1400, "IsUnitDeadOrGhost_lua")]
    assert stats["name-in-several"] == 2


def test_a_suffix_keeps_other_strings_out():
    image = image_with([(0x1000, function(0x1000, "NotAnApiNameAtAll", "argument"))])
    rows, stats = xsn.attribute(image, xsn.decode(image, {REPORTER: 1}), suffix="_lua")
    assert rows == [] and stats["no-common-name"] == 1


def test_fragments_count_for_their_function():
    image = xsn.Image(b"", 0, [], [(0x1000, 0x1100, None), (0x5000, 0x5040, 0x1000)])
    found = {0x1000: [(0x1010, {"r9": "FooBarBazQuux_lua"})], 0x5000: [(0x5010, {"r9": "FooBarBazQuux_lua"})]}
    rows, _stats = xsn.attribute(image, found)
    assert [(rva, name) for rva, name, _k, _e in rows] == [(0x1000, "FooBarBazQuux_lua")]


def test_image_read_rejects_section_overflow_and_replay_handles_unmapped():
    image = xsn.Image(b"\x90" * 16, 0x140000000, [(".text", 0x1000, 8, 0, 0x60000020)], [])
    assert image.read(0x1000, 8) == b"\x90" * 8
    assert image.read(0x1004, 8) is None
    assert xsn.Replay(image).run(0x9000, 0x9010, [0x9004]) == {}
