"""Incremental-linking tables (the Fallout 76 profile build): every vtable slot
and call goes through a ``jmp rel32`` stub, which the PE-only name sources
follow -- and an image without such a table is analysed exactly as before."""
import struct

import binary_roles as B
import layout_binary_check as L
import self_naming_strings as S

BASE = 0x140000000
TEXT, DATA = 0x1000, 0x8000
BODIES = 0x2000          # .pdata functions, 0x40 bytes apart


def _jmp(source, target):
    return b"\xE9" + struct.pack("<i", target - (source + 5))


def _image(stub_count=6, dense=True):
    """A .text with ``stub_count`` stubs (packed, or 16 bytes apart), one
    function per stub, a caller that calls stub 0, and a data pointer to
    stub 1 (a vtable slot)."""
    text = bytearray(b"\xCC" * 0x3000)
    stubs = {}
    for k in range(stub_count):
        stub = TEXT + (5 * k if dense else 16 * k)
        body = BODIES + 0x40 * k
        text[stub - TEXT:stub - TEXT + 5] = _jmp(stub, body)
        text[body - TEXT] = 0xC3
        stubs[stub] = body
    caller = BODIES + 0x40 * stub_count
    text[caller - TEXT:caller - TEXT + 5] = b"\xE8" + struct.pack("<i", TEXT - (caller + 5))
    text[caller - TEXT + 5] = 0xC3
    ranges = [(BODIES + 0x40 * k, BODIES + 0x40 * k + 0x10) for k in range(stub_count + 1)]
    data = struct.pack("<QQQ", BASE + list(stubs)[1], BASE + BODIES, 0x1234)
    image = L.CodeImage(BASE, 0x10000, [(TEXT, bytes(text)), (DATA, data)],
                        [(TEXT, TEXT + len(text))], ranges, "ab" * 32, "game.exe")
    return image, stubs, caller


def _stubs(image, min_dense):
    return L.incremental_link_stubs(
        ((rva, data) for rva, data, code in image.section_bytes() if code),
        image.range_begins, image.range_ends, min_dense)


def test_a_packed_stub_table_is_found_and_scattered_jumps_are_not():
    image, stubs, _caller = _image()
    assert _stubs(image, 6) == stubs
    # Shorter than the threshold (every retail build: 65 at most) is no table.
    assert _stubs(image, 7) == {}
    scattered, _stubs_, _caller = _image(dense=False)
    assert _stubs(scattered, 2) == {}


def test_table_members_jump_into_code_and_lie_outside_every_function():
    text = bytearray(bytes([0xCC]) * 0x3000)
    leaf, body = 0x2800, 0x2000          # a leaf body has no .pdata range
    stubs = {}
    for k in range(4):
        stub = TEXT + 5 * k
        target = leaf if k == 2 else body
        text[stub - TEXT:stub - TEXT + 5] = _jmp(stub, target)
        stubs[stub] = target
    # A stray 0xE9 inside stub 1's rel32 (its low byte: the target moves a
    # little, still into code) is on another residue and breaks no run.
    text[6] = 0xE9
    stubs[TEXT + 5] = TEXT + 10 + struct.unpack("<i", bytes(text[6:10]))[0]
    # Jumps into data, and a run inside a .pdata function, are not stubs.
    for k in range(4):
        out = 0x1100 + 5 * k
        text[out - TEXT:out - TEXT + 5] = _jmp(out, DATA)
        inner = 0x2100 + 5 * k
        text[inner - TEXT:inner - TEXT + 5] = _jmp(inner, body)
    image = L.CodeImage(BASE, 0x10000, [(TEXT, bytes(text)), (DATA, b"\0" * 8)],
                        [(TEXT, TEXT + len(text))], [(body, body + 0x10), (0x2100, 0x2200)])
    assert _stubs(image, 4) == stubs
    assert stubs[TEXT + 10] == leaf


def test_slots_and_calls_follow_the_stubs_in_memory_only():
    image, stubs, caller = _image()
    resolved, stats = B.resolve_incremental_links(image, _stubs(image, 5))
    assert stats == {"data pointers followed through a stub": 1,
                     "calls and jumps followed through a stub": 1}
    slot, plain, other = struct.unpack("<QQQ", resolved.read(DATA, 24))
    assert (slot, plain, other) == (BASE + stubs[TEXT + 5], BASE + BODIES, 0x1234)
    call = resolved.read(caller, 5)
    assert call[0] == 0xE8 and caller + 5 + struct.unpack("<i", call[1:])[0] == BODIES
    # Stubs themselves, identity and .pdata are untouched.
    assert resolved.read(TEXT, 5) == image.read(TEXT, 5)
    assert (resolved.sha256, resolved.function_end) == (image.sha256, image.function_end)
    assert image.read(DATA, 8) == struct.pack("<Q", BASE + TEXT + 5)


def test_an_image_without_a_table_is_returned_as_is():
    image, _stubs_, _caller = _image()
    assert B.resolve_incremental_links(image, {}) == (image, {})


def test_self_naming_slots_name_the_function_bodies(monkeypatch):
    image, stubs, _caller = _image()
    sections = [S.Section(".text", TEXT, memoryview(image.sections[0][1]), True, False),
                S.Section(".rdata", DATA, memoryview(image.sections[1][1]), False, False)]
    pe = S.PEImage(BASE, sections, [(b, e, b) for b, e in zip(image.range_begins,
                                                             image.range_ends)])
    monkeypatch.setattr(L, "ILT_MIN_DENSE", 5)
    monkeypatch.setattr(L, "scan_rtti_vtables",
                        lambda _image: {DATA: type("V", (), {"decorated": ".?AVFoo@@"})()})
    slots = S.vtable_slots(pe, max_slots=2)
    assert slots == {stubs[TEXT + 5]: {"Foo": 0}, BODIES: {"Foo": 1}}
