# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib_match  # noqa: E402

BODY = bytes(range(0x40, 0x40 + 40))           # 40 bytes, distinct


def coff_object(functions):
    """A minimal AMD64 COFF object, one code section per ``(name, code, relocs)``."""
    nsec = len(functions)
    header_size, section_size = 20, 40
    raw_start = header_size + nsec * section_size
    raws, relocs, offset = [], [], raw_start
    for _name, code, rels in functions:
        raws.append((offset, code))
        offset += len(code)
    for (raw_ptr, code), (_n, _c, rels) in zip(raws, functions):
        relocs.append((offset, rels))
        offset += 10 * len(rels)
    symtab = offset
    strings = b""
    symbols = b""
    for index, (name, _code, _rels) in enumerate(functions):
        if len(name) <= 8:
            raw_name = name.encode().ljust(8, b"\0")
        else:
            raw_name = b"\0\0\0\0" + struct.pack("<I", 4 + len(strings))
            strings += name.encode() + b"\0"
        symbols += raw_name + struct.pack("<IhHBB", 0, index + 1, 0x20, 2, 0)
    out = struct.pack("<HHIIIHH", 0x8664, nsec, 0, symtab, len(functions), 0, 0)
    for (raw_ptr, code), (reloc_ptr, rels) in zip(raws, relocs):
        out += struct.pack("<8sIIIIIIHHI", b".text$mn", 0, 0, len(code), raw_ptr,
                           reloc_ptr if rels else 0, 0, len(rels), 0, 0x60000020)
    for _raw_ptr, code in raws:
        out += code
    for _reloc_ptr, rels in relocs:
        for at, rtype in rels:
            out += struct.pack("<IIH", at, 0, rtype)
    return out + symbols + struct.pack("<I", 4 + len(strings)) + strings


def archive(members):
    out = b"!<arch>\n"
    for name, body in [("/", b"\0\0\0\0")] + members:
        header = "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n".format(name, 0, 0, 0, 0, len(body))
        out += header.encode() + body + (b"\n" if len(body) & 1 else b"")
    return out


def test_objects_yield_functions_with_their_relocated_bytes():
    obj = coff_object([("?run@hkpWorld@@QEAAXXZ", BODY, [(4, 4), (20, 1)])])
    ((name, code, masked),) = list(lib_match.object_functions(obj))
    assert name == "?run@hkpWorld@@QEAAXXZ" and code == BODY
    assert masked == {4, 5, 6, 7} | set(range(20, 28))


def test_archives_skip_linker_members_and_keep_objects():
    obj = coff_object([("f", BODY, [])])
    members = list(lib_match.archive_members(archive([("a.obj/", obj)])))
    assert members == [("a.obj", obj)]


def test_relocated_bytes_do_not_matter_but_others_do():
    mask, key = lib_match.masked_key(BODY, {4, 5, 6, 7})
    linked = bytearray(BODY)
    linked[4:8] = b"\x11\x22\x33\x44"             # the linker filled in an address
    assert int.from_bytes(bytes(linked), "little") & mask == key
    linked[10] ^= 1
    assert int.from_bytes(bytes(linked), "little") & mask != key


def _pe(bodies):
    """``read`` and ``pe_list`` over a fake image: {rva: bytes}."""
    def read(rva, size):
        code = bodies.get(rva)
        return code if code is not None and len(code) == size else None
    return read, sorted((rva, len(code)) for rva, code in bodies.items())


def _functions(*named_bodies):
    out = []
    for name, code, offsets in named_bodies:
        mask, key = lib_match.masked_key(code, offsets)
        out.append(lib_match.LibFunction(name, "x.lib", len(code), mask, key))
    return out


def test_a_unique_match_names_the_function():
    linked = bytearray(BODY)
    linked[4:8] = b"\xaa\xbb\xcc\xdd"
    read, pe_list = _pe({0x1000: bytes(linked), 0x2000: bytes(reversed(BODY))})
    names, stats = lib_match.match(_functions(("f", BODY, {4, 5, 6, 7})), pe_list, read)
    assert {rva: name for rva, (name, _f) in names.items()} == {0x1000: "f"}
    assert stats["matched"] == 1


def test_two_names_for_one_body_or_one_body_in_two_places_is_refused():
    read, pe_list = _pe({0x1000: BODY})
    names, stats = lib_match.match(_functions(("f", BODY, set()), ("g", BODY, set())),
                                   pe_list, read)
    assert not names and stats["ambiguous-name"] == 1
    read, pe_list = _pe({0x1000: BODY, 0x2000: BODY})
    names, stats = lib_match.match(_functions(("f", BODY, set())), pe_list, read)
    assert not names and stats["ambiguous-body"] == 2


def test_a_function_runs_over_the_fragments_that_follow_it():
    entries = [(0x1000, 0x1020, None), (0x1020, 0x1080, 0x1000), (0x1080, 0x10A0, 0x1020),
               (0x2000, 0x2010, None), (0x9000, 0x9040, 0x2000),      # cold code elsewhere
               (0x3000, 0x3030, None)]
    assert lib_match.function_extents(entries) == {0x1000: 0xA0, 0x2000: 0x10, 0x3000: 0x30}


def test_stubs_that_are_mostly_addresses_are_not_read(tmp_path):
    stub = bytes(30)
    lib = tmp_path / "x.lib"
    lib.write_bytes(archive([("a.obj/", coff_object([("stub", stub, [(2, 1), (12, 1)]),
                                                     ("real", BODY, [])]))]))
    functions, counts = lib_match.read_libraries([lib], min_bytes=24)
    assert [f.name for f in functions] == ["real"] and counts["x.lib"] == 1


def test_libraries_are_read_from_inside_a_zip(tmp_path):
    lib = archive([("a.obj/", coff_object([("f", BODY, [])]))])
    zipped = tmp_path / "sdk.zip"
    with zipfile.ZipFile(zipped, "w") as archive_file:
        archive_file.writestr("sdk/Lib/release/a.lib", lib)
        archive_file.writestr("sdk/Lib/debug/a.lib", lib)
    functions, counts = lib_match.read_libraries([zipped], member_glob="*/release/*.lib")
    assert list(counts) == ["sdk/Lib/release/a.lib"] and len(functions) == 1


def test_demangled_names_become_qualified_names():
    q = lib_match.qualified_name
    assert q("public: class hkpEntity * __cdecl hkpWorld::addEntity(class hkpEntity *, "
             "enum hkpEntityActivation)") == "hkpWorld::addEntity"
    assert q("public: virtual __cdecl hkpWorld::~hkpWorld(void)") == "hkpWorld::~hkpWorld"
    assert q("public: void __cdecl hkArray<int, struct hkContainerHeapAllocator>::reserve(int)"
             " __ptr64") == "hkArray<int,_struct_hkContainerHeapAllocator>::reserve"
    assert q(lib_match._ghidra_spelling(
        "public: virtual void * __cdecl hkpWorld::`scalar deleting dtor'(unsigned int)")) \
        == "hkpWorld::`scalar_deleting_destructor'"
    assert q("int `anonymous namespace'::x") is None          # not a function


def test_aliased_coff_symbols_at_same_offset_are_both_yielded():
    # Two COFF symbols at offset 0 in one section must both be yielded so
    # match() flags the shared body as ambiguous instead of dropping the first.
    obj = coff_object([("alpha", BODY, [])])
    # Build an object with two symbols pointing at offset 0 of .text:
    code = BODY
    sym_names = ["alpha", "beta"]
    sym_table = bytearray()
    for s in sym_names:
        sym_table += s.encode("ascii").ljust(8, b"\0")
        sym_table += struct.pack("<IhHBB", 0, 1, 0x20, 2, 0)
    header = struct.pack("<HHIIIHH", 0x8664, 1, 0, 20 + 40 + len(code), len(sym_names), 0, 0)
    sec = struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(code), 60, 0, 0, 0, 0, 0x20)
    aliased_obj = header + sec + code + bytes(sym_table) + struct.pack("<I", 4)
    yielded = [(name, len(b)) for name, b, _m in lib_match.object_functions(aliased_obj)]
    assert sorted(yielded) == [("alpha", len(BODY)), ("beta", len(BODY))]
    read, pe_list = _pe({0x1000: BODY})
    funcs = [lib_match.LibFunction(name, "a.obj", len(b), *lib_match.masked_key(b, m))
             for name, b, m in lib_match.object_functions(aliased_obj)]
    names, stats = lib_match.match(funcs, pe_list, read)
    assert not names and stats["ambiguous-name"] == 1
