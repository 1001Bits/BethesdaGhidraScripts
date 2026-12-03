"""Selection rules of ``type_member_this`` (typed ``this`` for proven members).

Synthetic x64 images carry MSVC RTTI (TypeDescriptor, CompleteObjectLocator,
vtable) the way ``layout_binary_check.scan_rtti_vtables`` finds it; Ghidra
state is described with the module's own plain records.
"""

import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layout_binary_check as L  # noqa: E402
import type_member_this as T  # noqa: E402

BASE, TEXT, RDATA = 0x140000000, 0x1000, 0x8000
RCX = "RCX:8"


def fn(index):
    return TEXT + 0x100 + index * 0x40


def vt(index):
    return RDATA + 0x2008 + index * 0x80


def make_image(classes):
    """``classes``: [(decorated, [function rva per slot], subobject, cd[, bases])]
    with ``bases`` = [(decorated base, mdisp, pdisp)] of classes listed earlier."""
    rdata = bytearray(0x4000)
    descriptors = {}
    for index, (decorated, slots, subobject, cd, *rest) in enumerate(classes):
        descriptor = descriptors.get(decorated)
        if descriptor is None:
            descriptor = descriptors[decorated] = RDATA + 0x10 + len(descriptors) * 0x80
            name = decorated.encode("latin-1")
            rdata[descriptor - RDATA + 16:descriptor - RDATA + 16 + len(name)] = name
        entries = [(decorated, 0, -1)] + list(rest[0] if rest else ())
        hierarchy = RDATA + 0x3000 + index * 0x10
        array = RDATA + 0x3200 + index * 0x20
        struct.pack_into("<4I", rdata, hierarchy - RDATA, 0, 0, len(entries), array)
        for position, (base, mdisp, pdisp) in enumerate(entries):
            bcd = RDATA + 0x3400 + (index * 8 + position) * 0x20
            struct.pack_into("<I", rdata, array - RDATA + 4 * position, bcd)
            struct.pack_into("<IIiii", rdata, bcd - RDATA, descriptors[base], 0, mdisp, pdisp, 0)
        locator = RDATA + 0x1000 + index * 0x20
        struct.pack_into("<6I", rdata, locator - RDATA, 1, subobject, cd, descriptor,
                         hierarchy, locator)
        struct.pack_into("<Q", rdata, vt(index) - 8 - RDATA, BASE + locator)
        for slot, target in enumerate(slots):
            struct.pack_into("<Q", rdata, vt(index) + 8 * slot - RDATA, BASE + target)
    text = b"\xCC" * 0x2000
    return L.CodeImage(BASE, 0x10000, [(TEXT, text), (RDATA, bytes(rdata))],
                       [(TEXT, TEXT + len(text))])


ACTOR, CHAR, OBJ = ".?AVActor@@", ".?AVCharacter@@", ".?AVObject@BSScript@@"


def scanned(classes):
    image = make_image(classes)
    vtables = T.scan_vtables(image)
    slots, users = T.vtable_slots(image, vtables)
    return vtables, slots, users


# ------------------------------------------------------------------ RTTI


def test_scan_reads_class_identity_subobject_and_cd():
    vtables, slots, users = scanned([
        (ACTOR, [fn(0), fn(1)], 0, 0),
        (CHAR, [fn(2), fn(1)], 0, 0),
        (ACTOR, [fn(3)], 0x110, 0),
        (OBJ, [fn(4)], 0, 8),
    ])
    assert sorted(vtables) == [vt(0), vt(1), vt(2), vt(3)]
    actor, char, actor2, obj = (vtables[vt(i)] for i in range(4))
    assert actor.cls == "Actor" and obj.cls == "BSScript::Object"
    assert actor.type_descriptor == actor2.type_descriptor != char.type_descriptor
    assert T.is_primary(actor) and not T.is_primary(actor2) and not T.is_primary(obj)
    assert slots[vt(0)] == [fn(0), fn(1)]
    assert sorted(users[fn(1)]) == [(vt(0), 1), (vt(1), 1)]


def test_labels_seed_only_confirmed_primary_vtables():
    vtables, slots, _users = scanned([
        (ACTOR, [fn(0), fn(1), fn(2)], 0, 0),
        (CHAR, [fn(3)], 0x10, 0),
        (OBJ, [fn(4)], 0, 0),
    ])
    labels = [("VTABLE_Actor", vt(0)), ("VTABLE_Character_2", vt(1)),
              ("VTABLE_Object", vt(2)), ("VTABLE_Gone", RDATA + 0x10),
              ("VTABLE_Character", vt(0))]
    candidates, verdicts = T.vtable_candidates(labels, vtables, slots, lambda _rva: False)
    assert verdicts["label-primary"] == 2          # Actor, and Object by its leaf
    assert verdicts["label-secondary-vtable"] == 1
    assert verdicts["label-not-rtti-vtable"] == 1
    assert verdicts["label-rtti-mismatch"] == 1    # VTABLE_Character on Actor's table
    assert sorted((c.rva, c.cls) for c in candidates) == [
        (fn(0), "Actor"), (fn(1), "Actor"), (fn(2), "Actor"), (fn(4), "BSScript::Object")]
    # a symbol inside the slot list starts another table: the walk stops there
    cut, verdicts = T.vtable_candidates([("VTABLE_Actor", vt(0))], vtables, slots,
                                        lambda rva: rva == vt(0) + 16)
    assert [c.rva for c in cut] == [fn(0), fn(1)] and verdicts["slot-list-cut-at-symbol"] == 1


def test_label_class_spellings():
    assert T.label_class_matches("Object", "BSScript::Object")
    assert T.label_class_matches("BSScript__Object", "BSScript::Object")
    assert T.label_class_matches("BSTEventSink<MenuOpenCloseEvent>",
                                 "BSTEventSink<MenuOpenCloseEvent>")
    assert not T.label_class_matches("Object_2", "BSScript::Object")


def test_role_rows_bind_to_their_vtable_evidence():
    vtables, _slots, _users = scanned([
        (ACTOR, [fn(0)], 0, 0),
        (CHAR, [fn(1)], 0, 0),
    ])
    rows = [
        (fn(5), "Actor::ctor", "func", "alloc_ctor vtbl=0x{:X} size=0x2B0".format(vt(0))),
        (fn(6), "Character::dtor", "func", "deleting_dtor vtbl=0x{:X}".format(vt(0))),
        (fn(7), "Character::CreateClone", "func", "clone slot=23"),
        (fn(8), "Nobody::ctor", "func", "alloc_ctor"),
        (fn(9), "g_actor", "label", "data"),
        (fn(10), "Actor::Update", "func", "x"),
    ]
    candidates, verdicts = T.role_candidates(rows, vtables)
    assert [(c.rva, c.cls, c.source) for c in candidates] == [
        (fn(5), "Actor", "ctor"), (fn(7), "Character", "CreateClone")]
    assert verdicts["role-vtable-mismatch"] == 1
    assert verdicts["role-class-not-in-rtti"] == 1
    assert verdicts["role-row-not-member"] == 2


def test_ownership_refuses_folded_inherited_and_secondary_bodies():
    vtables, slots, users = scanned([
        (ACTOR, [fn(0), fn(1), fn(2)], 0, 0),
        (CHAR, [fn(3), fn(1)], 0, 0),          # fn(1): folded / inherited
        (ACTOR, [fn(2)], 0x110, 0),           # fn(2): also in Actor's secondary table
    ])
    candidates, _v = T.vtable_candidates([("VTABLE_Actor", vt(0))], vtables, slots,
                                         lambda _rva: False)
    actor, char = vtables[vt(0)].type_descriptor, vtables[vt(1)].type_descriptor
    candidates.append(T.Candidate(fn(0), char, "Character", "ctor", ""))
    candidates.append(T.Candidate(fn(3), char, "Character", "vtable", ""))
    candidates.append(T.Candidate(fn(9), actor, "Actor", "ctor", ""))
    owners = T.ownership(candidates, users, vtables)
    assert owners[fn(0)][3] == "claims-disagree"
    assert owners[fn(1)][3] == "shared-body"
    assert owners[fn(2)][3] == "secondary-vtable"
    assert owners[fn(3)][1:] == ("Character", "vtable", None)
    assert owners[fn(9)][1:] == ("Actor", "ctor", None)        # in no vtable at all


NPC = ".?AVNPC@@"


def owners_of(classes, labels):
    vtables, slots, users = scanned(classes)
    candidates, _v = T.vtable_candidates(labels, vtables, slots, lambda _rva: False)
    return vtables, T.ownership(candidates, users, vtables)


def test_inherited_bodies_are_typed_as_the_root_class():
    vtables, owners = owners_of([
        (ACTOR, [fn(0), fn(1), fn(2)], 0, 0),
        (CHAR, [fn(3), fn(1), fn(5), fn(2)], 0, 0, [(ACTOR, 0, -1)]),
        (OBJ, [fn(0)], 0, 0),
    ], [("VTABLE_Actor", vt(0))])
    actor = vtables[vt(0)].type_descriptor
    assert vtables[vt(1)].bases == {actor: 0}                 # itself excluded
    # Character derives Actor at offset 0 and keeps the body in the same slot
    assert owners[fn(1)] == (actor, "Actor", "vtable+inherited", None)
    assert owners[fn(2)][3] == "shared-body"         # another slot in Character
    assert owners[fn(0)][3] == "shared-body"         # unrelated class: identical-code folding


def test_inherited_through_a_derived_class_subobject_table():
    # Character has Actor at +0x10: its secondary table there is Actor's
    char_bases = [(ACTOR, 0x10, -1)]
    vtables, owners = owners_of([
        (ACTOR, [fn(0), fn(1)], 0, 0),
        (CHAR, [fn(3)], 0, 0, char_bases),
        (CHAR, [fn(9), fn(1)], 0x10, 0, char_bases),
        (CHAR, [fn(9), fn(0)], 0x20, 0, char_bases),
    ], [("VTABLE_Actor", vt(0))])
    assert owners[fn(1)][1:] == ("Actor", "vtable+inherited", None)
    assert owners[fn(0)][3] == "shared-body"          # a table at another offset: no proof


def test_inherited_rule_needs_a_static_offset_and_the_root_table():
    # the derived primary table is not Actor's when Actor sits at +0x10
    _v, owners = owners_of([
        (ACTOR, [fn(0), fn(1)], 0, 0),
        (CHAR, [fn(3), fn(1)], 0, 0, [(ACTOR, 0x10, -1)]),
    ], [("VTABLE_Actor", vt(0))])
    assert owners[fn(1)][3] == "shared-body"
    # a virtual base has no static offset
    _v, owners = owners_of([
        (ACTOR, [fn(0), fn(1)], 0, 0),
        (CHAR, [fn(3), fn(1)], 0, 0, [(ACTOR, 0, 8)]),
    ], [("VTABLE_Actor", vt(0))])
    assert owners[fn(1)][3] == "shared-body"
    # two derived classes share it but the base's own table does not hold it
    _v, owners = owners_of([
        (ACTOR, [fn(0)], 0, 0),
        (CHAR, [fn(3), fn(1)], 0, 0, [(ACTOR, 0, -1)]),
        (NPC, [fn(4), fn(1)], 0, 0, [(ACTOR, 0, -1)]),
    ], [("VTABLE_Character", vt(1))])
    assert owners[fn(1)][3] == "shared-body"


def test_inherited_root_is_the_base_of_a_deeper_chain():
    vtables, owners = owners_of([
        (ACTOR, [fn(0), fn(1)], 0, 0),
        (CHAR, [fn(3), fn(1)], 0, 0, [(ACTOR, 0, -1)]),
        (NPC, [fn(4), fn(1)], 0, 0, [(CHAR, 0, -1), (ACTOR, 0, -1)]),
    ], [("VTABLE_NPC", vt(2))])
    # claimed through NPC's label, owned by Actor: typed Actor *
    assert owners[fn(1)] == (vtables[vt(0)].type_descriptor, "Actor", "vtable+inherited", None)


def test_role_rows_are_never_reattributed_to_a_base():
    vtables, slots, users = scanned([
        (ACTOR, [fn(0), fn(1)], 0, 0),
        (CHAR, [fn(3), fn(1)], 0, 0, [(ACTOR, 0, -1)]),
    ])
    char = vtables[vt(1)].type_descriptor
    owners = T.ownership([T.Candidate(fn(1), char, "Character", "ctor", "")], users, vtables)
    assert owners[fn(1)][3] == "claims-disagree"


# ------------------------------------------------------------- structures


def S(path, fields=4, placeholder=False):
    category, _, name = path.rpartition("/")
    return T.StructInfo(path, category or "/", name, fields, placeholder)


def index(*infos):
    out = {}
    for info in infos:
        out.setdefault(T.base_name(info.name), []).append(info)
    return out


@pytest.mark.parametrize("category, scope, ok", [
    ("/CommonLibSSE/RE", [], True),
    ("/CommonLibSSE/RE/BSScript", ["BSScript"], True),
    ("/CommonLibF4/BSScript", ["BSScript"], True),
    ("/BSScript", ["BSScript"], True),
    ("/", [], True),
    ("/Fallout4.pdb/BSScript", ["BSScript"], True),
    ("/CommonLibSSE/PDB", [], True),                    # the importers' flat PDB bucket
    ("/Havok", [], True),                               # the Havok importer's root
    ("/CommonLibSSE/PDB", ["BSScript"], False),         # ... holds nested types as Outer_Inner
    ("/CommonLibSSE/RE/BSScript", [], False),          # RE::BSScript::Object is not ::Object
    ("/CommonLibSSE/RE", ["BSScript"], False),
    ("/BSScript", [], False),                          # not a source root
    ("/CommonLibSSE/RE/Foo/BSScript", ["BSScript"], False),
])
def test_category_spells_scope(category, scope, ok):
    assert T.category_spells_scope(category, scope) is ok


def test_choose_struct_requires_one_scoped_struct_with_fields():
    structs = index(S("/CommonLibSSE/RE/Actor"), S("/CommonLibSSE/RE/BSScript/Object"),
                    S("/CommonLibSSE/RE/TESForm"), S("/Demangler/TESForm.conflict"),
                    S("/CommonLibSSE/RE/Empty", fields=0),
                    S("/Empty2", placeholder=True),
                    S("/CommonLibSSE/RE/BSTEventSink<RE::MenuOpenCloseEvent>"))
    assert T.choose_struct("Actor", structs)[0].path == "/CommonLibSSE/RE/Actor"
    assert T.choose_struct("BSScript::Object", structs)[0].category == "/CommonLibSSE/RE/BSScript"
    assert T.choose_struct("Object", structs)[1] == "struct-scope-mismatch"
    assert T.choose_struct("TESForm", structs) == (None, "struct-ambiguous")
    # exactly two: the CommonLib RE copy and its twin in the same root's PDB bucket
    twins = index(S("/CommonLibSSE/RE/QueuedHelmet"), S("/CommonLibSSE/PDB/QueuedHelmet"),
                  S("/CommonLibSSE/RE/BSScript/Object"), S("/CommonLibSSE/PDB/Object"),
                  S("/CommonLibF4/RE/Foo"), S("/CommonLibSSE/PDB/Foo"),
                  S("/CommonLibSSE/RE/Bar"), S("/Havok/Bar"),
                  S("/CommonLibSSE/RE/Baz"), S("/CommonLibSSE/PDB/Baz"), S("/Havok/Baz"),
                  S("/CommonLibSSE/RE/Empty3", fields=0), S("/CommonLibSSE/PDB/Empty3"))
    assert T.choose_struct("QueuedHelmet", twins)[0].path == "/CommonLibSSE/RE/QueuedHelmet"
    assert T.choose_struct("BSScript::Object", twins)[0].category == "/CommonLibSSE/RE/BSScript"
    assert T.choose_struct("Object", twins) == (None, "struct-ambiguous")   # RE copy is scoped
    assert T.choose_struct("Foo", twins) == (None, "struct-ambiguous")      # different roots
    assert T.choose_struct("Bar", twins) == (None, "struct-ambiguous")      # not a PDB twin
    assert T.choose_struct("Baz", twins) == (None, "struct-ambiguous")      # three copies
    assert T.choose_struct("Empty3", twins)[1] == "struct-empty"
    # Ghidra's own lookup takes the RE copy for a global class (shorter category)
    assert T.emulate_class_lookup(["QueuedHelmet"], twins).path == "/CommonLibSSE/RE/QueuedHelmet"
    assert T.choose_struct("Empty", structs)[1] == "struct-empty"
    assert T.choose_struct("Empty2", structs)[1] == "struct-empty"
    assert T.choose_struct("Missing", structs) == (None, "struct-missing")
    sink = "BSTEventSink<MenuOpenCloseEvent>"
    assert T.choose_struct(sink, structs) == (None, "struct-missing")
    assert T.near_miss(sink, T.spelling_index(structs)).name ==         "BSTEventSink<RE::MenuOpenCloseEvent>"
    assert T.near_miss("Missing", T.spelling_index(structs)) is None


def test_class_lookup_emulation_matches_ghidra_order():
    structs = index(S("/zz/deeper/cat/Dup"), S("/aa/Dup"), S("/x/deeper/Dup"),
                    S("/CommonLibSSE/RE/BSScript/Object"), S("/CommonLibSSE/RE/Object"))
    # global class: every category matches its (empty) parent path; shortest wins
    assert T.emulate_class_lookup(["Dup"], structs).path == "/aa/Dup"
    # nested: a category ending with the parent namespace path is preferred
    assert T.emulate_class_lookup(["deeper", "Dup"], structs).path == "/x/deeper/Dup"
    assert T.emulate_class_lookup(["BSScript", "Object"], structs).category == \
        "/CommonLibSSE/RE/BSScript"
    assert T.emulate_class_lookup(["Object"], structs).path == "/CommonLibSSE/RE/Object"
    # ... else one ending with the class namespace path itself
    assert T.emulate_class_lookup(["cat", "Dup"], structs).path == "/zz/deeper/cat/Dup"
    assert T.emulate_class_lookup(["nowhere", "Dup"], structs) is None
    assert T.emulate_class_lookup(["Dup"], structs, "/x/deeper").path == "/x/deeper/Dup"


# -------------------------------------------------------------- decisions


def facts(name="Actor::Func3", ns=("Actor",), sig="DEFAULT", params=(), cc="unknown",
          ns_is_class=False, thunk=False, custom=False, varargs=False):
    return T.Facts(name, thunk, sig, custom, varargs, cc, tuple(ns), ns_is_class, tuple(params))


def P(name="param_1", kind="undefined", type_path="/undefined8", storage=RCX, auto=False):
    return T.Param(name, kind, type_path, storage, auto)


def test_namespace_must_be_the_class_scope():
    assert T.namespace_reason("Actor", facts()) is None
    assert T.namespace_reason("BSScript::Object", facts(ns=("Object",))) is None
    assert T.namespace_reason("BSScript::Object", facts(ns=("BSScript", "Object"))) is None
    assert T.namespace_reason("BSScript::Object", facts(ns=("RE", "BSScript", "Object"))) is None
    assert T.namespace_reason("Actor", facts(name="Actor::Func3", ns=())) == \
        "literal-qualified-name"
    assert T.namespace_reason("Actor", facts(name="FUN_140001000", ns=())) == "global-namespace"
    assert T.namespace_reason("Actor", facts(ns=("Character",))) == "namespace-mismatch"
    assert T.namespace_reason("BSScript::Object", facts(ns=("Other", "Object"))) == \
        "namespace-scope-mismatch"


ACTOR_S = S("/CommonLibSSE/RE/Actor")


@pytest.mark.parametrize("kwargs, expected", [
    ({}, ("thiscall", "unlocked-prototype")),
    ({"thunk": True}, ("skip", "thunk")),
    ({"sig": "USER_DEFINED"}, ("skip", "signature-user-defined")),
    ({"sig": "IMPORTED", "params": (P("this", "struct-pointer", "/CommonLibSSE/RE/Actor *"),)},
     ("skip", "signature-imported")),
    ({"custom": True}, ("skip", "custom-storage")),
    ({"varargs": True}, ("skip", "varargs")),
    ({"sig": "ANALYSIS", "params": (P(kind="int-ptrsize", type_path="/longlong"), P("param_2"))},
     ("thiscall-replace-param1", "committed-prototype")),
    ({"sig": "ANALYSIS", "params": (P(kind="void-pointer"),)},
     ("thiscall-replace-param1", "committed-prototype")),
    ({"sig": "ANALYSIS", "params": (P(kind="typed-pointer", type_path="/longlong *"),)},
     ("skip", "typed-first-param")),
    ({"sig": "ANALYSIS", "params": (P(kind="struct-pointer", type_path="/X *"),)},
     ("skip", "typed-first-param")),
    ({"sig": "ANALYSIS", "params": (P("actor"),)}, ("skip", "named-first-param")),
    ({"sig": "ANALYSIS", "params": (P(storage="XMM0_Qa:8"),)},
     ("skip", "param1-not-this-register")),
    ({"params": (P(),)}, ("skip", "default-source-with-params")),
    ({"cc": "__fastcall", "params": (P("__return_storage_ptr__", "void-pointer", auto=True),)},
     ("skip", "return-storage-first")),
    ({"cc": "__thiscall", "ns_is_class": True,
      "params": (P("this", "struct-pointer", "/CommonLibSSE/RE/Actor *", auto=True),)},
     ("already-typed", "auto-this-typed")),
    ({"cc": "__thiscall", "ns_is_class": True,
      "params": (P("this", "struct-pointer", "/Actor *", auto=True),)},
     ("skip", "auto-this-other-type")),
    ({"cc": "__thiscall", "params": (P("this", "void-pointer", "/void *", auto=True),)},
     ("thiscall", "class-conversion-types-this")),
])
def test_decide(kwargs, expected):
    assert T.decide("Actor", facts(**kwargs), ACTOR_S, RCX) == expected


def D(rva, namespace, struct_path, action="thiscall", sources="vtable"):
    return T.Decision(rva, "f", "C", struct_path, action, "r", sources, "DEFAULT", namespace, "")


def test_namespace_serving_two_structures_is_refused():
    decisions = [D(1, "Object", "/a/Object"), D(2, "Object", "/b/Object"),
                 D(3, "Actor", "/a/Actor"), D(4, "Actor", "/a/Actor"),
                 D(5, "Other", "/x/Other", action="skip")]
    assert T.namespace_conflicts(decisions, lambda d: d.namespace) == {"Object"}


def test_samples_spread_over_groups_and_rva_range():
    decisions = ([D(i, "A", "/A", sources="vtable") for i in range(100)] +
                 [D(1000 + i, "A", "/A", action="thiscall-replace-param1", sources="ctor")
                  for i in range(3)] +
                 [D(5000, "A", "/A", action="skip")])
    picked = T.pick_samples(decisions, 8)
    assert len(picked) == 8 and all(d.action in T.WRITE_ACTIONS for d in picked)
    assert sum(1 for d in picked if d.sources == "ctor") == 3
    vtable_rvas = [d.rva for d in picked if d.sources == "vtable"]
    assert vtable_rvas[0] == 0 and vtable_rvas[-1] >= 60       # spread, not the first five
    assert T.pick_samples(decisions[:2], 15) == sorted(decisions[:2], key=lambda d: d.rva)
    assert T.pick_samples([], 5) == []


def test_evidence_path_never_overwrites(tmp_path):
    first = T.evidence_path("/Skyrim/SkyrimSE_1_5_97.exe", tmp_path)
    first.write_text("x", encoding="utf-8")
    second = T.evidence_path("/Skyrim/SkyrimSE_1_5_97.exe", tmp_path)
    assert second != first and second.parent == tmp_path
    assert first.name.startswith("Skyrim_SkyrimSE_1_5_97.exe.") and first.suffix == ".csv"


def test_storage_key_ignores_the_automatic_marker():
    # Ghidra prints an automatic `this` as ``RCX:8 (auto)``; a committed one as ``RCX:8``
    assert T.storage_key("RCX:8 (auto)") == T.storage_key("RCX:8") == "RCX:8"
    assert T.storage_key("Stack[0x28]:8") == "Stack[0x28]:8"


def test_deadline_stops_on_time_or_stop_file(tmp_path):
    now = [1000.0]
    deadline = T.Deadline(2, clock=lambda: now[0])
    deadline.check("plan")
    now[0] += 121
    with pytest.raises(T.StopRun, match="time limit reached during plan"):
        deadline.check("plan")
    T.Deadline(0, clock=lambda: 1e12).check("never")        # 0: no limit
    stop = tmp_path / "STOP"
    flagged = T.Deadline(0, str(stop))
    flagged.check("apply")
    stop.write_text("", encoding="utf-8")
    with pytest.raises(T.StopRun, match="stop file"):
        flagged.check("apply")


def test_category_roots_counts_first_folders():
    structs = index(S("/CommonLibSSE/RE/Actor"), S("/CommonLibSSE/RE/BSScript/Object"),
                    S("/Demangler/Foo"), S("/Bar"))
    assert dict(T.category_roots(structs)) == {"CommonLibSSE": 2, "Demangler": 1, "/": 1}


def test_several_labelled_tables_claiming_one_body():
    vtables, slots, users = scanned([
        (ACTOR, [fn(0), fn(1)], 0, 0),
        (CHAR, [fn(3), fn(1)], 0, 0, [(ACTOR, 0, -1)]),
        (OBJ, [fn(0)], 0, 0),
    ])
    labels = [("VTABLE_Actor", vt(0)), ("VTABLE_Character", vt(1)), ("VTABLE_Object", vt(2))]
    candidates, _v = T.vtable_candidates(labels, vtables, slots, lambda _rva: False)
    owners = T.ownership(candidates, users, vtables)
    assert owners[fn(1)][1:] == ("Actor", "vtable+inherited", None)   # both labels agree
    assert owners[fn(0)][3] == "shared-body"         # unrelated Object: folded
    assert owners[fn(3)][3] is None


def test_literal_names_rehome_only_into_the_class_path():
    split = T.literal_split
    assert split("Actor", facts(name="Actor::Func3", ns=())) == ("Actor",)
    assert split("BSScript::Object", facts(name="BSScript::Object::Func1", ns=())) ==         ("BSScript", "Object")
    assert split("BSScript::Object", facts(name="Object::Func1", ns=())) == ("Object",)
    assert split("ConcreteFormFactory<X,46>",
                 facts(name="ConcreteFormFactory_X_46_::Func1", ns=())) is None
    assert split("Actor", facts(name="Character::Func3", ns=())) is None
    assert split("Actor", facts(name="Actor::Func3", ns=("Actor",))) is None    # not literal
    assert split("Actor", facts(name="FUN_140001000", ns=())) is None


def test_role_table_binds_to_the_program_or_its_proven_artifact(tmp_path):
    packed, unpacked = "a" * 64, "b" * 64
    table = tmp_path / "binary_roles.csv"
    table.write_text("\n".join([
        "# bgs-name-table v1", "# exe_sha256=" + unpacked, "# source=binary_roles",
        "# generator=test", "rva,name,kind,evidence",
        "0x1000,Actor::dtor,func,deleting_dtor vtbl=0x2000"]) + "\n", encoding="utf-8")
    assert T.load_role_rows(unpacked, table)[0][1] == "Actor::dtor"
    with pytest.raises(SystemExit):
        T.load_role_rows(packed, table)
    assert len(T.load_role_rows(packed, table, (packed, unpacked))) == 1
