"""Evidence-backed Starfield record sizes (sf_layout_sizes)."""
from __future__ import annotations

import copy
import csv
import importlib.util
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / 'core'
if str(CORE) not in sys.path:
    sys.path.append(str(CORE))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Loaded by path: every scripts/commonlib* folder has a parse_commonlib_types.
S = _load('_sf_layout_sizes_under_test', HERE / 'sf_layout_sizes.py')
import layout_binary_check as checker  # noqa: E402
from ghidra_import_gen import flatten_structs, inject_vtable_fields  # noqa: E402

def _exact(size, rva=0x1000):
    return S.GameSize(size, True, frozenset([checker.DELETING_DTOR]), 1, rva)


def _alloc(size, count, rva=0x2000):
    return S.GameSize(size, False, frozenset([checker.ALLOC_CTOR]), count, rva)


def _f(name, type_, offset, size):
    return {'name': name, 'type': type_, 'offset': offset, 'size': size}


def _rec(full, size, fields=(), pdb_bases=(), polymorphic=True, kind='class', **extra):
    rec = {'name': full.split('::')[-1], 'full_name': full, 'size': size,
           'record_kind': kind, 'category': '/CommonLibSF/RE',
           'fields': [_f(*f) for f in fields],
           'bases': [b for b, _o in pdb_bases], 'pdb_bases': list(pdb_bases),
           'has_vtable': polymorphic, 'vmethods': {}, 'methods': {}}
    rec.update(extra)
    return rec


def _structs(*records):
    return {r['full_name']: r for r in records}


def _layout(rec):
    return [(f['name'], f['type'], f['offset'], f['size'])
            for f in sorted(rec['fields'], key=lambda f: f['offset'])]


def _no_overlap(rec):
    fields = sorted(rec['fields'], key=lambda f: f['offset'])
    for a, b in zip(fields, fields[1:]):
        assert a['offset'] + a['size'] <= b['offset'], (a, b)
    assert all(f['offset'] + f['size'] <= rec['size'] for f in fields)


def _rows(summary, action=None):
    return {r.class_name: r for r in summary['rows'] if action is None or r.action == action}


def _apply(structs, sizes, **kwargs):
    """The pass without the shipped VERIFIED_TAILS (synthetic records)."""
    kwargs.setdefault('verbose', False)
    kwargs.setdefault('tails', ())
    return S.apply_game_sizes(structs, sizes, **kwargs)


def _finish(structs):
    """The generator's remaining steps on the patched records."""
    inject_vtable_fields(structs, {})
    flatten_structs(structs)
    return structs


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

def test_vtable_only_stub_gets_an_opaque_tail():
    structs = _structs(_rec('RE::BSPauseRequester', 8))
    summary = _apply(structs, {'RE::BSPauseRequester': _exact(0x10)},
                                 verbose=False)
    rec = structs['RE::BSPauseRequester']
    assert rec['size'] == 0x10
    assert _layout(rec) == [('unk08', 'arr:u8:8', 8, 8)]
    assert _rows(summary)['RE::BSPauseRequester'].action == 'resized'
    _finish(structs)
    assert [f['name'] for f in rec['fields']] == ['__vftable', 'unk08']
    _no_overlap(rec)


@pytest.mark.parametrize('size', [0, 1])
def test_empty_or_forward_declared_stub_gets_the_rtti_vtable_pointer(size):
    structs = _structs(_rec('RE::CharGen_BrowChange', size, polymorphic=False,
                            kind='struct'))
    _apply(structs, {'RE::CharGen_BrowChange': _exact(0x10)}, verbose=False)
    rec = structs['RE::CharGen_BrowChange']
    assert rec['size'] == 0x10
    assert _layout(rec) == [('__vftable', 'ptr', 0, 8), ('unk08', 'arr:u8:8', 8, 8)]
    _finish(structs)
    _no_overlap(rec)


def test_exact_vtable_pointer_size_needs_no_tail():
    structs = _structs(_rec('RE::Foo', 1, polymorphic=False, kind='struct'))
    _apply(structs, {'RE::Foo': _exact(8)}, verbose=False)
    assert structs['RE::Foo']['size'] == 8
    assert _layout(structs['RE::Foo']) == [('__vftable', 'ptr', 0, 8)]


def test_allocation_bound_needs_several_agreeing_sites():
    structs = _structs(_rec('RE::One', 8), _rec('RE::Two', 8))
    summary = _apply(
        structs, {'RE::One': _alloc(0x30, 1), 'RE::Two': _alloc(0x30, 2)}, verbose=False)
    assert structs['RE::One']['size'] == 8
    assert _rows(summary, 'skipped')['RE::One'].reason == 'game size is only an upper bound'
    assert structs['RE::Two']['size'] == 0x30


def test_verified_stub_is_not_touched():
    structs = _structs(_rec('RE::Iface', 8))
    before = copy.deepcopy(structs)
    summary = _apply(structs, {'RE::Iface': _exact(8)}, verbose=False)
    assert structs == before and summary['rows'] == []


def test_records_with_members_are_left_and_listed():
    structs = _structs(
        _rec('RE::Actor', 0x18, [('a', 'u64', 8, 8), ('b', 'u64', 0x10, 8)]),
        _rec('RE::Cell', 0x18, [('a', 'u64', 8, 8), ('b', 'u64', 0x10, 8)]),
        _rec('RE::Ref', 0x10, [('a', 'u64', 8, 8)]),
        _rec('RE::Npc', 0x18, [('c', 'u64', 0x10, 8)], pdb_bases=[('RE::Ref', 0)]))
    before = copy.deepcopy(structs)
    sizes = {'RE::Actor': _exact(0x20), 'RE::Cell': _exact(0x10), 'RE::Ref': _exact(0x18)}
    summary = _apply(structs, sizes, verbose=False)
    assert structs == before
    rows = _rows(summary)
    assert {name: row.action for name, row in rows.items()} == dict.fromkeys(sizes, 'left')
    assert rows['RE::Actor'].game_size == 0x20
    assert rows['RE::Actor'].reason == 'has members of its own: the difference is not located'
    assert rows['RE::Cell'].reason == 'the header is larger than the game: never shrunk'
    assert rows['RE::Ref'].reason == 'has derived records: its size does not place their members'


def test_never_shrinks_below_existing_bases():
    structs = _structs(
        _rec('RE::Base', 0x30, [('x', 'u64', 8, 8), ('y', 'arr:u8:32', 0x10, 0x20)]),
        _rec('RE::Stub', 0x30, pdb_bases=[('RE::Base', 0)]))
    structs['RE::Stub']['size'] = 8         # a header that lies about its base
    before = copy.deepcopy(structs)
    summary = _apply(structs, {'RE::Stub': _exact(0x20)}, verbose=False)
    assert structs == before
    assert 'already needs 0x30 bytes' in _rows(summary)['RE::Stub'].reason


# ---------------------------------------------------------------------------
# Dependents
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('evidence', [None, _exact(0x28), _exact(0x40)],
                         ids=['none', 'unchanged', 'matching-the-move'])
def test_derived_members_are_never_moved_by_a_base_size(evidence):
    # Even a derived size that matches the move is no proof: TESObjectREFR
    # is 0xE0 bytes and Actor 8 more than its header, yet Actor's MagicTarget
    # base sits at 0xD8 (RTTI and ctor) -- the base's padding is not inherited.
    structs = _structs(
        _rec('RE::Heap', 8),
        _rec('RE::Other', 8),
        _rec('RE::Derived', 0x28, [('count', 'u32', 0x10, 4), ('flags', 'bf:160:3', 0x14, 0),
                                   ('tail', 'u64', 0x18, 8), ('last', 'u64', 0x20, 8)],
             pdb_bases=[('RE::Heap', 0), ('RE::Other', 8)]))
    before = copy.deepcopy(structs)
    sizes = {'RE::Heap': _exact(0x20)}
    if evidence is not None:
        sizes['RE::Derived'] = evidence
    summary = _apply(structs, sizes, verbose=False)
    assert structs == before
    assert _rows(summary)['RE::Heap'].reason == (
        'RE::Derived has members after its RE::Heap subobject; the base size '
        'does not place them')


def test_bitfields_move_with_their_byte_offset():
    rec = _rec('RE::Bits', 0x18, [('a', 'u32', 8, 4), ('b', 'bf:96:3', 0xC, 0),
                                  ('c', 'u64', 0x10, 8)])
    assert S._shift_tail(rec, 0xC, 0x10)
    assert _layout(rec) == [('a', 'u32', 8, 4), ('b', 'bf:224:3', 0x1C, 0),
                            ('c', 'u64', 0x20, 8)]
    assert rec['size'] == 0x28 and not S._shift_tail(rec, 0x28, 8)


def test_embedding_records_grow_by_every_element():
    structs = _structs(
        _rec('RE::Event', 8),
        _rec('RE::Holder', 0x30, [('head', 'u64', 0, 8), ('one', 'struct:RE::Event', 8, 8),
                                  ('two', 'arr:struct:RE::Event:2', 0x10, 0x10),
                                  ('after', 'u64', 0x20, 8), ('end', 'u32', 0x28, 4)],
             polymorphic=False, kind='struct'),
        _rec('RE::Outer', 0x40, [('holder', 'struct:RE::Holder', 8, 0x30),
                                 ('z', 'u64', 0x38, 8)]),
        _rec('RE::Child', 0x30, pdb_bases=[('RE::Holder', 0)], polymorphic=False,
             kind='struct'))
    sizes = {'RE::Event': _exact(0x18), 'RE::Holder': _alloc(0x60, 2),
             'RE::Outer': _exact(0x70)}
    _apply(structs, sizes, verbose=False)
    holder = structs['RE::Holder']
    assert holder['size'] == 0x60
    assert _layout(holder) == [('head', 'u64', 0, 8), ('one', 'struct:RE::Event', 8, 0x18),
                               ('two', 'arr:struct:RE::Event:2', 0x20, 0x30),
                               ('after', 'u64', 0x50, 8), ('end', 'u32', 0x58, 4)]
    outer = structs['RE::Outer']
    assert outer['size'] == 0x70
    assert _layout(outer) == [('holder', 'struct:RE::Holder', 8, 0x60), ('z', 'u64', 0x68, 8)]
    child = structs['RE::Child']
    assert child['size'] == 0x60 and child['fields'] == []
    _finish(structs)
    for name in ('RE::Holder', 'RE::Outer', 'RE::Child'):
        _no_overlap(structs[name])


def test_dependent_with_contradicting_evidence_fails_closed():
    # The header gives the base's members to the derived class
    # (BSTEventDetail::SourceBase vs BSTEventSource<T>).
    structs = _structs(
        _rec('RE::BSTEventDetail::SourceBase', 8),
        _rec('RE::BSTEventSource<RE::Foo>', 0x28,
             [('sinks', 'arr:u8:24', 8, 0x18), ('unk20', 'u64', 0x20, 8)],
             pdb_bases=[('RE::BSTEventDetail::SourceBase', 0)]),
        _rec('RE::Owner', 0x30, [('source', 'struct:RE::BSTEventSource<RE::Foo>', 8, 0x28)]))
    before = copy.deepcopy(structs)
    sizes = {'RE::BSTEventDetail::SourceBase': _exact(0x28),
             'RE::BSTEventSource<RE::Foo>': _exact(0x28)}
    summary = _apply(structs, sizes, verbose=False)
    assert structs == before
    row = _rows(summary)['RE::BSTEventDetail::SourceBase']
    assert row.action == 'skipped'
    assert row.reason == ('RE::BSTEventSource<RE::Foo> has members after its '
                          'RE::BSTEventDetail::SourceBase subobject; the base size '
                          'does not place them')


@pytest.mark.parametrize('evidence', [None, _alloc(0x20, 1), _exact(0xC40), _exact(0x18)],
                         ids=['none', 'one-allocation', 'far-larger', 'unchanged'])
def test_moving_embedding_members_needs_the_records_own_size(evidence):
    # The header may already place the later members where the game does:
    # only that record's proven size, equal to the moved layout, moves them.
    structs = _structs(
        _rec('RE::Requester', 8),
        _rec('RE::Manager', 0x18, [('requester', 'struct:RE::Requester', 8, 8),
                                   ('pad010', 'arr:u8:8', 0x10, 8)]))
    before = copy.deepcopy(structs)
    sizes = {'RE::Requester': _exact(0x10)}
    if evidence is not None:
        sizes['RE::Manager'] = evidence
    summary = _apply(structs, sizes, verbose=False)
    assert structs == before
    assert 'RE::Manager members would move (0x18 -> 0x20 bytes)' in \
        _rows(summary)['RE::Requester'].reason


def test_moving_embedding_members_confirmed_by_the_records_own_size():
    structs = _structs(
        _rec('RE::Requester', 8),
        _rec('RE::Manager', 0x18, [('requester', 'struct:RE::Requester', 8, 8),
                                   ('unk10', 'u64', 0x10, 8)]))
    sizes = {'RE::Requester': _exact(0x10), 'RE::Manager': _alloc(0x20, 2)}
    summary = _apply(structs, sizes, verbose=False)
    assert structs['RE::Manager']['size'] == 0x20
    assert _layout(structs['RE::Manager']) == [('requester', 'struct:RE::Requester', 8, 0x10),
                                               ('unk10', 'u64', 0x18, 8)]
    assert _rows(summary, 'propagated')['RE::Manager'].new_size == 0x20


def test_growing_only_at_the_end_stays_within_the_evidence():
    # Nothing follows the base subobject: the record just contains it.
    structs = _structs(_rec('RE::Base', 8),
                       _rec('RE::Free', 8, pdb_bases=[('RE::Base', 0)]),
                       _rec('RE::Capped', 8, pdb_bases=[('RE::Base', 0)]))
    sizes = {'RE::Base': _exact(0x18), 'RE::Capped': _alloc(0x10, 1)}
    summary = _apply(structs, sizes, verbose=False)
    assert structs['RE::Base']['size'] == 8
    assert 'RE::Capped would become 0x18, the game uses at most 0x10' in \
        _rows(summary)['RE::Base'].reason
    del sizes['RE::Capped']
    _apply(structs, sizes, verbose=False)
    assert structs['RE::Free']['size'] == 0x18 and structs['RE::Capped']['size'] == 0x18


@pytest.mark.parametrize('dependent', [
    _rec('RE::InUnion', 8, [('e', 'struct:RE::Base', 0, 8)], kind='union'),
    _rec('RE::Straddle', 0x10, [('wide', 'arr:u8:12', 4, 12)], pdb_bases=[('RE::Base', 0)]),
    _rec('RE::Secondary', 0x18, [('a', 'u64', 0x10, 8)], pdb_bases=[('RE::Base', 0)],
         secondary_vtables={8: [(0, 'f')]}),
    _rec('RE::Twice', 0x10, [('a', 'struct:RE::Base', 8, 8)],
         pdb_bases=[('RE::Base', 0), ('RE::Base', 8)]),
], ids=['union', 'straddle', 'secondary-vtable', 'twice'])
def test_unexpected_dependent_shapes_fail_closed(dependent):
    structs = _structs(_rec('RE::Base', 8), dependent)
    before = copy.deepcopy(structs)
    summary = _apply(structs, {'RE::Base': _exact(0x10)}, verbose=False)
    assert structs == before
    assert _rows(summary)['RE::Base'].action == 'skipped'


def test_empty_stub_with_dependents_fails_closed():
    structs = _structs(_rec('RE::Tag', 1, polymorphic=False, kind='struct'),
                       _rec('RE::User', 8, [('tag', 'struct:RE::Tag', 0, 1)],
                            polymorphic=False, kind='struct'))
    before = copy.deepcopy(structs)
    summary = _apply(structs, {'RE::Tag': _exact(0x10)}, verbose=False)
    assert structs == before
    assert 'is empty and has dependents' in _rows(summary)['RE::Tag'].reason


def test_bases_are_resized_before_the_stubs_deriving_from_them():
    # MemoryHeap 8 -> 0xD0, MemoryHeapPT (derives, no members) 8 -> 0xE0.
    # 'A...' sorts first, so name order alone would take the derived one first.
    structs = _structs(_rec('RE::MemoryHeap', 8),
                       _rec('RE::AMemoryHeapPT', 8, pdb_bases=[('RE::MemoryHeap', 0)]))
    sizes = {'RE::MemoryHeap': _exact(0xD0), 'RE::AMemoryHeapPT': _exact(0xE0)}
    summary = _apply(structs, sizes, verbose=False)
    assert {r.class_name: r.action for r in summary['rows']} == {
        'RE::MemoryHeap': 'resized', 'RE::AMemoryHeapPT': 'resized'}
    assert _layout(structs['RE::MemoryHeap']) == [('unk08', 'arr:u8:200', 8, 0xC8)]
    assert _layout(structs['RE::AMemoryHeapPT']) == [('unkD0', 'arr:u8:16', 0xD0, 0x10)]
    _finish(structs)
    pt = structs['RE::AMemoryHeapPT']
    assert [(f['name'], f['offset']) for f in pt['fields']] == [
        ('__vftable', 0), ('unk08', 8), ('unkD0', 0xD0)]
    _no_overlap(pt)


# ---------------------------------------------------------------------------
# Verified tails (records with members)
# ---------------------------------------------------------------------------

_QUEST_TAIL = S.TailFix('RE::Quest', 0x20, 0x38, ('field', 'last', 0x18))


def _quest(size=0x20, last_offset=0x18):
    return _rec('RE::Quest', size, [('flags', 'u32', 8, 4), ('pad0C', 'u32', 0xC, 4),
                                    ('items', 'u32', 0x10, 4), ('last', 'u32', last_offset, 4)])


def test_verified_tail_follows_the_last_member():
    structs = _structs(_quest())
    summary = _apply(structs, {'RE::Quest': _exact(0x38)}, verbose=False,
                                 tails=[_QUEST_TAIL])
    rec = structs['RE::Quest']
    assert rec['size'] == 0x38
    assert _layout(rec)[-2:] == [('last', 'u32', 0x18, 4), ('unk1C', 'arr:u8:28', 0x1C, 0x1C)]
    assert _rows(summary)['RE::Quest'].reason == 'tail after field last at 0x18'
    _finish(structs)
    assert structs['RE::Quest']['fields'][0]['name'] == '__vftable'
    _no_overlap(structs['RE::Quest'])


def test_verified_tail_after_a_base_anchor():
    structs = _structs(_rec('RE::Reaction', 8),
                       _rec('RE::Faction', 0x18, [('a', 'u64', 8, 8)],
                            pdb_bases=[('RE::Reaction', 0x10)]))
    fix = S.TailFix('RE::Faction', 0x18, 0x40, ('base', 'RE::Reaction', 0x10))
    _apply(structs, {'RE::Faction': _exact(0x40)}, verbose=False, tails=[fix])
    assert _layout(structs['RE::Faction']) == [('a', 'u64', 8, 8),
                                               ('unk18', 'arr:u8:40', 0x18, 0x28)]


@pytest.mark.parametrize('record, game, reason', [
    (_quest(size=0x28), _exact(0x38), 'header size 0x28 is not the verified 0x20'),
    (_quest(last_offset=0x14), _exact(0x38), 'header lacks its anchor field last at 0x18'),
    (_quest(), _exact(0x40), 'game size 0x40 is not the verified 0x38'),
    (_quest(), _alloc(0x38, 1), 'game size 0x38 is only an upper bound'),
    (_quest(), None, 'no game size evidence'),
], ids=['header-size', 'anchor', 'game-size', 'one-allocation', 'no-evidence'])
def test_verified_tail_fails_closed(record, game, reason):
    structs = _structs(record)
    before = copy.deepcopy(structs)
    sizes = {} if game is None else {'RE::Quest': game}
    summary = _apply(structs, sizes, verbose=False, tails=[_QUEST_TAIL])
    assert structs == before
    assert _rows(summary, 'skipped')['RE::Quest'].reason == reason


def test_shipped_tails_apply_to_their_header_shape():
    armo = _rec('RE::TESObjectARMO', 0x378, [('unk368', 'u64', 0x368, 8),
                                             ('unk370', 'u64', 0x370, 8)])
    summary = S.apply_game_sizes({'RE::TESObjectARMO': armo},
                                 {'RE::TESObjectARMO': _exact(0x380)}, verbose=False)
    assert armo['size'] == 0x380
    assert _layout(armo)[-1] == ('unk378', 'arr:u8:8', 0x378, 8)
    assert _rows(summary)['RE::TESObjectARMO'].action == 'resized'
    assert sum(r.reason == 'not parsed from the headers' for r in summary['rows']) == \
        len(S.VERIFIED_TAILS) - 1


def test_verified_tail_of_a_vanished_record_is_reported():
    summary = _apply({}, {}, verbose=False, tails=[_QUEST_TAIL])
    assert _rows(summary, 'skipped')['RE::Quest'].reason == 'not parsed from the headers'


def test_verified_tails_table_is_consistent():
    names = [fix.name for fix in S.VERIFIED_TAILS]
    assert len(names) == len(set(names))
    for fix in S.VERIFIED_TAILS:
        assert fix.name.startswith('RE::')
        assert fix.game_size > fix.header_size and fix.game_size % 8 == 0
        kind, member, offset = fix.anchor
        assert kind in ('field', 'base') and member and 0 <= offset < fix.header_size


def test_counts_before_and_after():
    structs = _structs(_rec('RE::A', 8), _rec('RE::B', 0x10, [('x', 'u64', 8, 8)]),
                       _rec('RE::C', 8))
    sizes = {'RE::A': _exact(0x18), 'RE::B': _exact(0x10)}
    summary = _apply(structs, sizes, mapped={'RE::A', 'RE::B', 'RE::C'},
                                 verbose=False)
    assert summary['counts_before'] == {'VERIFIED': 1, 'MISMATCH': 1, 'UNVERIFIED': 1}
    assert summary['counts_after'] == {'VERIFIED': 2, 'MISMATCH': 0, 'UNVERIFIED': 1}


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

_EVIDENCE = [
    [],
    [checker.Evidence(checker.DELETING_DTOR, 0x40, 1)],
    [checker.Evidence(checker.DELETING_DTOR, 0x40, 1),
     checker.Evidence(checker.ALLOC_CTOR, 0x48, 2)],
    [checker.Evidence(checker.DELETING_DTOR, 0x40, 1),
     checker.Evidence(checker.ALLOC_CTOR, 0x38, 2)],
    [checker.Evidence(checker.DELETING_DTOR, 0x40, 1),
     checker.Evidence(checker.DELETING_DTOR, 0x48, 2)],
    [checker.Evidence(checker.ALLOC_CTOR, 0x40, 1)],
    [checker.Evidence(checker.ALLOC_CTOR, 0x40, 1), checker.Evidence(checker.ALLOC_CTOR, 0x40, 2)],
    [checker.Evidence(checker.ALLOC_CTOR, 0x40, 1), checker.Evidence(checker.ALLOC_CTOR, 0x48, 2)],
]


def _probe(evidence):
    """What measure_game_sizes derives from one check_image row."""
    verdict, size, deciding, _note = checker.judge(S._PROBE_SIZE, evidence)
    if verdict != checker.MISMATCH:
        return None
    kinds = frozenset(e.kind for e in deciding)
    return S.GameSize(size, checker.DELETING_DTOR in kinds, kinds, len(deciding), 0)


@pytest.mark.parametrize('evidence', _EVIDENCE)
@pytest.mark.parametrize('header', [0, 1, 8, 0x38, 0x40, 0x48, 0x100])
def test_verdict_matches_the_checker(evidence, header):
    assert S.verdict(header, _probe(evidence)) == checker.judge(header, evidence)[0]


def test_proven_sizes():
    assert S.proven_size(_probe(_EVIDENCE[2])) == 0x40
    assert S.proven_size(_probe(_EVIDENCE[5])) is None
    assert S.proven_size(_probe(_EVIDENCE[6])) == 0x40
    assert _probe(_EVIDENCE[3]) is None and _probe(_EVIDENCE[7]) is None


def _fake_check(monkeypatch, sha256, seen):
    def fake(runtime, records, exe_path, repo_dir, log=print):
        seen['runtime'] = runtime
        seen['records'] = list(records)
        checks = [
            checker.ClassCheck('RE::Stub', S._PROBE_SIZE, 0x30, checker.MISMATCH,
                               'alloc_ctor,deleting_dtor', 0x1234, 3, 0x9000, '.?AVStub@@', ''),
            checker.ClassCheck('RE::Unsized', S._PROBE_SIZE, None, checker.UNVERIFIED,
                               '', None, 0, 0x9100, '.?AVUnsized@@', 'no size evidence'),
        ]
        return checker.LayoutCheckResult(checks, sha256, 0x10, 0)
    monkeypatch.setattr(checker, 'check_runtime', fake)


def test_measure_reads_game_sizes_through_the_checker(monkeypatch):
    seen = {}
    _fake_check(monkeypatch, S.EVIDENCE_SHA256, seen)
    structs = _structs(_rec('RE::Stub', 8), _rec('RE::Unsized', 0, polymorphic=False))
    sizes, mapped = S.measure_game_sizes(structs, {}, 'Starfield.exe', '.')
    assert seen['runtime'].version == S.CHECKER_VERSION
    assert {r.size for r in seen['records']} == {S._PROBE_SIZE}
    assert sizes == {'RE::Stub': S.GameSize(0x30, True, frozenset(
        ['alloc_ctor', 'deleting_dtor']), 3, 0x1234)}
    assert mapped == {'RE::Stub', 'RE::Unsized'}


def test_measure_refuses_another_executable(monkeypatch):
    _fake_check(monkeypatch, 'ab' * 32, {})
    with pytest.raises(S.LayoutSizeError):
        S.measure_game_sizes(_structs(_rec('RE::Stub', 8)), {}, 'Starfield.exe', '.')


# ---------------------------------------------------------------------------
# Binding to the validated executable
# ---------------------------------------------------------------------------

def test_hook_skips_other_builds(monkeypatch, capsys):
    def unexpected(*_args, **_kwargs):
        raise AssertionError('the checker must not run for another build')
    monkeypatch.setattr(checker, 'check_runtime', unexpected)
    structs = _structs(_rec('RE::Stub', 8))
    before = copy.deepcopy(structs)
    hook = S.layout_size_hook('Starfield.exe', 'cd' * 32, '.')
    assert hook(structs, {}) is None
    assert structs == before
    assert 'SF layout sizes: skipped' in capsys.readouterr().out


def test_hook_applies_and_reports_for_the_validated_build(monkeypatch, tmp_path):
    _fake_check(monkeypatch, S.EVIDENCE_SHA256, {})
    structs = _structs(_rec('RE::Stub', 8))
    report = tmp_path / 'sizes.csv'
    hook = S.layout_size_hook('Starfield.exe', S.EVIDENCE_SHA256.upper(), '.', str(report))
    summary = hook(structs, {})
    assert structs['RE::Stub']['size'] == 0x30
    assert _rows(summary)['RE::Stub'].action == 'resized'
    rows = list(csv.DictReader(report.open(encoding='utf-8')))
    assert rows[0]['class_name'] == 'RE::Stub' and rows[0]['new_size'] == '0x30'


def test_hook_failures_stop_generation(monkeypatch):
    def broken(*_args, **_kwargs):
        raise OSError('unreadable')
    monkeypatch.setattr(checker, 'check_runtime', broken)
    hook = S.layout_size_hook('Starfield.exe', S.EVIDENCE_SHA256, '.')
    with pytest.raises(S.LayoutSizeError, match='unreadable'):
        hook(_structs(_rec('RE::Stub', 8)), {})


def test_generator_runs_the_hook_before_vtable_injection():
    source = (HERE / 'parse_commonlib_types.py').read_text(encoding='utf-8')
    body = source[source.index('def _try_clang_types'):source.index('def main')]
    built = body.index('vtable_structs = build_vtable_structs(structs)')
    hooked = body.index('if layout_patch is not None:\n'
                        '            layout_patch(structs, vtable_structs)')
    injected = body.index('inject_vtable_fields(structs, vtable_structs)')
    assert built < hooked < injected
    assert 'except (ToolchainMismatchError, LayoutSizeError, ReflectionLayoutError):' in body
    main = source[source.index('def main'):]
    assert 'layout_size_hook(' in main and 'pe_layout.sha256' in main
    assert 'layout_patch=layout_patch' in main
