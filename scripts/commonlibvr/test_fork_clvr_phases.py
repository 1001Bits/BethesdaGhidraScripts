"""Tests for CommonLibVR fork upgrades (F5, F12) and runtime driver logic."""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE_DIR = HERE.parent / 'core'
for d in (HERE, CORE_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import apply_plan  # noqa: E402
import dedup  # noqa: E402
import dedup_plan  # noqa: E402
import recover_rtti_vtables  # noqa: E402
import seed_plan  # noqa: E402
import struct_repair_plan as sr  # noqa: E402
import vr_rebase_plan as rb  # noqa: E402
import vtable_roles_plan as vr  # noqa: E402


# ------------------------------------------------------------------ F5: dedup aliases
def test_plan_alias_merge_enforces_same_size():
    assert dedup_plan.plan_alias_merge('MenuManager', 'UI', 464, 464) == (True, 'same-size')
    assert dedup_plan.plan_alias_merge('MenuManager', 'UI', 456, 464) == (False, 'size-conflict')
    assert dedup_plan.plan_alias_merge('MenuManager', 'UI', -1, 464) == (False, 'missing-size')


def test_dedup_load_aliases_and_merge_named_aliases_fake_dtm(monkeypatch):
    monkeypatch.setenv('CLVR_DEDUP_ALIASES', 'OldFoo=NewFoo, BadPair')
    aliases = dedup._load_aliases()
    assert aliases['MenuManager'] == 'UI'
    assert aliases['OldFoo'] == 'NewFoo'

    class _DT:
        def __init__(self, name, size):
            self._n, self._s = name, size
        def getName(self): return self._n
        def getLength(self): return self._s
        def getPathName(self): return '/types.h/' + self._n

    class _DTM:
        def __init__(self, dts):
            self.dts = dts
            self.replaced = []
        def findDataTypes(self, name, out):
            for d in self.dts:
                if d.getName() == name:
                    out.append(d)
        def replaceDataType(self, old, canon, _update):
            self.replaced.append((old.getName(), canon.getName()))

    class _CP:
        def getName(self): return 'SkyrimVR.exe'
        def startTransaction(self, _lbl): return 1
        def endTransaction(self, _tx, _c): return True

    dtm = _DTM([_DT('OldFoo', 32), _DT('NewFoo', 32), _DT('MenuManager', 456), _DT('UI', 464)])
    queued, done, errs = dedup.merge_named_aliases(_CP(), dtm, apply=True, mon=None, aliases=aliases)
    assert queued == 1 and done == 1 and errs == 0
    assert dtm.replaced == [('OldFoo', 'NewFoo')]


# ------------------------------------------------------------------ F12: apply_plan spot-fix & demangle
def test_select_write_targets_only_names_and_namespace_demangle():
    plan = [
        ('A', 'NEW', 'CREATE', 8, None, None),
        ('B', 'EXTENDS', 'REPLACE', 16, 8, '/types.h'),
        ('C', 'MATCH', 'REUSE', 8, 8, '/types.h'),
    ]
    assert apply_plan.select_write_targets(plan, only_names=['B']) == {'B'}
    assert apply_plan.select_write_targets(plan, only_names=['C']) == set()
    assert apply_plan.select_write_targets(plan, exclude_names=['B'], only_names=['A', 'B']) == {'A'}

    same, diff = apply_plan.split_merges_by_length(
        [('A_x_', 'A<x>'), ('B_y_', 'B<y>')],
        {'A_x_': 8, 'A<x>': 8, 'B_y_': 8, 'B<y>': 16})
    assert same == [('A_x_', 'A<x>')] and diff == [('B_y_', 'B<y>')]

    sibs = ['BSTArray_Actor_', 'BSTArray<Actor>', 'Plain']
    assert apply_plan.plan_namespace_demangle(sibs) == [('BSTArray_Actor_', 'BSTArray<Actor>')]
    # Ambiguous mangle dropped
    assert apply_plan.plan_namespace_demangle(['Foo_A_B_', 'Foo<A,B>', 'Foo<A B>']) == []


# ------------------------------------------------------------------ F12: dtor_deleting sigs
def test_needs_deleting_dtor_signature_checks_wrapper_and_types():
    need = seed_plan.needs_deleting_dtor_signature
    assert need('Foo', 'dtor_deleting', 'ANALYSIS', ['Foo *'], 'void', True)
    assert need('Foo', 'dtor_deleting', 'DEFAULT', ['Foo *', 'uint'], 'void', True)
    assert not need('Foo', 'dtor_deleting', 'ANALYSIS', ['Foo *64', 'uint'], 'Foo *64', True)
    assert not need('Foo', 'dtor_deleting', 'ANALYSIS', ['Foo *'], 'void', False)
    assert not need('Foo', 'dtor_deleting', 'IMPORTED', ['Foo *'], 'void', True)
    assert not need('Foo', 'dtor_deleting', 'ANALYSIS', ['Other *'], 'void', True)


# ------------------------------------------------------------------ F12: struct repair
def test_struct_repair_unscrambles_suffixed_flat_struct():
    comps = [
        {'offset': 0x00, 'length': 8, 'name': 'vftable_0', 'defined': True},
        {'offset': 0x08, 'length': 8, 'name': 'field_10', 'defined': True},
        {'offset': 0x10, 'length': 8, 'name': 'field_8', 'defined': True},
        {'offset': 0x18, 'length': 8, 'name': 'tail_18', 'defined': True},
    ]
    plan, notes, reason = sr.plan_unscramble('MyClass', 0x20, comps)
    assert reason == '' and plan is not None
    got = {p['name']: p['offset'] for p in plan}
    assert got == {'vftable_0': 0x0, 'field_8': 0x8, 'field_10': 0x10, 'tail_18': 0x18}
    assert sr.verify_plan(plan, got)
    assert sr.is_candidate_name('Actor::VFTable') is False
    assert sr.vtable_stores_consistent([0, 0x30], [0, 0x30]) == 'pass'
    assert sr.vtable_stores_consistent([0, 0x30], [0, 0x40]) == 'fail'


# ------------------------------------------------------------------ F12: VR rebase
def test_vr_rebase_plan_shifts_own_members_and_refuses_mismatches():
    assert rb.strip_offset_suffix('WorldTransform_7C') == 'WorldTransform'
    assert rb.strip_offset_suffix('_pad_10') == '_pad_10'

    vr_cls = {'alloc': 0x150, 'len': 0x150}
    se_cls = {'alloc': 0x130, 'len': 0x130,
              'comps': [(0x0, 0x110, '_base_part', 'char'),
                        (0x110, 0x10, 'myField_110', 'NiPoint3'),
                        (0x120, 0x10, 'tail_120', 'u64')]}
    vr_par = {'alloc': 0x130}
    se_par = {'alloc': 0x110}
    plan, reason = rb.plan_rebase(vr_cls, se_cls, vr_par, se_par, parent_len=0x130)
    assert reason == '' and plan['delta'] == 0x20 and plan['length'] == 0x150
    assert [(m['name'], m['offset']) for m in plan['members']] == [
        ('myField', 0x130), ('tail', 0x140)]

    # Equal parent sizes -> skip
    plan_eq, reason_eq = rb.plan_rebase(
        {'alloc': 0x130, 'len': 0x130}, se_cls, {'alloc': 0x110}, {'alloc': 0x110}, 0x110)
    assert plan_eq is None and 'no shift' in reason_eq


# ------------------------------------------------------------------ F12: vtable roles + RTTI cleanup
def test_vtable_roles_and_rtti_name_cleanup():
    assert recover_rtti_vtables.clean_demangled_name(
        "class_RE::BSTArray<class_RE::Actor*__ptr64>_`RTTI_Type_Descriptor'") == 'RE::BSTArray<RE::Actor*>'
    assert vr.pick_class_name('.?AVBSTriShape@@', ['BSTriShape', 'RE::BSTriShape']) == 'BSTriShape'

    wrapper_insns = [
        ('TEST DL,0x1', [], []),
        ('CALL 0x140001000', [], ['~Foo']),
        ('MOV EDX,0x48', [], []),
        ('CALL 0x140002000', [], ['FreeMemory']),
    ]
    assert vr.is_deleting_wrapper(wrapper_insns, 48)
    assert vr.free_size([i[0] for i in wrapper_insns]) == 0x48

    ctor_insns = [
        ('MOV RDI,RCX', [], []),
        ('LEA RAX,[0x141000000]', [0x141000000], []),
        ('MOV qword ptr [RDI],RAX', [], []),
    ]
    assert vr.strict_ctor(ctor_insns, 0x141000000)

    stale = vr.stale_vtable_labels(
        {0x2000: ['VTABLE_Actor'], 0x3000: ['VTABLE_Actor']},
        real_addrs={0x2000})
    assert stale == [(0x3000, 'VTABLE_Actor')]
