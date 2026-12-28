"""Name the functions around each class's RTTI vtable from the binary alone (phase ``roles``).

Only auto-generated placeholder names (never ``USER_DEFINED``) are replaced.
Dry-run by default; set ``CLVR_ROLES=go`` to apply.
"""
import csv
import importlib.util as _ilu
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from clvr_config import IMPORT_PATH, SCRIPT_DIR  # noqa: E402
import vtable_roles_plan as vr  # noqa: E402
from rtti_facts import Facts, base_names, rr, u64  # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(SCRIPT_DIR), 'core'))
from gzf_backup import guarded_transaction  # noqa: E402
from pyghidra_result import completion_line, script_program  # noqa: E402

_gspec = _ilu.spec_from_file_location('clvr_ghidra_util', os.path.join(SCRIPT_DIR, 'clvr_ghidra_util.py'))
gu = _ilu.module_from_spec(_gspec)
_gspec.loader.exec_module(gu)

APPLY = os.environ.get('CLVR_ROLES', 'dry').lower() == 'go'
ROLES_CSV = os.environ.get('CLVR_ROLES_CSV', IMPORT_PATH + '.roles.csv')


def _target_name(f, cls, role, global_ns):
    flat = vr.flat_name(cls, role)
    parent = f.getParentNamespace()
    if parent is not global_ns and parent.getName() == cls:
        return flat.split('::', 1)[1]
    return flat


def run(cp, monitor):
    from ghidra.program.model.symbol import SourceType

    image_base = cp.getImageBase().getOffset()
    blocks = rr._cache_blocks(cp, monitor)
    col_meta, col_name = rr._collect_cols(blocks, image_base, monitor)
    by_class = rr._map_vtables(blocks, col_meta, col_name, monitor)
    primaries = [(vaddr, raw) for grp in by_class.values()
                 for (vaddr, sub_off, raw) in grp if sub_off == 0]
    print('RTTI primary vtables:', len(primaries))

    st = cp.getSymbolTable()
    rm = cp.getReferenceManager()
    af = cp.getAddressFactory().getDefaultAddressSpace()
    facts = Facts(cp)

    def addr(v):
        return af.getAddress(v)

    slot0 = {vaddr: u64(blocks, vaddr) for vaddr, _raw in primaries}
    slot23 = {vaddr: u64(blocks, vaddr + 8 * 23) for vaddr, _raw in primaries}
    slot0_owners = Counter(slot0.values())
    slot23_owners = Counter(slot23.values())

    plans = []
    skipped = Counter()
    wrappers_of_callee = Counter()
    per_class = []
    for vaddr, raw in primaries:
        monitor.checkCancelled()
        labels = [s.getName()[len('VTABLE_'):] for s in st.getSymbols(addr(vaddr))
                  if s.getName().startswith('VTABLE_')]
        names = [n[:-2] if n.endswith('_0') else n for n in labels]
        cls = vr.pick_class_name(raw, names)
        if cls is None:
            skipped['no usable class label'] += 1
            continue
        wf = cp.getFunctionManager().getFunctionAt(addr(slot0[vaddr])) if slot0[vaddr] else None
        if wf is None or slot0_owners[slot0[vaddr]] > 1:
            skipped['slot 0 missing or shared'] += 1
            continue
        w = facts.of(wf)
        if not vr.is_deleting_wrapper(w['insns'], w['bytes']):
            skipped['slot 0 is not a deleting wrapper'] += 1
            continue
        size = vr.free_size([i[0] for i in w['insns']])
        first_callee = None
        for ins in cp.getListing().getInstructions(wf.getBody(), True):
            if str(ins).startswith('CALL') and ins.getFlows():
                first_callee = cp.getFunctionManager().getFunctionAt(ins.getFlows()[0])
                break
        if first_callee is not None:
            wrappers_of_callee[first_callee.getEntryPoint().getOffset()] += 1
        refs = {}
        for r in rm.getReferencesTo(addr(vaddr)):
            ins = cp.getListing().getInstructionAt(r.getFromAddress())
            if ins is None or not str(ins).startswith('LEA'):
                continue
            f = cp.getFunctionManager().getFunctionContaining(r.getFromAddress())
            if f is not None:
                fa = facts.of(f)
                refs[fa['entry']] = fa
        s23 = slot23[vaddr]
        roles, stats = vr.plan_class_roles(
            vaddr, refs, w['entry'], s23, slot23_owners[s23] if s23 else 0,
            w['callees'], size,
            vr.is_niobject(base_names(blocks, image_base, vaddr)),
            {x for x in slot0.values() if x})
        for k, v in stats.items():
            skipped[k] += v
        per_class.append((cls, vaddr, w, first_callee, roles, refs))

    for cls, vaddr, w, first_callee, roles, refs in per_class:
        if vr.is_placeholder_name(w['name']) or w['name'] == 'dtor_deleting':
            plans.append((w['entry'], cls, 'dtor_deleting', w['name']))
        if (first_callee is not None
                and wrappers_of_callee[first_callee.getEntryPoint().getOffset()] == 1
                and vr.is_placeholder_name(first_callee.getName())):
            fa = facts.of(first_callee)
            if vr.real_destructor(fa['insns'], vaddr):
                plans.append((fa['entry'], cls, 'dtor', first_callee.getName()))
        for entry, role in roles.items():
            old = refs[entry]['name']
            if vr.is_placeholder_name(old):
                plans.append((entry, cls, role, old))
            else:
                skipped['established name kept'] += 1

    seen = Counter(p[0] for p in plans)
    plans = [p for p in plans if seen[p[0]] == 1]
    todo = [p for p in plans if vr.flat_name(p[1], p[2]) != p[3]]
    print('classes planned: %d; function names to set: %d; skipped: %s' % (
        len(per_class), len(todo), dict(skipped)))
    print('by role:', dict(Counter(p[2] for p in todo)))
    with open(ROLES_CSV, 'w', encoding='utf-8', newline='') as fh:
        wtr = csv.writer(fh)
        wtr.writerow(['entry', 'class', 'role', 'old_name'])
        for entry, cls, role, old in todo:
            wtr.writerow(['%x' % entry, cls, role, old])
    for entry, cls, role, old in todo[:8]:
        print('   %x %s -> %s' % (entry, old, vr.flat_name(cls, role)))
    if not APPLY:
        print('DRY-RUN (CLVR_ROLES=go to write); record: %s' % ROLES_CSV)
        print(completion_line('clvr_vtable_roles'))
        return
    done = errs = 0
    with guarded_transaction(cp, 'CommonLibVR vtable roles', apply=True, monitor=monitor):
        fm = cp.getFunctionManager()
        global_ns = cp.getGlobalNamespace()
        for entry, cls, role, _old in todo:
            f = fm.getFunctionAt(addr(entry))
            if f is None or f.getSymbol().getSource() == SourceType.USER_DEFINED:
                continue
            try:
                gu.set_name_verified(f, _target_name(f, cls, role, global_ns), SourceType.ANALYSIS)
                done += 1
            except Exception:
                errs += 1
    print('APPLIED: %d names set, %d errors. Next: CLVR_PHASE=classes, then thiscall.' % (done, errs))
    print(completion_line('clvr_vtable_roles'))


if script_program(globals()) is not None:
    run(currentProgram, monitor)  # noqa: F821
