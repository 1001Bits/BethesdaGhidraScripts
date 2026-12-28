"""Pure (Ghidra-free) planner for repairing scrambled flat structs.

Defect: an auto-imported, flat (no ``_base``) struct whose members are listed
at the wrong offsets while every machine-named member ends in its true hex
offset (``WorldTransform_7C``, ``vftable_TESFullName_30``, ``_pad_108``).
Sorting by that suffix tiles the struct atomically via ``replaceWith``.
"""
import re
from collections import Counter

AUTO_SUFFIX = re.compile(r'_([0-9A-Fa-f]{1,4})$')
_VTABLE_NAME = re.compile(r'(_vtbl(_\d+)?(\.conflict\d*)?$|__VFTable|::VFTable$)')
MIN_COVERAGE = 0.6


def is_candidate_name(name):
    """False for vtable structs, ``.conflict`` duplicates and SDK/anonymous names."""
    if _VTABLE_NAME.search(name) or '.conflict' in name:
        return False
    return not name.startswith(('_', 'tag', 'anonymous'))


def _is_pad(name):
    return name.startswith('_pad')


def plan_unscramble(name, length, comps, packed=False, min_coverage=MIN_COVERAGE):
    """Plan the repair of one flat struct.

    Returns ``(plan, notes, reason)`` where *plan* is a sorted list of
    ``{'offset', 'length', 'name', 'src'}`` dicts, or ``None`` when skipped or
    refused.
    """
    if packed or not is_candidate_name(name):
        return None, [], ''
    real = [(i, c) for i, c in enumerate(comps) if c['defined']]
    if len(real) < 4:
        return None, [], ''
    members = []
    suffixed = 0
    for i, c in real:
        n = c['name'] or ''
        if n.startswith('_base'):
            return None, [], ''
        m = AUTO_SUFFIX.search(n)
        if m:
            members.append([int(m.group(1), 16), i, 'pad' if _is_pad(n) else 'sfx', c['length'], n])
            suffixed += 1
        else:
            members.append([c['offset'], i, 'manual', c['length'], n])
    if suffixed < 4:
        return None, [], ''
    if not any(k != 'manual' and off != comps[i]['offset'] for off, i, k, _l, _n in members):
        return None, [], ''

    notes = []
    kept = []
    for m in members:
        if m[3] <= 0:
            notes.append('omitted %s (zero-length type) at 0x%X' % (m[4], m[0]))
        else:
            kept.append(m)
    manual = [m for m in kept if m[2] == 'manual']
    for mo, _mi, _mk, ml, mn in manual:
        for m in list(kept):
            if m[2] == 'sfx' and m[0] == mo and m[3] == ml:
                kept.remove(m)
                notes.append('dropped scrambled twin %s (kept hand-added %s) at 0x%X' % (m[4], mn, mo))
    for mo, _mi, _mk, ml, mn in [m for m in kept if m[2] == 'manual']:
        for m in list(kept):
            if m[2] == 'sfx' and mo <= m[0] and m[0] + m[3] <= mo + ml:
                kept.remove(m)
                notes.append('dropped scrambled %s (inside hand-added %s) at 0x%X' % (m[4], mn, m[0]))

    def overlaps(a, b):
        return a[0] < b[0] + b[3] and b[0] < a[0] + a[3]

    solid = [m for m in kept if m[2] != 'pad']
    counts = Counter(m[4] for m in solid if m[2] == 'manual')
    for nm, n in counts.items():
        if n < 2:
            continue
        inst = [m for m in solid if m[2] == 'manual' and m[4] == nm]
        clean = [m for m in inst if not any(o is not m and overlaps(m, o) for o in solid)]
        if clean:
            for m in inst:
                if m not in clean:
                    kept.remove(m)
                    solid.remove(m)
                    notes.append('dropped stale duplicate %s at 0x%X' % (nm, m[0]))
    solid.sort(key=lambda m: m[0])
    for a, b in zip(solid, solid[1:]):
        if b[0] < a[0] + a[3]:
            return None, notes, 'overlap: %s [0x%X+%d] vs %s [0x%X+%d]' % (a[4], a[0], a[3], b[4], b[0], b[3])
    plan = [{'offset': m[0], 'length': m[3], 'name': m[4], 'src': m[1]} for m in solid]
    for m in [x for x in kept if x[2] == 'pad']:
        free = [(m[0], m[0] + m[3])]
        for o in solid:
            a0, a1 = o[0], o[0] + o[3]
            nxt = []
            for f0, f1 in free:
                if a1 <= f0 or a0 >= f1:
                    nxt.append((f0, f1))
                else:
                    if f0 < a0:
                        nxt.append((f0, a0))
                    if a1 < f1:
                        nxt.append((a1, f1))
            free = nxt
        for f0, f1 in free:
            plan.append({'offset': f0, 'length': f1 - f0, 'name': '_pad_%X' % f0, 'src': None})
    plan.sort(key=lambda p: p['offset'])
    pos = covered = 0
    for p in plan:
        if p['offset'] < pos or p['offset'] + p['length'] > length:
            return None, notes, 'member past end or overlap after trimming: %s @0x%X+%d' % (p['name'], p['offset'], p['length'])
        pos = p['offset'] + p['length']
        covered += p['length']
    if covered < min_coverage * length:
        return None, notes, 'low coverage %.2f' % (covered / float(length))
    return plan, notes, ''


def verify_plan(plan, got):
    """After the swap: every planned member sits at its planned offset."""
    return all(got.get(p['name']) == p['offset'] for p in plan)


def vtable_stores_consistent(vftable_member_offsets, stored_offsets):
    """Check constructor vtable-pointer stores against ``vftable_*`` offsets."""
    exp = set(vftable_member_offsets)
    got = set(stored_offsets)
    if not got or not (exp - {0}):
        return 'n/a'
    if got - exp - {0}:
        return 'fail'
    return 'pass' if (got & exp) - {0} else 'n/a'
