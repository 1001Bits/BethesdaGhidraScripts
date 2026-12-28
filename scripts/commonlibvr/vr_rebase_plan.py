"""Pure (Ghidra-free) planner for rebuilding a VR flat struct on its RTTI parent.

Moves SE own members by the VR parent's size delta and places the VR parent at
offset 0 as ``_base``, refusing any size/delta disagreement or straddling field.
"""
import re

_HEX_SUFFIX = re.compile(r'^(.*)_([0-9A-Fa-f]{1,4})$')


def strip_offset_suffix(name):
    """Strip a stale SE hex offset suffix (``WorldTransform_7C`` -> ``WorldTransform``)."""
    if not name or name.startswith('_pad'):
        return name
    m = _HEX_SUFFIX.match(name)
    return m.group(1) if m else name


def _hx(v):
    return hex(v) if isinstance(v, int) else str(v)


def plan_rebase(vr, se, vr_parent, se_parent, parent_len):
    """Plan one VR struct rebase.  Returns ``(plan, reason)``."""
    if not vr or not se or not se.get('comps'):
        return None, 'missing info'
    cv, cs = vr.get('alloc'), se.get('alloc')
    pv, ps = (vr_parent or {}).get('alloc'), (se_parent or {}).get('alloc')
    if not parent_len or not pv or not ps or not cv or not cs:
        return None, 'size unresolved (parent len %s, alloc vr/se %s/%s, parent alloc vr/se %s/%s)' % (
            _hx(parent_len), _hx(cv), _hx(cs), _hx(pv), _hx(ps))
    if parent_len != pv:
        return None, 'VR parent Ghidra len %s != alloc %s' % (_hx(parent_len), _hx(pv))
    if vr.get('len') != cv:
        return None, 'VR Ghidra len %s != alloc %s' % (_hx(vr.get('len')), _hx(cv))
    if cv - cs != pv - ps:
        return None, 'delta mismatch (class %s, parent %s)' % (_hx(cv - cs), _hx(pv - ps))
    delta = pv - ps
    if delta == 0:
        return None, 'no shift (parent sizes equal): the flat layout is already right'
    comps = [c for c in se['comps'] if not (c[2] or '').startswith('_pad')]
    if any(off < ps < off + ln for off, ln, _n, _t in comps):
        return None, 'member straddles parent end'
    members = []
    for off, ln, name, tname in comps:
        if off < ps or off + ln > cs:
            continue
        members.append({'offset': off + delta, 'length': ln,
                        'name': strip_offset_suffix(name),
                        'type': tname, 'se_offset': off})
    members.sort(key=lambda m: m['offset'])
    for a, b in zip(members, members[1:]):
        if b['offset'] < a['offset'] + a['length']:
            return None, 'own members overlap after shift: %s / %s' % (a['name'], b['name'])
    return {'length': cv, 'parent_len': pv, 'delta': delta, 'members': members}, ''
