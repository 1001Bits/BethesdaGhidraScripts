"""Pure (Ghidra-free) planner for naming functions around each class's RTTI vtable.

Binary-only role classification: ``dtor_deleting`` (slot 0), ``~Class``
(real destructor), ``CreateClone`` (NiObject slot 23), ``Create`` (alloc +
vtable store), and ``ctor`` (single non-allocating vtable store into ``this``).
"""
import re

FREE_NAMES = frozenset(('NiMemFree', 'FreeMemory'))
WRAPPER_PLAIN_MAX = 80
WRAPPER_INLINE_MAX = 700
CTOR_SCAN = 40
CTOR_MAX_BYTES = 400
PLACEHOLDER_RE = re.compile(
    r'^(sub_|FUN_|thunk_FUN_|Func\d*(_[0-9A-Fa-f]+)?$|dtor(_[0-9A-Fa-f]+)?$|Ctor$|ctor$|'
    r'CreateClone_[0-9A-Fa-f]+$|Create_[0-9A-Fa-f]+$|~NiRefObject$|\?\?_G|.*scalar_deleting|.*__dtor$|'
    r'.*_ctor$|.*Delete_[0-9A-Fa-f]+$)')

_NORM_RE = re.compile(r'[^A-Za-z0-9]')
_ODD_CLASS_RE = re.compile(r'::|<|>| |,|\*')


def norm(s):
    return _NORM_RE.sub('', s)


def is_placeholder_name(name):
    return bool(name) and bool(PLACEHOLDER_RE.search(name))


def rtti_key(raw):
    n = raw or ''
    for pre in ('.?AV', '.?AU'):
        if n.startswith(pre):
            n = n[len(pre):]
    if n.startswith('?$'):
        return norm(n[2:].split('@')[0]), True
    parts = [p for p in n.split('@') if p]
    return norm(''.join(reversed(parts))), False


def rtti_matches(raw, cls):
    key, is_template = rtti_key(raw)
    c = norm(cls)
    return c.startswith(key) if is_template else c == key


def pick_class_name(raw, names):
    good = [n for n in names if rtti_matches(raw, n)]
    clean = [n for n in good if not _ODD_CLASS_RE.search(n)]
    return clean[0] if clean else None


def is_niobject(base_names):
    return any(b.startswith('.?AVNiObject@@') for b in base_names)


def _mnemonic(text):
    return text.split(' ', 1)[0]


def free_size(insn_texts):
    size = None
    for t in insn_texts:
        if t.startswith('MOV EDX,0x'):
            size = int(t.split('0x')[1], 16)
    return size


def is_deleting_wrapper(insns, size_bytes):
    if size_bytes > WRAPPER_INLINE_MAX:
        return False
    texts = [i[0] for i in insns]
    if not any(t.startswith('TEST ') and t.endswith(',0x1') for t in texts):
        return False
    if free_size(texts) is None:
        return False
    if size_bytes <= WRAPPER_PLAIN_MAX:
        return sum(1 for t in texts if _mnemonic(t) == 'CALL') >= 2
    return any(f in FREE_NAMES for i in insns for f in i[2])


def _calls_forbidden(insns):
    for _t, _r, flows in insns:
        for name in flows:
            if name and (name.startswith('~') or 'dtor' in name or 'atexit' in name.lower()
                         or name in FREE_NAMES):
                return True
    return False


def strict_ctor(insns, vtable_addr):
    if _calls_forbidden(insns):
        return False
    regs = {'RCX', 'ECX'}
    scan = insns[:CTOR_SCAN]
    for k, (text, refs, _flows) in enumerate(scan):
        m = re.match(r'MOV (R[A-Z0-9]+),RCX$', text)
        if m:
            regs.add(m.group(1))
        if text.startswith('LEA') and vtable_addr in refs:
            dest = text.split()[1].split(',')[0]
            for nxt_text, _r, _f in insns[k + 1:k + 7]:
                m2 = re.match(
                    r'MOV qword ptr \[(R[A-Z0-9]+)(?: \+ 0x[0-9a-fA-F]+)?\],'
                    + re.escape(dest) + '$', nxt_text)
                if m2 and m2.group(1) in regs:
                    return True
            return False
    return False


def allocates(insns, size):
    pat = re.compile(r'MOV E[DC]X,0x%X$' % size)
    return any(pat.match(i[0]) for i in insns)


def plan_class_roles(vtable_addr, vtable_refs, wrapper, slot23, slot23_owners,
                     wrapper_callees, size, niobject, slot0_functions):
    stats = {'several allocating': 0, 'several ctors': 0, 'looks like wrapper': 0, 'not a ctor': 0}
    cand = {}
    for entry, f in vtable_refs.items():
        if entry == wrapper or entry in wrapper_callees or entry in slot0_functions:
            continue
        if f['name'].startswith('~') or f['name'] == 'dtor_deleting':
            continue
        if any(t.startswith('TEST ') and t.endswith(',0x1') for t, _r, _f in f['insns']):
            stats['looks like wrapper'] += 1
            continue
        cand[entry] = f
    roles = {}
    clone = slot23 if (niobject and slot23 in cand and slot23_owners == 1) else None
    if clone is not None:
        roles[clone] = 'CreateClone'
    alloc, ctor = [], []
    for entry, f in cand.items():
        if entry == clone or f['bytes'] > CTOR_MAX_BYTES:
            continue
        if allocates(f['insns'], size):
            alloc.append(entry)
        elif strict_ctor(f['insns'], vtable_addr):
            ctor.append(entry)
        else:
            stats['not a ctor'] += 1
    if len(alloc) == 1:
        roles[alloc[0]] = 'Create'
    elif len(alloc) > 1:
        stats['several allocating'] += 1
    if len(ctor) == 1:
        roles[ctor[0]] = 'ctor'
    elif len(ctor) > 1:
        stats['several ctors'] += 1
    return roles, stats


def real_destructor(wrapper_first_callee_insns, vtable_addr):
    for text, refs, _f in wrapper_first_callee_insns[:12]:
        if text.startswith('LEA') and vtable_addr in refs:
            return True
    return False


def flat_name(cls, role):
    return '%s::%s' % (cls, ('~' + cls) if role == 'dtor' else role)


def label_class(label):
    if not label.startswith('VTABLE_'):
        return None
    c = label[len('VTABLE_'):]
    return c[:-2] if c.endswith('_0') else c


def stale_vtable_labels(labels, real_addrs):
    real_classes = set()
    for addr, names in labels.items():
        if addr in real_addrs:
            for n in names:
                c = label_class(n)
                if c:
                    real_classes.add(norm(c))
    out = []
    for addr, names in labels.items():
        if addr in real_addrs:
            continue
        for n in names:
            c = label_class(n)
            if c and norm(c) in real_classes:
                out.append((addr, n))
    return out
