"""Python port of RecoverRttiVtablesScript for in-Ghidra execution.

Scans x64 RTTI Complete Object Locators by their ``pSelf`` self-reference, maps
vtable addresses per class, labels ``VTABLE_<Class>`` with ``SourceType.ANALYSIS``,
and optionally prunes stale ``VTABLE_`` duplicates (``RTTI_APPLY=go RTTI_PRUNE=go``).
Dry-run by default; ``RTTI_APPLY=go`` writes inside a guarded transaction.
"""
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vtable_roles_plan as vr_plan  # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'core'))
from gzf_backup import guarded_transaction  # noqa: E402
from pyghidra_result import completion_line, script_program  # noqa: E402

APPLY = os.environ.get('RTTI_APPLY', 'dry').lower() == 'go'

_RTTI_SUFFIX = re.compile(r"_`RTTI_Type_Descriptor'$")
_QUALIFIER = re.compile(r"(^|[<,(])(class|struct|enum|union)_")
_PTR_NOISE = re.compile(r"_*__ptr(32|64)")
_PRE_BRACKET = re.compile(r"_+(?=[>,])")


def _cache_blocks(cp, monitor):
    """Read initialized blocks into Python bytes via a real JPype ``byte[]``."""
    import jpype
    blocks = []
    for b in cp.getMemory().getBlocks():
        monitor.checkCancelled()
        if not b.isInitialized() or b.getSize() <= 0x800 or b.getSize() >= 0x4000000:
            continue
        sz = int(b.getSize())
        jarr = jpype.JArray(jpype.JByte)(sz)
        b.getBytes(b.getStart(), jarr)
        blocks.append([b.getStart().getOffset(), bytes(jarr), b.isExecute(), b.getName()])
    return blocks


def _block_of(blocks, a):
    for blk in blocks:
        if blk[0] <= a < blk[0] + len(blk[1]):
            return blk
    return None


def _cstring(blocks, a):
    blk = _block_of(blocks, a)
    if blk is None:
        return None
    d = blk[1]
    off = a - blk[0]
    if off < 0:
        return None
    end = off
    limit = min(len(d), off + 400)
    while end < limit and d[end] != 0:
        end += 1
    if end >= len(d) or d[end] != 0:
        return None
    try:
        return d[off:end].decode('ascii')
    except Exception:
        return None


def _collect_cols(blocks, image_base, monitor):
    col_meta, col_name = {}, {}
    unpack = struct.unpack_from
    for blk in blocks:
        monitor.checkCancelled()
        if blk[2]:
            continue
        start, d = blk[0], blk[1]
        limit = len(d) - 0x18
        o = 0
        while o <= limit:
            sig = unpack('<I', d, o)[0]
            if sig <= 1:
                selfref = image_base + unpack('<I', d, o + 0x14)[0]
                if selfref == start + o:
                    td_addr = image_base + unpack('<I', d, o + 0x0C)[0]
                    tn = _cstring(blocks, td_addr + 0x10)
                    if tn is not None and tn.startswith('.?A'):
                        col = start + o
                        sub_off = unpack('<I', d, o + 4)[0]
                        col_meta[col] = (sub_off, td_addr)
                        col_name[col] = tn
            o += 4
    return col_meta, col_name


def _map_vtables(blocks, col_meta, col_name, monitor):
    by_class = {}
    unpack = struct.unpack_from
    for blk in blocks:
        monitor.checkCancelled()
        if blk[2]:
            continue
        start, d = blk[0], blk[1]
        limit = len(d) - 8
        o = 0
        while o <= limit:
            col = unpack('<Q', d, o)[0]
            m = col_meta.get(col)
            if m is not None:
                sub_off, td_addr = m
                by_class.setdefault(td_addr, []).append((start + o + 8, sub_off, col_name.get(col)))
            o += 8
    return by_class


def clean_demangled_name(cpp):
    if not cpp:
        return cpp
    cpp = _RTTI_SUFFIX.sub('', cpp)
    cpp = _QUALIFIER.sub(r'\1', cpp)
    cpp = _PTR_NOISE.sub('', cpp)
    cpp = cpp.replace(' ', '')
    cpp = _PRE_BRACKET.sub('', cpp)
    return cpp


def _readable_name(demangler, type_name):
    if type_name is None or len(type_name) < 4:
        return None
    wrapped = "??_R0" + type_name[1:] + "@8"
    try:
        d = demangler.demangle(wrapped)
        if d is None:
            return None
        cpp = d.getName()
    except Exception:
        return None
    return clean_demangled_name(cpp) if cpp else None


def _existing_vtable_symbol(symtab, addr, label):
    any_sym = None
    for s in symtab.getSymbols(addr):
        n = s.getName()
        if n.startswith('VTABLE_'):
            if n == label:
                return s
            any_sym = s
    return any_sym


def _to_addr(cp, a):
    try:
        return cp.getAddressFactory().getDefaultAddressSpace().getAddress(a)
    except Exception:
        return None


def _slot0_is_function(cp, blocks, addr):
    blk = _block_of(blocks, addr)
    if blk is None:
        return False
    q = struct.unpack_from('<Q', blk[1], addr - blk[0])[0]
    if not 0 < q < (1 << 47):
        return False
    a = _to_addr(cp, q)
    return a is not None and cp.getFunctionManager().getFunctionAt(a) is not None


def _prune_stale_labels(cp, symtab, by_class, blocks):
    real = {vaddr for group in by_class.values() for (vaddr, _sub_off, _name) in group}
    labels = {}
    for s in symtab.getSymbolIterator('VTABLE_*', True):
        labels.setdefault(s.getAddress().getOffset(), []).append(s.getName())
    candidates = vr_plan.stale_vtable_labels(labels, real)
    stale = [(off, name) for off, name in candidates if not _slot0_is_function(cp, blocks, off)]
    print("Stale VTABLE_ candidates: {}; {} kept as vtable-shaped.".format(
        len(candidates), len(candidates) - len(stale)))
    deleted = 0
    if os.environ.get('RTTI_PRUNE', 'dry').lower() == 'go' and APPLY:
        from ghidra.program.model.symbol import SourceType
        for off, name in stale:
            for s in symtab.getSymbols(_to_addr(cp, off)):
                if s.getName() == name and s.getSource() != SourceType.USER_DEFINED and s.delete():
                    deleted += 1
    print("Stale VTABLE_ duplicates: {} found, {} deleted.".format(len(stale), deleted))


def run(current_program, monitor):
    from ghidra.app.util.demangler.microsoft import MicrosoftDemangler
    from ghidra.program.model.symbol import SourceType

    cp = current_program
    lang_id = cp.getLanguageID().getIdAsString().lower()
    if 'x86' not in lang_id or cp.getDefaultPointerSize() != 8:
        print("This script targets x64 Windows PE binaries only.")
        return

    image_base = cp.getImageBase().getOffset()
    blocks = _cache_blocks(cp, monitor)
    col_meta, col_name = _collect_cols(blocks, image_base, monitor)
    by_class = _map_vtables(blocks, col_meta, col_name, monitor)
    total = sum(len(v) for v in by_class.values())
    print("Vtables mapped from COLs: {} across {} classes".format(total, len(by_class)))

    demangler = MicrosoftDemangler()
    symtab = cp.getSymbolTable()

    renamed = created = unchanged = undemangled = 0
    with guarded_transaction(cp, 'recover_rtti_vtables', apply=APPLY, monitor=monitor):
        for _td_addr, group in by_class.items():
            monitor.checkCancelled()
            group.sort(key=lambda v: v[1])
            readable = _readable_name(demangler, group[0][2])
            if readable is None:
                undemangled += len(group)
                continue
            for i, (vaddr, _sub_off, _type_name) in enumerate(group):
                label = "VTABLE_" + readable + ("" if i == 0 else "_%d" % (i + 1))
                a = _to_addr(cp, vaddr)
                if a is None:
                    continue
                existing = _existing_vtable_symbol(symtab, a, label)
                if existing is not None and existing.getName() == label:
                    unchanged += 1
                elif existing is not None:
                    if existing.getSource() == SourceType.USER_DEFINED:
                        unchanged += 1
                        continue
                    if APPLY:
                        try:
                            existing.setName(label, SourceType.ANALYSIS)
                            renamed += 1
                        except Exception:
                            pass
                    else:
                        renamed += 1
                else:
                    if APPLY:
                        try:
                            symtab.createLabel(a, label, SourceType.ANALYSIS)
                            created += 1
                        except Exception:
                            pass
                    else:
                        created += 1
        _prune_stale_labels(cp, symtab, by_class, blocks)

    print("VTABLE labels ({}): {} renamed, {} created, {} already correct, "
          "{} undemanglable.".format(
              'APPLIED' if APPLY else 'DRY-RUN', renamed, created, unchanged, undemangled))
    print(completion_line('clvr_recover_rtti_vtables'))


if script_program(globals()) is not None:
    run(currentProgram, monitor)  # noqa: F821
