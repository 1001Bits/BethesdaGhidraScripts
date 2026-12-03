"""Evidence-backed record sizes for the Starfield 1.16.236 importer.

CommonLibSF declares many classes without their members: event payloads
(``struct CharGen_BrowChange`` holds only a static ``GetEventSource``, one
byte), interfaces whose header stops at the virtual destructor (eight bytes),
forward declarations (no layout at all).  The decompiler then sees a 1- or
8-byte object where the game uses 0x10..0x500 bytes, so every array stride
and every member access past the header's end is wrong.

The game states those sizes itself.  ``core/layout_binary_check.py`` reads
``sizeof(Class)`` from the scalar deleting destructor (``operator
delete(this, size)``) and from ``MemoryManager::Allocate`` sites whose object
then receives the class's vtable.  This pass runs that checker at generation
time on the staged executable and, for that executable only:

* gives every STUB record (no members of its own, header size below 0x10)
  whose size the game PROVES its game size: the vtable pointer RTTI proves at
  offset 0 (records the header declares without one) and an opaque
  ``unkXX`` byte tail after the existing fields and bases;
* carries each size change to the records holding the resized one: a record
  embedding it by value moves its later members (only when that record's own
  proven game size is the new size), a derived record grows with it only
  when nothing of its own follows the base subobject, and
* fails closed per record: it stays as declared when a dependent's shape is
  not as expected (a union, a member straddling the subobject's end, a
  secondary vtable or derived members after it) or when a changed record
  would contradict its own binary evidence (``BSPauseRequester``: the header
  already gives its game bytes to ``BGSSaveLoadManager::pad010``).

Proven means a deleting destructor that every allocation agrees with, or at
least ``MIN_ALLOCATION_SITES`` allocation sites that agree.  A record with
members of its own whose size the game refutes gets the same tail only when it
is in ``VERIFIED_TAILS``: its constructor was checked to store the header's
last member at the header's offset and to use the bytes past it, so the
difference is a grown tail with no member moved.  Every other one is left
alone (the difference may sit anywhere inside it) and only listed.

The pass runs only for the validated builds of ``sf_runtimes`` (1.16.244,
the default, and 1.16.236), each with the sizes ITS executable proves: the
checker reads the target's own deleting destructors and allocations (the
allocator resolved in its own version library).  The constructor RVAs in the
``VERIFIED_TAILS`` comments are 1.16.236's; a tail applies to a build only
when that build's own evidence proves the same game size.  Any other
executable skips the pass.  It runs after ``build_vtable_structs`` and before
vtable pointer injection and flattening, on the records' own fields.
"""

from __future__ import annotations

import copy
import csv
import os
import re
import sys
from collections import namedtuple
from typing import Callable, Dict, Iterable, List, Optional, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_CORE_DIR = os.path.join(os.path.dirname(_HERE), 'core')
for _path in (_CORE_DIR, _HERE):
    if _path not in sys.path:
        sys.path.append(_path)

import sf_runtimes  # noqa: E402

# The default target build (exes/starfield/244/Starfield.exe) and every build
# the pass is validated on, by executable SHA-256.
_DEFAULT_RUNTIME = sf_runtimes.get(sf_runtimes.DEFAULT_KEY)
EVIDENCE_VERSION = _DEFAULT_RUNTIME.version
EVIDENCE_SHA256 = _DEFAULT_RUNTIME.sha256
VALIDATED = {runtime.sha256: runtime for runtime in sf_runtimes.RUNTIMES}
# ``layout_binary_check`` runtime key of the default CommonLibSF importer.
CHECKER_VERSION = 'sf'

STUB_SIZE_LIMIT = 0x10
MIN_ALLOCATION_SITES = 2
# Placeholder size the checker compares against: larger than any object size
# it accepts as evidence, so its ``judge`` reports the size the game uses for
# every class with consistent evidence (as a MISMATCH with ``binary_size``)
# instead of a comparison with the header.
_PROBE_SIZE = 1 << 40
_POINTER = 8
_MAX_DEPTH = 16

_ARR_RE = re.compile(r'^arr:(.+):(\d+)$')
_BF_RE = re.compile(r'^bf:(\d+):(\d+)$')

VERIFIED = 'VERIFIED'
MISMATCH = 'MISMATCH'
UNVERIFIED = 'UNVERIFIED'

GameSize = namedtuple('GameSize', 'size exact kinds count rva')

# ``anchor``: ('field', own member, offset) or ('base', base class, offset),
# the header's last member, stored at that offset by the 1.16.236
# constructor.  No record here has a derived record in the headers.
TailFix = namedtuple('TailFix', 'name header_size game_size anchor')

# Ctor/dtor RVAs in 1.16.236; "x -> a..b" = stores at the anchor and in the
# grown tail.  Game sizes are the deleting destructors' (layout check).
VERIFIED_TAILS: Tuple[TailFix, ...] = (
    # dtor 0xBD3EE0 resets impactMap (0xBD3F55) and a qword at 0x68.
    TailFix('RE::BGSImpactDataSet', 0x68, 0x70, ('field', 'impactMap', 0x40)),
    # ctor 0x443B90: fullName (0x443BCC) -> 0x10..0x48.
    TailFix('RE::BGSMod::Template::Item', 0x10, 0x58, ('field', 'fullName', 0x8)),
    # ctors 0xCB23E0/0xCB25E0: IKeywordFormBase vtable (0xCB2424) -> 0x40..0xA0.
    TailFix('RE::BGSScene', 0x40, 0x118, ('base', 'RE::IKeywordFormBase', 0x38)),
    # ctors 0xEECD00/0xEECEC0: unk88 (0xEECDA4) -> 0x98..0x148.
    TailFix('RE::BGSStoryTeller', 0x98, 0x150, ('field', 'unk88', 0x88)),
    # ctor 0x22F8CF0: m_layerLock (0x22F8DB2) -> 0xB8..0xD8.
    TailFix('RE::BSInputEnableManager', 0xA8, 0xE0, ('field', 'm_layerLock', 0xA0)),
    # ctor 0x2558C90: singleton vtable (0x2558CDD) -> 0x10..0x34.
    TailFix('RE::BSScaleformManager', 0x10, 0x38,
            ('base', 'RE::BSTSingletonSDM<RE::BSScaleformManager>', 0)),
    # ctor 0x1ADFAB0: detectionLevel (0x1ADFB84) -> dwords 0x80/0x84; two
    # allocations of 0x88 agree.
    TailFix('RE::DetectionState', 0x80, 0x88, ('field', 'detectionLevel', 0x7C)),
    # ctor 0x1B26DC0: unk280 (0x1B26EA0) -> 0x128..0x13C.
    TailFix('RE::Hazard', 0x128, 0x140, ('field', 'unk280', 0x120)),
    # ctor 0x1792B90: speaker (0x1792BEA) -> 0x24..0x60.
    TailFix('RE::MenuTopicManager', 0x28, 0x108, ('field', 'speaker', 0x20)),
    # ctor 0x1AB9DD0: _refCount (0x1AB9DED) -> 0xB0..0xC0.
    TailFix('RE::MovementControllerNPC', 0xB0, 0xC8, ('field', '_refCount', 0xA8)),
    # ctor 0x318DA20: asMovieRoot (0x318DEB5) -> 0x28..0x2FD0.
    TailFix('RE::Scaleform::GFx::MovieImpl', 0x20, 0x3170, ('field', 'asMovieRoot', 0x18)),
    # ctors 0x573C80/0x5749E0: unk190 (0x573E16) -> 0x198..0x1E0.
    TailFix('RE::TES', 0x198, 0x1E8, ('field', 'unk190', 0x190)),
    # ctor 0xCC80A0: TESReactionForm vtable (0xCC813A) -> 0x50..0x80.
    TailFix('RE::TESFaction', 0x50, 0x160, ('base', 'RE::TESReactionForm', 0x48)),
    # ctor 0x9C6A90: singleton vtable (0x9C6AD8) -> 0x20..0x660.
    TailFix('RE::TESNPCData::ChargenDataModel', 0x20, 0xCF0,
            ('base', 'RE::BSTSingletonSDM<RE::TESNPCData::ChargenDataModel>', 0x10)),
    # ctor 0xA7BD80: unk370 (0xA7C098) -> a qword at 0x378.
    TailFix('RE::TESObjectARMO', 0x378, 0x380, ('field', 'unk370', 0x370)),
    # ctor 0xAA21D0: WeapDataShipWeapon (0xAA2245) -> 0x90..0xA8.
    TailFix('RE::TESObjectWEAPInstanceData', 0x90, 0xB0,
            ('field', 'WeapDataShipWeapon', 0x88)),
    # ctor 0xCF6380: startEventData (0xCF676C) -> 0x338..0x350.
    TailFix('RE::TESQuest', 0x338, 0x358, ('field', 'startEventData', 0x330)),
)


class LayoutSizeError(RuntimeError):
    """The evidence for the bound executable could not be computed."""


class _Refused(Exception):
    """A dependent's shape does not allow the change (fail closed)."""


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

def checker_runtime(sha256: str):
    """The ``layout_binary_check`` runtime of a validated build (its importer,
    staged directory and own version library)."""
    import layout_binary_check as checker

    runtime = VALIDATED.get((sha256 or '').lower())
    if runtime is None:
        raise LayoutSizeError('{} is not a validated Starfield build'.format(sha256))
    return checker.runtime_for(runtime.importer)


def measure_game_sizes(structs: dict, vtable_structs: Optional[dict], exe_path: str,
                       repo_dir: str, log=print, sha256: str = EVIDENCE_SHA256
                       ) -> Tuple[Dict[str, GameSize], set]:
    """``({full_name: GameSize}, mapped names)`` for ``exe_path``.

    Every record the checker maps to an RTTI vtable is in the second value;
    the first holds those with consistent size evidence.  ``exact`` is set
    for a deleting destructor; otherwise the size is an allocation bound.
    """
    import layout_binary_check as checker

    records = [r._replace(size=_PROBE_SIZE)
               for r in checker.records_from_structs(structs, vtable_structs)]
    expected = (sha256 or '').lower()
    runtime = checker_runtime(expected)
    result = checker.check_runtime(runtime, records, exe_path, repo_dir, log=log)
    if (result.sha256 or '').lower() != expected:
        raise LayoutSizeError('layout check ran on {}, not the validated {}'.format(
            result.sha256, expected))
    sizes: Dict[str, GameSize] = {}
    for check in result.checks:
        if check.verdict != checker.MISMATCH or not check.binary_size:
            continue
        kinds = frozenset(k for k in check.evidence_kind.split(',') if k)
        sizes[check.class_name] = GameSize(
            check.binary_size, checker.DELETING_DTOR in kinds, kinds,
            check.evidence_count, check.evidence_rva)
    return sizes, {check.class_name for check in result.checks}


def verdict(header_size: int, game: Optional[GameSize]) -> str:
    """The checker's verdict for a record of ``header_size`` bytes.

    Same rules as ``layout_binary_check.judge``: an exact size decides
    either way; an allocation is an upper bound, so a header above it is a
    MISMATCH and one below it unproven.
    """
    if game is None or header_size <= 0:
        return UNVERIFIED
    if game.size == header_size:
        return VERIFIED
    if game.exact or game.size < header_size:
        return MISMATCH
    return UNVERIFIED


def proven_size(game: Optional[GameSize]) -> Optional[int]:
    """The game size when it is exact: a deleting destructor, or several
    allocation sites agreeing on the class whose vtable they store."""
    if game is None:
        return None
    if game.exact or game.count >= MIN_ALLOCATION_SITES:
        return game.size
    return None


def _evidence_text(game: GameSize) -> str:
    return '{} at 0x{:X}, {} site(s)'.format(
        ','.join(sorted(game.kinds)), game.rva or 0, game.count)


# ---------------------------------------------------------------------------
# Record shapes
# ---------------------------------------------------------------------------

def _embedding(type_: str) -> Tuple[Optional[str], int]:
    """``(record, element count)`` when ``type_`` holds a record by value."""
    count = 1
    while True:
        if type_.startswith('struct:'):
            return type_[len('struct:'):], count
        m = _ARR_RE.match(type_)
        if not m:
            return None, 0
        type_, count = m.group(1), count * int(m.group(2))


def _is_polymorphic(st: dict) -> bool:
    return bool(st.get('has_vtable') or st.get('vfuncs'))


def _is_empty(st: dict) -> bool:
    return st.get('size', 0) <= 1 and not st.get('fields') and not _is_polymorphic(st)


def is_stub(st: dict) -> bool:
    """No members of its own and smaller than ``STUB_SIZE_LIMIT``."""
    return (st.get('record_kind') not in ('union', 'namespace') and
            not st.get('fields') and 0 <= st.get('size', 0) < STUB_SIZE_LIMIT)


class _Dependents:
    """Records deriving from (``pdb_bases``) or embedding each record."""

    def __init__(self, structs: dict):
        self.derived: Dict[str, set] = {}
        self.embedders: Dict[str, set] = {}
        for name, st in structs.items():
            for base, _offset in st.get('pdb_bases') or ():
                self.derived.setdefault(base, set()).add(name)
            for f in st.get('fields') or ():
                target, _count = _embedding(f.get('type', ''))
                if target:
                    self.embedders.setdefault(target, set()).add(name)

    def of(self, name: str) -> set:
        return self.derived.get(name, set()) | self.embedders.get(name, set())


class _Draft:
    """Copy-on-write view of ``structs``: a refused change leaves no trace."""

    def __init__(self, structs: dict):
        self.structs = structs
        self.copies: Dict[str, dict] = {}

    def __getitem__(self, name: str) -> dict:
        st = self.copies.get(name)
        if st is None:
            if name not in self.structs:
                raise _Refused('{} was not parsed'.format(name))
            st = self.copies[name] = copy.deepcopy(self.structs[name])
        return st

    def peek(self, name: str) -> Optional[dict]:
        return self.copies.get(name) or self.structs.get(name)

    def commit(self) -> None:
        for name, st in self.copies.items():
            target = self.structs[name]
            target.clear()
            target.update(st)


def _moved(field: dict, delta: int) -> dict:
    moved = dict(field, offset=field['offset'] + delta)
    m = _BF_RE.match(field.get('type', ''))
    if m:
        moved['type'] = 'bf:{}:{}'.format(int(m.group(1)) + 8 * delta, m.group(2))
    return moved


def _shift_tail(st: dict, at: int, delta: int, keep=None) -> bool:
    """Move every field and base subobject at or after ``at`` by ``delta``;
    True when anything moved."""
    if st.get('record_kind') == 'union':
        raise _Refused('{} is a union'.format(st['full_name']))
    if any(offset >= at for offset in (st.get('secondary_vtables') or {})):
        raise _Refused('{} has a secondary vtable after {:#x}'.format(
            st['full_name'], at))
    fields = []
    moved = False
    for f in st['fields']:
        start, end = f['offset'], f['offset'] + max(f.get('size', 0), 0)
        if f is keep or end <= at and start < at:
            fields.append(f)
        elif start >= at:
            fields.append(_moved(f, delta))
            moved = True
        else:
            raise _Refused('{}: field {} at {:#x} straddles {:#x}'.format(
                st['full_name'], f['name'], start, at))
    bases = st.get('pdb_bases') or ()
    moved = moved or any(offset >= at for _base, offset in bases)
    st['fields'] = fields
    st['pdb_bases'] = [(base, offset + delta if offset >= at else offset)
                       for base, offset in bases]
    st['size'] += delta
    return moved


def _grow_member(st: dict, member_name: str, offset: int, delta: int) -> bool:
    """The embedded member at ``offset`` grew by ``delta``; True when a
    later member moved."""
    if st.get('record_kind') == 'union':
        raise _Refused('{} embeds the record in a union'.format(st['full_name']))
    member = next((f for f in st['fields']
                   if f['offset'] == offset and f['name'] == member_name), None)
    if member is None:
        raise _Refused('{}: no member {} at {:#x}'.format(
            st['full_name'], member_name, offset))
    end = offset + member['size']
    for f in st['fields']:
        if f is not member and f['offset'] < end and \
                f['offset'] + max(f.get('size', 0), 0) > offset:
            raise _Refused('{}: field {} overlaps member {}'.format(
                st['full_name'], f['name'], member_name))
    moved = _shift_tail(st, end, delta, keep=member)
    member['size'] += delta
    return moved


def _propagate(draft: _Draft, deps: _Dependents, name: str, at: int, delta: int,
               changed: List[Tuple[str, bool]], seen: set, depth: int = 0) -> None:
    """``delta`` bytes were inserted at offset ``at`` of record ``name``;
    move them into everything deriving from or embedding it.  ``changed``
    collects ``(record, whether members of it moved)``.

    A derived record holds ``name`` as an opaque base subobject, so it gets
    the same insertion at ``base offset + at`` -- but only when nothing of
    its own follows the subobject.  A class's size does not say where a
    derived class continues: MSVC lays the derived members out at the base's
    unpadded size (TESObjectREFR is 0xE0 bytes in 1.16.236, yet Actor's RTTI
    and constructor put its MagicTarget base at 0xD8), so moving them on size
    evidence alone could misplace every member.  Clang lists every nested
    base, so a record can be reached twice by one insertion; ``seen``
    applies it once.
    """
    if depth > _MAX_DEPTH:
        raise _Refused('layout propagation does not terminate at ' + name)
    for derived in sorted(deps.derived.get(name, ())):
        st = draft[derived]
        offsets = [offset for base, offset in st.get('pdb_bases') or () if base == name]
        if len(offsets) != 1:
            raise _Refused('{} holds {} {} times'.format(derived, name, len(offsets)))
        if derived in seen:
            continue
        seen.add(derived)
        if _shift_tail(st, offsets[0] + at, delta):
            raise _Refused('{} has members after its {} subobject; the base size '
                           'does not place them'.format(derived, name))
        changed.append((derived, False))
        _propagate(draft, deps, derived, offsets[0] + at, delta, changed, seen, depth + 1)
    old_size = draft[name]['size'] - delta
    for embedder in sorted(deps.embedders.get(name, ())):
        st = draft[embedder]
        members = []
        for f in st['fields']:
            target, count = _embedding(f.get('type', ''))
            if target == name:
                if f['size'] != count * old_size:
                    raise _Refused('{}: member {} is {:#x} bytes, not {} x {:#x}'.format(
                        embedder, f['name'], f['size'], count, old_size))
                members.append((f['offset'], f['name'], f['size'], count))
        # Highest member first: growing it leaves the lower offsets valid.
        for offset, member_name, size, count in sorted(members, reverse=True):
            changed.append((embedder, _grow_member(st, member_name, offset,
                                                   delta * count)))
            # A new insertion: its own derived records, reached once each.
            _propagate(draft, deps, embedder, offset + size, delta * count,
                       changed, set(), depth + 1)


# ---------------------------------------------------------------------------
# The pass
# ---------------------------------------------------------------------------

def _tail_start(draft: _Draft, st: dict) -> int:
    """First byte after the record's own fields and base subobjects."""
    ends = [f['offset'] + max(f.get('size', 0), 0) for f in st['fields']]
    for base, offset in st.get('pdb_bases') or ():
        base_st = draft.peek(base)
        if base_st is None:
            raise _Refused('base {} was not parsed'.format(base))
        if not _is_empty(base_st):
            ends.append(offset + base_st['size'])
    return max(ends, default=0)


def _resize(draft: _Draft, deps: _Dependents, name: str, size: int,
            changed: List[Tuple[str, bool]], stub: bool = True) -> Tuple[int, int]:
    """Grow ``name`` to ``size`` bytes with an opaque tail after its fields
    and bases; ``(old size, tail start)``.  A stub also gets the vtable
    pointer its RTTI vtable proves when the header declares none."""
    st = draft[name]
    old = st['size']
    bases = [(draft.peek(b), o) for b, o in st.get('pdb_bases') or ()]
    if any(b is None for b, _o in bases):
        raise _Refused('a base of {} was not parsed'.format(name))
    if old == 0 and st.get('bases'):
        raise _Refused('{} has bases but no layout'.format(name))
    primary = any(o == 0 and _is_polymorphic(b) for b, o in bases)
    if stub and not _is_polymorphic(st) and not primary:
        # The game object starts with the vtable pointer RTTI names it by.
        if any(not _is_empty(b) for b, _o in bases):
            raise _Refused('{} is not polymorphic in the header but has a '
                           'non-empty base'.format(name))
        st['fields'].append({'name': '__vftable', 'type': 'ptr', 'offset': 0,
                             'size': _POINTER})
    start = max(_tail_start(draft, st), _POINTER)
    if start > size:
        raise _Refused('{} already needs {:#x} bytes, the game uses {:#x}'.format(
            name, start, size))
    if old <= 1 and deps.of(name):
        raise _Refused('{} is {} and has dependents whose layout cannot move with '
                       'it'.format(name, 'empty' if old else 'forward-declared'))
    if old > size:
        raise _Refused('{} would shrink'.format(name))
    if start < size:
        tail = 'unk{:02X}'.format(start)
        if any(f['name'] == tail for f in st['fields']):
            raise _Refused('{} already has a field {}'.format(name, tail))
        st['fields'].append({'name': tail, 'type': 'arr:u8:{}'.format(size - start),
                             'offset': start, 'size': size - start})
    st['size'] = size
    changed.append((name, False))
    if size != old:
        _propagate(draft, deps, name, old, size - old, changed, set())
    return old, start


def _check_evidence(draft: _Draft, changed: Iterable[Tuple[str, bool]],
                    sizes: Dict[str, GameSize]) -> None:
    """Every changed record must stay within its own binary evidence.

    A record whose members move (a later member of a record embedding the
    resized one) needs its proven game size to be exactly the new size: a
    header that already places those members where the game does would
    otherwise be shifted out of place.  A record that only grows at its end
    may not outgrow its evidence.
    """
    moved: Dict[str, bool] = {}
    for name, members_moved in changed:
        moved[name] = moved.get(name, False) or members_moved
    for name, members_moved in moved.items():
        game = sizes.get(name)
        new = draft[name]['size']
        if members_moved and proven_size(game) != new:
            raise _Refused('{} members would move ({:#x} -> {:#x} bytes) without '
                           'its game size confirming it ({})'.format(
                               name, draft.structs[name]['size'], new,
                               'game uses {}{:#x}'.format(
                                   '' if game.exact else 'at most ', game.size)
                               if game else 'no evidence'))
        if game is not None and new > game.size:
            raise _Refused('{} would become {:#x}, the game uses {}{:#x}'.format(
                name, new, '' if game.exact else 'at most ', game.size))


def _order(names: Iterable[str], deps: _Dependents) -> List[str]:
    """Bases and embedded records before the records holding them."""
    names = sorted(names)
    wanted = set(names)
    reach: Dict[str, set] = {}
    for name in names:
        found, todo = set(), [name]
        while todo:
            for dependent in deps.of(todo.pop()):
                if dependent not in found:
                    found.add(dependent)
                    todo.append(dependent)
        reach[name] = found & wanted
    ordered, placed = [], set()
    pending = list(names)
    while pending:
        ready = [n for n in pending
                 if not any(n in reach[o] for o in pending if o != n)]
        if not ready:          # a cycle: keep the remaining order stable
            ready = pending[:1]
        for name in ready:
            ordered.append(name)
            placed.add(name)
        pending = [n for n in pending if n not in placed]
    return ordered


Row = namedtuple('Row', 'class_name action header_size game_size new_size evidence reason')


def _tail_fix_problem(st: dict, original_size: int, fix: TailFix,
                      game: Optional[GameSize]) -> Optional[str]:
    """Why ``fix`` does not apply to the parsed record, or None."""
    if original_size != fix.header_size:
        return 'header size {:#x} is not the verified {:#x}'.format(
            original_size, fix.header_size)
    kind, member, offset = fix.anchor
    if kind == 'field':
        present = any(f['name'] == member and f['offset'] == offset for f in st['fields'])
    else:
        present = (member, offset) in {tuple(b) for b in st.get('pdb_bases') or ()}
    if not present:
        return 'header lacks its anchor {} {} at {:#x}'.format(kind, member, offset)
    if game is None:
        return 'no game size evidence'
    if proven_size(game) is None:
        return 'game size {:#x} is only an upper bound'.format(game.size)
    if game.size != fix.game_size:
        return 'game size {:#x} is not the verified {:#x}'.format(game.size, fix.game_size)
    return None


def apply_game_sizes(structs: dict, sizes: Dict[str, GameSize],
                     mapped: Iterable[str] = (), verbose: bool = True,
                     tails: Iterable[TailFix] = VERIFIED_TAILS) -> dict:
    """Resize every stub with a proven game size and every verified tail;
    list everything else.

    Returns ``{'rows': [Row], 'counts_before': {...}, 'counts_after': {...}}``.
    """
    original = {name: st['size'] for name, st in structs.items()}
    stubs = {name for name, st in structs.items()
             if name in sizes and is_stub(st) and verdict(st['size'], sizes[name]) != VERIFIED}
    fixes = list(tails)
    tails = {fix.name: fix for fix in fixes if fix.name in structs and fix.name not in stubs}
    deps = _Dependents(structs)
    rows: List[Row] = [Row(fix.name, 'skipped', None, fix.game_size, None, '',
                           'not parsed from the headers')
                       for fix in fixes if fix.name not in structs]
    touched: Dict[str, str] = {}
    for name in _order(stubs | set(tails), deps):
        game = sizes.get(name)
        fix = tails.get(name)
        size = proven_size(game)
        if fix is not None:
            problem = _tail_fix_problem(structs[name], original[name], fix, game)
            if problem:
                rows.append(Row(name, 'skipped', original[name], game.size if game else None,
                                None, _evidence_text(game) if game else '', problem))
                continue
        elif size is None:
            rows.append(Row(name, 'skipped', original[name], game.size, None,
                            _evidence_text(game), 'game size is only an upper bound'))
            continue
        draft = _Draft(structs)
        changed: List[Tuple[str, bool]] = []
        try:
            _old, _start = _resize(draft, deps, name, size, changed, stub=fix is None)
            _check_evidence(draft, changed, sizes)
        except _Refused as refused:
            rows.append(Row(name, 'skipped', original[name], size, None,
                            _evidence_text(game), str(refused)))
            continue
        draft.commit()
        rows.append(Row(name, 'resized', original[name], size, size, _evidence_text(game),
                        'stub' if fix is None else 'tail after {} {} at {:#x}'.format(
                            *fix.anchor)))
        for dependent, _moved_members in changed[1:]:
            touched[dependent] = name
    for dependent, root in sorted(touched.items()):
        if dependent in stubs or dependent in tails:
            continue            # its own row says how it ended up
        game = sizes.get(dependent)
        rows.append(Row(dependent, 'propagated', original[dependent],
                        game.size if game else None, structs[dependent]['size'],
                        _evidence_text(game) if game else '',
                        'holds resized {}'.format(root)))
    for name in sorted(sizes):
        st = structs.get(name)
        if st is None or name in stubs or name in tails or name in touched:
            continue
        if verdict(st['size'], sizes[name]) == MISMATCH:
            if sizes[name].size < st['size']:
                reason = 'the header is larger than the game: never shrunk'
            elif deps.derived.get(name):
                reason = 'has derived records: its size does not place their members'
            else:
                reason = 'has members of its own: the difference is not located'
            rows.append(Row(name, 'left', original[name], sizes[name].size,
                            st['size'], _evidence_text(sizes[name]), reason))
    mapped = set(mapped) | set(sizes)
    summary = {
        'rows': rows,
        'counts_before': _counts(mapped, original, sizes),
        'counts_after': _counts(mapped, {n: st['size'] for n, st in structs.items()}, sizes),
    }
    if verbose:
        _print_summary(summary)
    return summary


def _counts(mapped: Iterable[str], header_sizes: Dict[str, int],
            sizes: Dict[str, GameSize]) -> Dict[str, int]:
    counts = {VERIFIED: 0, MISMATCH: 0, UNVERIFIED: 0}
    for name in mapped:
        if name in header_sizes:
            counts[verdict(header_sizes[name], sizes.get(name))] += 1
    return counts


def _print_summary(summary: dict) -> None:
    rows = summary['rows']
    by_action: Dict[str, List[Row]] = {}
    for row in rows:
        by_action.setdefault(row.action, []).append(row)
    print('SF layout sizes: {} records resized, {} dependents grown, {} '
          'skipped, {} member mismatches left'.format(
              len(by_action.get('resized', ())), len(by_action.get('propagated', ())),
              len(by_action.get('skipped', ())), len(by_action.get('left', ()))))
    for row in by_action.get('skipped', ()):
        print('  skipped {}: {}'.format(row.class_name, row.reason))
    before, after = summary['counts_before'], summary['counts_after']
    print('  layout check: {} -> {} VERIFIED, {} -> {} MISMATCH, {} -> {} UNVERIFIED'.format(
        before[VERIFIED], after[VERIFIED], before[MISMATCH], after[MISMATCH],
        before[UNVERIFIED], after[UNVERIFIED]))


def _hex(value) -> str:
    return '' if value is None else '0x{:X}'.format(value)


def write_report(path: str, summary: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    order = {'resized': 0, 'propagated': 1, 'skipped': 2, 'left': 3}
    with open(path, 'w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle, lineterminator='\n')
        writer.writerow(Row._fields)
        for row in sorted(summary['rows'], key=lambda r: (order[r.action], r.class_name)):
            writer.writerow([row.class_name, row.action, _hex(row.header_size),
                             _hex(row.game_size), _hex(row.new_size), row.evidence,
                             row.reason])


def layout_size_hook(exe_path: Optional[str], sha256: str, repo_dir: str,
                     report_path: Optional[str] = None,
                     log=print) -> Callable[[dict, dict], Optional[dict]]:
    """The generator's hook: ``hook(structs, vtable_structs)``.

    Applies the game sizes only when ``sha256`` (the analyzed executable) is
    a validated build (``VALIDATED``); any other build is skipped with a message.
    """
    def hook(structs: dict, vtable_structs: dict) -> Optional[dict]:
        target = (sha256 or '').lower()
        if target not in VALIDATED or not exe_path:
            print('SF layout sizes: skipped -- target {} is not a validated '
                  'Starfield build ({})'.format(
                      target[:12] or 'unknown', ', '.join(
                          '{} {}...'.format(sf_runtimes.version_text(r), r.sha256[:12])
                          for r in sf_runtimes.RUNTIMES)))
            return None
        print('SF layout sizes: measuring game sizes in {}'.format(exe_path))
        try:
            sizes, mapped = measure_game_sizes(structs, vtable_structs, exe_path,
                                               repo_dir, log=log, sha256=target)
        except LayoutSizeError:
            raise
        except Exception as error:
            raise LayoutSizeError('layout check of {} failed: {}: {}'.format(
                exe_path, type(error).__name__, error)) from error
        summary = apply_game_sizes(structs, sizes, mapped)
        if report_path:
            write_report(report_path, summary)
            print('  report: {}'.format(report_path))
        return summary

    return hook


__all__ = ['EVIDENCE_SHA256', 'EVIDENCE_VERSION', 'VALIDATED', 'GameSize', 'LayoutSizeError',
           'TailFix', 'VERIFIED_TAILS', 'apply_game_sizes', 'is_stub',
           'layout_size_hook', 'measure_game_sizes', 'proven_size', 'verdict',
           'write_report']
