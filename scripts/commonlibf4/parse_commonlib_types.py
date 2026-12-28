#!/usr/bin/env python3
"""
Parse libxse/commonlibf4 headers and generate Ghidra import scripts for
Fallout 4 OG / NG / AE / 1.11.221 / 1.11.240 / VR.

Pipeline:
  Types:        core/clang_types.py  (clang AST dump + record layouts)
  Relocations:  reloc_parser.py      (IDs.h map + ID::Class::Method references)
  Address lib:  address_library.py   (OG / NG / AE / VR)
  Fallback:     ida_name_archive.py  (local normalized exact-version evidence)
                ida_names.py         (legacy byte-pinned 1.11.191 input only)
  Script gen:   core/ghidra_import_gen.py

Generates:
  ghidrascripts/CommonLibImport_F4_OG.py   (types/labels only)
  ghidrascripts/CommonLibImport_F4_NG.py   (types + NG-resolved symbols)
  ghidrascripts/CommonLibImport_F4_AE.py   (types + AE-resolved symbols)
  ghidrascripts/CommonLibImport_F4_VR.py   (types/labels only)

Symbol resolution
-----------------
Fallout 4 has ONE address-library ID namespace (authoritative statement:
``address_library.py``).  Legacy IDs < 1,600,000 mean the same thing in
OG 1.10.163, NG, AE, 1.11.221, 1.11.240 AND VR 1.2.72 (the community VR CSV is
keyed on OG IDs); IDs >= 2,000,000 were introduced with NG and exist only in
NG and later, so they can never resolve in OG or VR.  Each symbol carries the
offsets of every database its ID exists in.  A VR offset is attached only when
the VR executable is staged, and every VTABLE_/RTTI_ label must then be
confirmed by that executable's own RTTI (core/vtable_label_check.py).

Function-name coverage for IDs that exist only in AE (the remaining 17%)
is recovered post-generation via masked byte-signature porting — see
`run_bytesig_port.py`.
"""

import os
import sys
import re
import hashlib
from collections import defaultdict

SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(os.path.dirname(SCRIPT_DIR))
CORE_DIR    = os.path.join(os.path.dirname(SCRIPT_DIR), 'core')

sys.path.insert(0, CORE_DIR)
sys.path.insert(0, SCRIPT_DIR)
sys.path.append(os.path.join(os.path.dirname(SCRIPT_DIR), 'commonlibsf'))

from pe_layout import PELayout, attach_section, x64_runtime_function_starts
from bytesig_evidence import load_validated as _load_bytesig_evidence
from vtable_label_check import (
    SectionImage, validate_symbol_vtable_labels, validate_vtable_labels_for_layouts,
    write_dropped_csv)
from f4_layouts import layout_patcher as _layout_patcher
from rtti_port import port_rtti_labels as _port_rtti_labels

COMMONLIB_INCLUDE = os.path.join(PROJECT_DIR, 'extern', 'CommonLibF4', 'include')
FALLOUT_H         = os.path.join(COMMONLIB_INCLUDE, 'RE', 'Fallout.h')
RE_INCLUDE        = os.path.join(COMMONLIB_INCLUDE, 'RE')
OUTPUT_DIR        = os.path.join(PROJECT_DIR, 'ghidrascripts')
ADDRLIB_DIR       = os.path.join(PROJECT_DIR, 'addresslibrary', 'f4')
IDA_NORMALIZED_DIR = os.path.join(PROJECT_DIR, 'extras', 'normalized')
IDA_CORPUS_SHA256 = 'b0c327619f1a4e71fb3061c571d44a9d4de9154ab641dcc1932414dcbca639c0'
IDA_SOURCE_SHA256 = {
    # AE 1.11.191 packed Steam exe ...
    '81694b37816c8045855905a52c5fb13583c5803121fabb5024760892014e9bc6',
    # ... and its Steamless-unpacked artifact, which is what target_layouts
    # actually binds to (the corpus is keyed by RVA, identical in both).
    'e555c6c0e7aba3e9e4801c2e5e11e3a76b42ce080683b4b9c1cf074c2030b737',
    'a5c5df53bf9f99201d35261851adf28f7bce309328c2b5ffd2a66326a7f4752a',
}


_TARGET_EXE_DIRS = {
    'og': os.path.join(PROJECT_DIR, 'exes', 'f4', 'og'),
    'ng': os.path.join(PROJECT_DIR, 'exes', 'f4', 'ng'),
    'a': os.path.join(PROJECT_DIR, 'exes', 'f4', 'ae'),
    'v': os.path.join(PROJECT_DIR, 'exes', 'f4', 'vr'),
    '221': os.path.join(PROJECT_DIR, 'exes', 'f4', '221'),
    '240': os.path.join(PROJECT_DIR, 'exes', 'f4', '240'),
}
_EXPECTED_TARGET_VERSIONS = {
    'og': (1, 10, 163, 0), 'ng': (1, 10, 984, 0),
    'a': (1, 11, 191, 0), 'v': (1, 2, 72, 0),
    '221': (1, 11, 221, 0),
    '240': (1, 11, 240, 0),
}


def _load_normalized_ida(version, layout):
    """Load local normalized IDA evidence for one exact PE, or ``None``.

    Presence plus invalidity is a hard error.  Silently falling back to a raw
    corpus when a normalized artifact is stale would defeat its target and
    content binding.
    """
    if layout is None:
        return None
    from binary_identity import inspect_pe
    from ida_name_archive import (
        load_normalized_evidence, select_normalized_evidence_path)
    path = select_normalized_evidence_path(
        version, layout.sha256, IDA_NORMALIZED_DIR)
    if path is None:
        return None
    manifest = inspect_pe(layout.path)
    return load_normalized_evidence(
        path, manifest, expected_version=version)


def _source_executable(key):
    directory = _TARGET_EXE_DIRS[key]
    if not os.path.isdir(directory):
        return None
    candidates = [os.path.join(directory, n) for n in sorted(os.listdir(directory))
                  if n.lower().endswith('.exe') and 'unpacked' not in n.lower()]
    return candidates[0] if len(candidates) == 1 else None


def _target_binding(key):
    """Return ``(manifest_or_lineage, analyzed_path)`` for one exact target."""
    from binary_identity import (inspect_pe, load_fresh_lineage,
                                 prove_section_equivalence)
    source = _source_executable(key)
    if source is None:
        return None, None
    directory = os.path.dirname(source)
    stem = os.path.splitext(os.path.basename(source))[0]
    artifacts = [os.path.join(directory, n) for n in sorted(os.listdir(directory))
                 if 'unpacked' in n.lower() and n.lower().startswith(stem.lower())
                 and not n.lower().endswith('.identity.json')]
    # load_fresh_lineage recomputes the advisory function_starts from the
    # proven files: an old sidecar's start set predates the extractor fixes.
    fresh = [(p, lineage) for p, lineage in
             ((p, load_fresh_lineage(source, p)) for p in artifacts)
             if lineage is not None]
    if len(fresh) > 1:
        raise RuntimeError('multiple fresh Steamless artifacts for {}'.format(source))
    if fresh:
        analyzed, binding = fresh[0]
        # A Program imported from the packed source is the same image when every
        # section is byte-identical; record the proof so the importer accepts it.
        proof = prove_section_equivalence(source, analyzed)
        if proof is not None:
            binding['equivalence'] = proof
            print('  {}: source and Steamless artifact have byte-identical '
                  'sections ({} sections, {} bytes); source import accepted'.format(
                      key, proof['sections'], proof['section_bytes']))
    else:
        binding = inspect_pe(source)
        analyzed = source
    source_manifest = binding.get('source', binding)
    actual = tuple(source_manifest.get('file_version') or ())
    actual = (actual + (0, 0, 0, 0))[:4]
    if actual != _EXPECTED_TARGET_VERSIONS[key]:
        raise RuntimeError('F4 {} executable version {} != expected {}'.format(
            key, actual, _EXPECTED_TARGET_VERSIONS[key]))
    return binding, analyzed


def _load_target_layouts():
    """Load one unambiguous PE layout for each locally present target."""
    out = {}
    for key, directory in _TARGET_EXE_DIRS.items():
        if not os.path.isdir(directory):
            continue
        _, analyzed_path = _target_binding(key)
        if analyzed_path is None:
            continue
        layout = PELayout.read(analyzed_path)
        if layout.pointer_size != 8 or layout.machine != 0x8664:
            raise RuntimeError('F4 {} target is not AMD64: {}'.format(key, analyzed_path))
        out[key] = layout
    return out


def _validate_symbol_offsets(symbol, declared_kind, layouts):
    """Remove target offsets that contradict the PE's mapped section kind."""
    for key in ('og', 'ng', 'a', 'v', '221', '240'):
        layout = layouts.get(key)
        if key not in symbol or layout is None:
            continue
        probe = {'t': declared_kind, key: symbol[key]}
        if not attach_section(probe, key, layout, declared_kind=declared_kind):
            del symbol[key]
            continue
        actual = layout.classify_rva(symbol[key])[0]
        if actual != declared_kind:
            # A function relocation in data (or a vtable/RTTI label in code)
            # is a wrong ID/address for this build, not permission to change
            # the semantic kind of the shared symbol.
            del symbol[key]
            symbol.setdefault('rejected_offsets', {})[key] = actual
            continue
        symbol.setdefault('sections', {})[key] = probe['sections'][key]
        symbol.setdefault('target_sha256', {})[key] = layout.sha256


# Legacy IDs end at 1,583,368 (OG) / 1,583,245 (VR); NG-era IDs start at ~2.16M.
LEGACY_ID_LIMIT = 1600000
_NG_KEYS = ('ng', 'a', '221', '240')


def _resolve_desktop_offsets(symbol, id_val, addr_lib, allow_vr=False):
    """Resolve one ID in every database of the single F4 ID namespace.

    An NG-range ID (>= LEGACY_ID_LIMIT) never yields an OG or VR offset, even
    if a database happened to contain that number.  ``allow_vr`` (the VR
    executable is staged, so labels can be RTTI-checked) adds ``vr_db`` for
    legacy IDs.
    """
    if not id_val:
        return
    resolved = addr_lib.resolve_desktop(id_val)
    if id_val >= LEGACY_ID_LIMIT:
        resolved.pop('og', None)
    elif allow_vr:
        vr = addr_lib.vr_db.get(id_val)
        if vr:
            resolved['v'] = vr
    symbol.update(resolved)


def resolve_parsed_offsets(symbol, parsed, addr_lib, allow_vr=False):
    """Attach offsets for a ``reloc_parser`` symbol.

    ``REL::RelocationID(og, ng)`` (CommonLibF4VR): the legacy ``og_id``
    resolves OG + VR, the ``ng_id`` resolves NG / AE / 1.11.221 / 1.11.240.
    A single ``id`` resolves wherever the one namespace has it.
    """
    og_id, ng_id = parsed.get('og_id'), parsed.get('ng_id')
    if not og_id and not ng_id:
        _resolve_desktop_offsets(symbol, parsed.get('id'), addr_lib, allow_vr)
        return
    if og_id and og_id < LEGACY_ID_LIMIT:
        legacy = {}
        _resolve_desktop_offsets(legacy, og_id, addr_lib, allow_vr)
        for key in ('og', 'v'):
            if key in legacy:
                symbol[key] = legacy[key]
    if ng_id:
        modern = addr_lib.resolve_desktop(ng_id)
        for key in _NG_KEYS:
            if key in modern:
                symbol[key] = modern[key]


def build_primary_symbols(func_syms, label_syms, addr_lib, target_layouts):
    """``reloc_parser`` output -> importer symbols + ``{label: vtable class}``."""
    allow_vr = target_layouts.get('v') is not None
    symbols = []
    vtable_classes = {}
    for fs in func_syms:
        full_name = '{}::{}'.format(fs['class_'], fs['name']) if fs['class_'] else fs['name']
        kind = fs.get('kind') or 'func'
        sym = {'n': full_name, 't': kind, 'sig': '', 'src': 'CommonLibF4'}
        for field in ('id', 'og_id'):
            if fs.get(field):
                sym[field] = fs[field]
        resolve_parsed_offsets(sym, fs, addr_lib, allow_vr)
        _validate_symbol_offsets(sym, kind, target_layouts)
        symbols.append(sym)

    for lbl in label_syms:
        sym = {'n': lbl['name'], 't': 'label', 'sig': '', 'src': 'CommonLibF4'}
        for field in ('id', 'og_id'):
            if lbl.get(field):
                sym[field] = lbl[field]
        if lbl.get('vtable_class'):
            vtable_classes[lbl['name']] = lbl['vtable_class']
        resolve_parsed_offsets(sym, lbl, addr_lib, allow_vr)
        _validate_symbol_offsets(sym, 'label', target_layouts)
        symbols.append(sym)
    return symbols, vtable_classes


def _report_dir():
    """Dropped-label reports are evidence: gitignored build/, never the source
    tree (``basename(SCRIPT_DIR)`` keeps the VR forks' reports apart)."""
    return os.path.join(PROJECT_DIR, 'build', 'evidence', 'vtable_labels',
                        os.path.basename(SCRIPT_DIR))


def validate_vtable_labels(symbols, layouts, class_labels=None):
    """Drop VTABLE_* offsets refuted by the staged executable's own RTTI.

    Upstream ``IDs_VTABLE.h`` lists one ID under several class names; without
    this check >= 1,600 labels of the 1.11.240 importer named the wrong class
    and the importer's vtable walk then named functions ``<WrongClass>::FuncN``.
    Fallout 4 VR is strict (only RTTI-confirmed VTABLE_/RTTI_/NiRTTI_ labels
    survive): its ID mapping is established statistically, not by the library
    author.  A NiRTTI object is filled at runtime, so zero bytes in the image
    leave it unverifiable -- dropped, never confirmed.
    """
    results = validate_vtable_labels_for_layouts(
        symbols, layouts, class_labels,
        report_dir=_report_dir(),
        strict_keys=('v',), rtti_keys=('v',))
    results.update(_validate_desktop_rtti_labels(symbols, layouts))
    return results


# Flat runtimes: their IDs come from the library author.  VR ('v') is not one.
DESKTOP_KEYS = ('og', 'ng', 'a', '221', '240')


def _validate_desktop_rtti_labels(symbols, layouts):
    """RTTI_/NiRTTI_ labels of the flat runtimes, checked like their VTABLE_
    labels: dropped where the executable refutes them (its TypeDescriptor /
    file-backed NiRTTI name is another class), kept where nothing can be
    compared -- lambda closures, function types, NiRTTI objects that a dynamic
    initializer fills (zero in the image).  Fallout 4 VR stays strict.
    """
    results = {}
    for key in sorted(layouts):
        layout = layouts[key]
        if key not in DESKTOP_KEYS or layout is None:
            continue
        image = None
        for prefix in ('RTTI_', 'NiRTTI_'):
            ids = {(s.get('n'), s[key]): s.get('id', '') for s in symbols
                   if isinstance(s.get(key), int)
                   and str(s.get('n', '')).startswith(prefix)}
            if not ids:
                continue
            image = image or SectionImage.from_layout(layout)
            tag = prefix.rstrip('_').lower()
            result = validate_symbol_vtable_labels(
                symbols, key, image, strict=False, prefix=prefix)
            results['{}:{}'.format(key, tag)] = result
            print('{} label check [{}]: {}'.format(prefix, key, result.summary()))
            write_dropped_csv(os.path.join(
                _report_dir(), 'vtable_labels_dropped_{}_{}.csv'.format(key, tag)),
                result, ids)
    return results


def place_rtti_labels(symbols, layouts):
    """Place RTTI_ labels in staged flat runtimes whose database lacks the ID.

    CommonLibF4's IDs_RTTI.h carries 1.11.x TypeDescriptor IDs only; NG
    1.10.984 numbers its TypeDescriptors differently, so no NG RTTI_ label
    resolved.  rtti_port.py carries a label over by its exact decorated
    TypeDescriptor name, proven in a staged sibling (see there).
    """
    keys = [key for key in DESKTOP_KEYS if layouts.get(key) is not None]
    if not keys:
        return []
    images = {key: SectionImage.from_layout(layouts[key]) for key in keys}
    placed = _port_rtti_labels(symbols, images, targets=keys, sources=keys)
    for symbol, key in placed:
        _validate_symbol_offsets(symbol, 'label', {key: layouts[key]})
    return placed


# A descriptor that ends in a single-letter uppercase qualified path is an
# uninstantiated template parameter (``T``, ``K``, ``V``...).  Signatures
# containing such tokens can't point at the exact correct type and are
# dropped instead of being applied with a stale ``RE::T`` placeholder.
_UNRESOLVED_TPARAM_RE = re.compile(r'(?:^|[:>])([A-Z])(?=$|\W)')


def _has_unresolved_tparam(desc):
    if not desc:
        return False
    if 'struct:' not in desc and 'enum:' not in desc:
        return False
    return bool(_UNRESOLVED_TPARAM_RE.search(desc))


def _enrich_symbols(symbols_list, structs):
    structs_by_suffix = {}
    for key, val in structs.items():
        parts = key.split('::')
        for i in range(len(parts)):
            suffix = '::'.join(parts[i:])
            if suffix not in structs_by_suffix:
                structs_by_suffix[suffix] = val
    improved = 0
    skipped = 0
    for sym in symbols_list:
        if sym['t'] != 'func' or sym.get('sd'):
            continue
        name = sym['n']
        if '::' not in name:
            continue
        idx = name.rfind('::')
        class_name  = name[:idx]
        method_name = name[idx + 2:]
        st = structs.get(class_name) or structs_by_suffix.get(class_name)
        if not st:
            continue
        info = st.get('methods', {}).get(method_name)
        if info:
            ret, params, is_static = info
            # Reject signatures containing uninstantiated template parameters
            # (e.g. ``T*`` from a class template's method) — they would resolve
            # to ``void*`` in Ghidra and mask the real types in the binary.
            if _has_unresolved_tparam(ret) or any(_has_unresolved_tparam(p[1]) for p in params):
                skipped += 1
                continue
            sym['sd'] = [ret, params, 1 if is_static else 0]
            improved += 1
    if improved:
        print(f'Improved {improved} symbols with AST method signatures')
    if skipped:
        print(f'Skipped {skipped} symbols with uninstantiated template params in signature')


def plain_symbol_names(entries, rva_key):
    """Name every entry by its plain qualified name (``sanitize_symbol_name``).

    The community 1.11.221 / 1.11.240 PDB publics are demangled declarations:
    ``BSReadWriteLock::UnlockRead(void)``, ``public: virtual void __cdecl ...``
    or text cut off inside the argument list.  The importer always applied the
    sanitised name; now the JSON carries it too, and ``symbol_text`` keeps the
    full text for the importer's plate comment and the generator's overload
    test (same name AND arguments as a primary elsewhere = a duplicate claim).
    Overloads keep the one plain name at their own addresses, exactly like
    the generator's fallback overloads.  Returns ``(entries, stats)``.
    """
    from ghidra_import_gen import sanitize_symbol_name
    out, renamed = [], 0
    for entry in entries:
        raw = entry.get('n') or ''
        clean = sanitize_symbol_name(raw)
        if clean and clean != raw and 'symbol_text' not in entry:
            entry = dict(entry, n=clean, symbol_text=raw)
            renamed += 1
        out.append(entry)
    rvas, texts = defaultdict(set), defaultdict(set)
    for entry in out:
        if entry.get(rva_key) is not None:
            rvas[entry['n']].add(entry[rva_key])
            texts[entry['n']].add(entry.get('symbol_text') or entry['n'])
    shared = [name for name, found in rvas.items()
              if len(found) > 1 and len(texts[name]) > 1]
    return out, {'renamed': renamed, 'shared_names': len(shared),
                 'shared_addresses': sum(len(rvas[name]) for name in shared)}


# Per-version output config.  VR has no fallback symbol pool: the IDA/PDB
# fallback names are functions, whose NG-era IDs (>= 2M) do not exist in the
# legacy-only VR database.
#
# Each entry is (version_key, output_filename, fallback_symbols_json_or_None,
# anchors_basename, parse_defines).
#
# `parse_defines` lets each runtime parse the CommonLib headers with its own
# preprocessor flags.  All four are currently empty because the powerof3
# CommonLibF4 fork has no per-version vfunc-insertion #ifdefs — but the seam
# exists so a VR-aware overlay can add (e.g.) `-DBGS_FALLOUT4_VR=1` and emit
# a correctly-shifted vtable layout for F4VR without affecting OG/NG/AE.
F4_TARGETS = (
    # OG/NG inherit the IDA fallback pool: the ID namespace is shared, so IDA
    # entries cross-resolve via their 'ai' ID (see the n_ng_resolved /
    # n_og_resolved loop in main).  VR keeps '[]': it shares the namespace too,
    # but only legacy IDs (< 1.6M) exist there and the pool is NG-era functions.
    ('f4_og', 'CommonLibImport_F4_OG.py', None,  'og.csv', []),
    ('f4_ng', 'CommonLibImport_F4_NG.py', None,  'ng.csv', []),
    ('f4_ae', 'CommonLibImport_F4_AE.py', None,  'ae.csv', []),
    ('f4_vr', 'CommonLibImport_F4_VR.py', '[]',  'vr.csv', []),
    # 1.11.221 uses meh321's version-1-11-221-0.bin (same ID namespace as
    # AE/NG).  Direct address-library resolution covers every CommonLibF4
    # symbol; AE->221 byte-sig porting (run_bytesig_port.py) still fills
    # in IDA-name extras whose source pool is AE-only.
    ('f4_221', 'CommonLibImport_F4_221.py', '[]',  '221.csv', []),
    ('f4_240', 'CommonLibImport_F4_240.py', None,  '240.csv', []),
)

# Per-runtime record/enum rewrites measured in that runtime's executable
# (f4_layouts.py): the pinned headers carry one layout per class, and NG
# 1.10.984 / 1.11.240 differ from it.  OG / AE / 1.11.221 / flat VR have no
# binary evidence yet and keep the header shapes.  CommonLibF4VR replaces this
# table with its own VR entry.
LAYOUT_PATCHES = {
    'f4_ng': _layout_patcher('ng'),
    'f4_240': _layout_patcher('240'),
}


def _allow_vtable_emission(version, anchor_path, shift_map_path):
    """Return whether this runtime has sufficient binary-layout proof.

    Mirrors the Skyrim policy (commonlibsse/vtable_policy.py): CommonLibF4's
    headers are the canonical layout for the OG (1.10.163) runtime, so OG
    vtables come straight from the clang AST and are smoke-tested against the
    hand anchors before emission.  The NG/VR shift JSON files predate
    executable/layout identity sidecars, and AE/1.11.221 have neither a
    validated map nor anchors -- emitting header-shaped overlays there is
    worse than omitting them (method slots can be confidently wrong), so
    those runtimes stay types+symbols-only until identity-bound full-layout
    evidence is added.
    """
    if version != 'f4_og':
        return False, ('no exact identity-bound, coverage-valid full vtable '
                       'layout/map is shipped for {}'.format(version))
    if os.path.isfile(shift_map_path):
        return False, 'legacy/unbound shift map present for canonical runtime'
    if not os.path.isfile(anchor_path):
        return False, 'required canonical vtable anchors are missing'
    return True, ''


def main():
    import argparse as _argparse
    import json as _json

    ap = _argparse.ArgumentParser(description='Generate CommonLibF4 importers.')
    ap.add_argument('--only', action='append', metavar='VERSION',
                    help='generate just this runtime (og, ng, ae, vr, 221, 240; '
                         'repeatable).  Default: every F4 runtime.')
    cli = ap.parse_args()
    selected = None
    if cli.only:
        selected = {('f4_' + v.lower().removeprefix('f4_')) for v in cli.only}
        known = {t[0] for t in F4_TARGETS}
        unknown = selected - known
        if unknown:
            ap.error('unknown runtime(s): {} (known: {})'.format(
                ', '.join(sorted(unknown)),
                ', '.join(sorted(k.removeprefix('f4_') for k in known))))

    from address_library import F4AddressLibrary, get_pe_version
    from ghidra_import_gen import (
        build_vtable_structs as _build_vtable_structs,
        inject_vtable_fields as _inject_vtable_fields,
        flatten_structs       as _flatten_structs,
        apply_secondary_vtable_typing as _apply_secondary_vtable_typing,
        generate_script,
    )

    # --- Address library (OG / NG / AE / VR) ---
    addr_lib = F4AddressLibrary()
    addr_lib.load_all(
        ADDRLIB_DIR,
        require_240=(selected is not None and 'f4_240' in selected))
    print(f'Address libraries — OG: {len(addr_lib.og_db):,}, '
          f'NG: {len(addr_lib.ng_db):,}, AE: {len(addr_lib.ae_db):,}, '
          f'VR: {len(addr_lib.vr_db):,}, 221: {len(addr_lib.db_221):,}, '
          f'240: {len(addr_lib.db_240):,}')
    target_layouts = _load_target_layouts()
    if target_layouts:
        print('PE section validation: {}'.format(', '.join(
            '{}={}'.format(k, v.sha256[:12]) for k, v in target_layouts.items())))

    # --- Relocation scan ---
    print('\n=== Collecting symbols via relocation parser ===')
    import reloc_parser as _rp

    func_syms, label_syms, static_methods = _rp.collect_relocations(
        RE_INCLUDE, addr_lib, verbose=True)

    # Mark statics
    for fs in func_syms:
        if fs.get('class_') and fs.get('name'):
            if (fs['class_'], fs['name']) in static_methods:
                fs['is_static'] = True

    # One ID namespace: legacy IDs (< 1.6M) resolve in OG / NG / AE / 221 /
    # 240 and VR alike, NG-era IDs (>= 2M) only in NG and later.  VR offsets
    # are attached only with the VR exe staged, because every VTABLE_/RTTI_
    # label is then checked against that executable's own RTTI.
    # The 'a' key stays as AE for backward compatibility with the generator.
    symbols, vtable_classes = build_primary_symbols(
        func_syms, label_syms, addr_lib, target_layouts)
    place_rtti_labels(symbols, target_layouts)
    validate_vtable_labels(symbols, target_layouts, vtable_classes)

    # Do not reinterpret ``__`` as a namespace separator.  Bethesda rename
    # corpora also use it to encode template arguments, inheritance paths,
    # and literal identifiers; global replacement manufactured namespaces
    # that do not exist.  Relocation/AST sources already emit real ``::``.

    n_og = sum(1 for s in symbols if 'og' in s)
    n_ng = sum(1 for s in symbols if 'ng' in s)
    n_ae = sum(1 for s in symbols if 'a'  in s)
    n_vr = sum(1 for s in symbols if 'v'  in s)
    n_221 = sum(1 for s in symbols if '221' in s)
    n_240 = sum(1 for s in symbols if '240' in s)
    print(f'\nTotal symbols: {len(symbols)} '
          f'(OG: {n_og}, NG: {n_ng}, AE: {n_ae}, VR: {n_vr}, '
          f'221: {n_221}, 240: {n_240})')

    # --- Type parsing setup (per-version below) ---
    print('\n=== Parsing types (clang AST) — per version ===')
    from clang_types import collect_types, _setup_include_paths
    from anchor_verifier import verify_or_exit as _verify_anchors_or_exit
    from vtable_matcher import load_json as _load_shift_map_json
    from vtable_patcher import patch_vtable_structs as _patch_vtable_structs

    if not os.path.isfile(FALLOUT_H):
        print('ERROR: Could not find Fallout.h at', FALLOUT_H)
        sys.exit(1)

    stub_dir = os.path.join(os.path.dirname(SCRIPT_DIR), 'core', '_clang_stubs')
    base_parse_args = _setup_include_paths(COMMONLIB_INCLUDE, stub_dir)
    # powerof3's CommonLibF4 keeps REL/ and REX/ in a commonlib-shared submodule,
    # so those headers must be added for it.  A fork may instead vendor REL/ and
    # REX/ inside its own include tree (CommonLibF4VR does) -- prepending
    # powerof3's copies there would mix two versions of the same library into one
    # parse, which does not fail cleanly: it yields thousands of redefinition and
    # deprecated-rename errors.  Only reach for the shared headers when the
    # selected CommonLib does not carry its own.
    self_contained = all(
        os.path.isdir(os.path.join(COMMONLIB_INCLUDE, sub))
        for sub in ('REL', 'REX'))
    shared_include = os.path.join(PROJECT_DIR, 'extern', 'CommonLibF4',
                                  'lib', 'commonlib-shared', 'include')
    use_shared = not self_contained and all(
        os.path.isdir(os.path.join(shared_include, sub))
        for sub in ('REL', 'REX'))
    if not self_contained and not use_shared:
        print('ERROR: CommonLibF4 requires REL/REX headers; restore its '
              'commonlib-shared submodule or a packaged CommonLibSSE tree')
        sys.exit(1)
    if use_shared:
        base_parse_args = ['-I' + shared_include] + base_parse_args
        print('Using CommonLibF4 shared REL/REX headers from', shared_include)

    # Capture types from REL/, REX/, F4SE/ as well as RE/ — they're sibling
    # namespaces under CommonLibF4 whose AST methods would otherwise be skipped.
    # When the library is self-contained they already live under COMMONLIB_INCLUDE.
    extra_scopes = [COMMONLIB_INCLUDE]                       # F4SE/ + RE/ (+ REL/ REX/)
    if use_shared:
        extra_scopes.append(shared_include)                  # REL/ + REX/

    # --- Exact, identity-bound F4 1.11.191 IDA-name fallback (AE source) ---
    print('\n=== Loading exact Fallout 4 1.11.191 IDA-name evidence ===')
    from ida_names import load_ida_import_names as _load_ida
    f4_ida_path = os.path.join(PROJECT_DIR, 'extras', 'IDAImportNames_1.11.191.0.py')
    ae_layout_for_ida = target_layouts.get('a')
    normalized_ae = _load_normalized_ida(
        '1.11.191.0', ae_layout_for_ida)
    if normalized_ae is not None:
        ida_rows = [{
            'rva': int(row['rva']),
            'name': row['name'],
            'kind': row['kind'],
            'src': 'F4IDAExact-1.11.191',
        } for row in normalized_ae]
        print('Using content- and PE-bound normalized evidence')
    else:
        # Historical compatibility only.  The new user-provided archive has a
        # different hash and cannot enter through this raw-script branch.
        ida_hash = None
        if os.path.isfile(f4_ida_path):
            with open(f4_ida_path, 'rb') as ida_stream:
                ida_hash = hashlib.sha256(ida_stream.read()).hexdigest()
        if (ida_hash == IDA_CORPUS_SHA256 and ae_layout_for_ida is not None and
                ae_layout_for_ida.sha256 in IDA_SOURCE_SHA256):
            legacy_names = _load_ida(f4_ida_path)
            ida_rows = [{
                'rva': rva, 'name': name, 'kind': 'func',
                'src': 'IDAImportNames-legacy-pinned',
            } for rva, name in legacy_names.items()]
            print('Using legacy byte-for-byte pinned raw corpus')
        else:
            ida_rows = []
            if os.path.isfile(f4_ida_path):
                print('WARNING: raw IDA name corpus is not the pinned legacy '
                      'input; normalize it before use.')

    # Cross-version matching requires a reciprocal name<->RVA relation.
    # Exact application could tolerate overloads, but selecting the first RVA
    # for a repeated cleaned name is not acceptable evidence.
    ida_name_counts = {}
    for row in ida_rows:
        ida_name_counts[row['name']] = ida_name_counts.get(row['name'], 0) + 1
    ambiguous_ida_names = {
        name for name, count in ida_name_counts.items() if count > 1}
    if ambiguous_ida_names:
        ida_rows = [
            row for row in ida_rows if row['name'] not in ambiguous_ida_names]
        print('Quarantined {:,} ambiguous cleaned IDA names'.format(
            len(ambiguous_ida_names)))
    print(f'IDA names: {len(ida_rows):,} accepted entries')

    primary_rvas = {s['a'] for s in symbols if s.get('a')}
    primary_names = {s['n'] for s in symbols if s.get('a') and s.get('n')}
    # Inverse AE address-library map (RVA -> ID) for back-referencing IDA-named
    # functions to a stable CommonLibF4 ID where one exists.  Built from
    # addr_lib.ae_db ({id: rva}) so a CommonLib upgrade that renumbers IDs
    # invalidates the cache automatically.
    ae_rva_to_id = {rva: id_val for id_val, rva in addr_lib.ae_db.items()}
    ida_fallback = []
    n_ng_resolved = n_og_resolved = n_221_resolved = n_240_resolved = 0
    n_primary_conflicts = 0
    for row in ida_rows:
        rva, name = int(row['rva']), row['name']
        if rva in primary_rvas or name in primary_names:
            n_primary_conflicts += 1
            continue
        declared_kind = row.get('kind') or 'func'
        entry = {'n': name, 't': declared_kind, 'sig': '', 'a': rva,
                 'src': row.get('src') or 'F4IDAExact'}
        ae_layout = target_layouts.get('a')
        if ae_layout is not None:
            if not attach_section(
                    entry, 'a', ae_layout, declared_kind=declared_kind):
                continue
            entry.setdefault('target_sha256', {})['a'] = ae_layout.sha256
        ae_id = ae_rva_to_id.get(rva)
        if ae_id is not None:
            entry['ai'] = ae_id
            # The ID namespace is shared across OG/NG/AE/221/240 (and VR),
            # so an AE-derived ID resolves directly in the sibling DBs.  This
            # is what lets NG and OG (previously fallback='[]') inherit the
            # IDA name pool.  VR stays out: these are name-only evidence with
            # nothing in the VR binary to confirm them.
            ng = addr_lib.ng_db.get(ae_id)
            og = addr_lib.og_db.get(ae_id)
            v221 = addr_lib.db_221.get(ae_id)
            v240 = addr_lib.db_240.get(ae_id)
            if ng:
                entry['ng'] = ng
                n_ng_resolved += 1
            if og:
                entry['og'] = og
                n_og_resolved += 1
            if v221 and '221' not in entry:
                entry['221'] = v221
                n_221_resolved += 1
            if v240 and '240' not in entry:
                entry['240'] = v240
                n_240_resolved += 1
        _validate_symbol_offsets(entry, entry['t'], target_layouts)
        if 'a' not in entry:
            continue
        ida_fallback.append(entry)
    print(f'IDA fallback symbols: {len(ida_fallback):,} loaded '
          f'({n_primary_conflicts:,} primary conflicts quarantined; cross-resolved: '
          f'NG {n_ng_resolved:,}, OG {n_og_resolved:,}, '
          f'221 {n_221_resolved:,}, 240 {n_240_resolved:,})')

    fallback_json_ae = _json.dumps(ida_fallback, separators=(',', ':'))

    # --- F4 1.11.221 community-generated public-symbol corpus ---
    print('\n=== Loading Fallout4 1.11.221 community PDB publics ===')
    from pdb_publics_f4_221 import load_publics as _load_f4_221_publics
    layout_221 = target_layouts.get('221')
    f4_221_publics = (_load_f4_221_publics(layout_221.path, layout_221.sha256)
                      if layout_221 is not None else [])
    if layout_221 is not None:
        classified_publics = []
        for entry in f4_221_publics:
            if not attach_section(entry, '221', layout_221,
                                  declared_kind=entry['t']):
                continue
            entry.setdefault('target_sha256', {})['221'] = layout_221.sha256
            classified_publics.append(entry)
        f4_221_publics = classified_publics
    primary_221_rvas = {s['221'] for s in symbols if s.get('221')}
    f4_221_fallback = [s for s in f4_221_publics
                       if s['221'] not in primary_221_rvas]
    n_221_func  = sum(1 for s in f4_221_fallback if s['t'] == 'func')
    n_221_label = sum(1 for s in f4_221_fallback if s['t'] == 'label')
    print(f'F4 1.11.221 PDB publics: {len(f4_221_publics):,} loaded, '
          f'{len(f4_221_fallback):,} new ({n_221_func:,} funcs, '
          f'{n_221_label:,} labels)')

    # Exact 1.11.221 IDA evidence supplements the richer PDB corpus.  Both an
    # occupied RVA and an already-used name are conflicts: the higher-priority
    # CommonLib/PDB source always wins and the IDA claim never overwrites it.
    used_221 = {s['221'] for s in f4_221_fallback}
    used_221_names = {s['n'] for s in f4_221_fallback if s.get('n')}
    primary_221_names = {
        s['n'] for s in symbols if s.get('221') and s.get('n')}
    normalized_221 = _load_normalized_ida('1.11.221.0', layout_221)
    direct_221 = []
    direct_221_conflicts = 0
    for row in normalized_221 or []:
        rva, name = int(row['rva']), row['name']
        if (rva in primary_221_rvas or rva in used_221 or
                name in primary_221_names or name in used_221_names):
            direct_221_conflicts += 1
            continue
        entry = {
            'n': name, 't': row['kind'], 'sig': '', '221': rva,
            'src': 'F4IDAExact-1.11.221',
        }
        if (layout_221 is None or not attach_section(
                entry, '221', layout_221, declared_kind=row['kind'])):
            continue
        entry.setdefault('target_sha256', {})['221'] = layout_221.sha256
        direct_221.append(entry)
        used_221.add(rva)
        used_221_names.add(name)
    if normalized_221 is not None:
        print('  + exact 1.11.221 IDA names: {:,} '
              '({:,} higher-priority conflicts quarantined)'.format(
                  len(direct_221), direct_221_conflicts))

    # Finally merge AE names resolved through a shared address-library ID.
    # These are cross-version evidence and therefore remain last priority.
    ida_into_221 = [e for e in ida_fallback
                    if (e.get('221') and e['221'] not in used_221 and
                        e.get('n') not in used_221_names)]
    print(f'  + IDA names cross-resolved into 221 pool: {len(ida_into_221):,}')
    fallback_json_221 = _json.dumps(
        f4_221_fallback + direct_221 + ida_into_221,
                                    separators=(',', ':'))
    # --- F4 1.11.240 community-generated public-symbol corpus ---
    # This is direct evidence for the newest executable.  It must take
    # precedence over names inherited from 1.11.191/1.11.221 through address
    # IDs or byte signatures.
    print('\n=== Loading Fallout4 1.11.240 community PDB publics ===')
    from pdb_publics_f4_240 import load_publics as _load_f4_240_publics
    layout_240 = target_layouts.get('240')
    f4_240_publics = (_load_f4_240_publics(layout_240.path, layout_240.sha256)
                      if layout_240 is not None else [])
    if layout_240 is not None:
        classified_publics = []
        for entry in f4_240_publics:
            if not attach_section(entry, '240', layout_240,
                                  declared_kind=entry['t']):
                continue
            entry.setdefault('target_sha256', {})['240'] = layout_240.sha256
            classified_publics.append(entry)
        f4_240_publics = classified_publics
    primary_240_rvas = {s['240'] for s in symbols if s.get('240')}
    primary_240_names = {
        s['n'] for s in symbols if s.get('240') and s.get('n')}
    f4_240_fallback = [
        s for s in f4_240_publics
        if s['240'] not in primary_240_rvas and
        s.get('n') not in primary_240_names]
    n_240_func = sum(1 for s in f4_240_fallback if s['t'] == 'func')
    n_240_label = sum(1 for s in f4_240_fallback if s['t'] == 'label')
    print(f'F4 1.11.240 PDB publics: {len(f4_240_publics):,} loaded, '
          f'{len(f4_240_fallback):,} new ({n_240_func:,} funcs, '
          f'{n_240_label:,} labels)')

    # Exact IDA names, when present, are lower priority than CommonLib and
    # the identity-matched PDB.  Cross-version names resolved by address ID
    # remain last because they are indirect evidence.
    used_240 = {s['240'] for s in f4_240_fallback}
    used_240_names = {s['n'] for s in f4_240_fallback if s.get('n')}
    normalized_240 = _load_normalized_ida('1.11.240.0', layout_240)
    direct_240 = []
    direct_240_conflicts = 0
    for row in normalized_240 or []:
        rva, name = int(row['rva']), row['name']
        if (rva in primary_240_rvas or rva in used_240 or
                name in primary_240_names or name in used_240_names):
            direct_240_conflicts += 1
            continue
        entry = {
            'n': name, 't': row['kind'], 'sig': '', '240': rva,
            'src': 'F4IDAExact-1.11.240',
        }
        if (layout_240 is None or not attach_section(
                entry, '240', layout_240, declared_kind=row['kind'])):
            continue
        entry.setdefault('target_sha256', {})['240'] = layout_240.sha256
        direct_240.append(entry)
        used_240.add(rva)
        used_240_names.add(name)
    if normalized_240 is not None:
        print('  + exact 1.11.240 IDA names: {:,} '
              '({:,} higher-priority conflicts quarantined)'.format(
                  len(direct_240), direct_240_conflicts))

    ida_into_240 = [e for e in ida_fallback
                    if (e.get('240') and e['240'] not in used_240 and
                        e.get('n') not in used_240_names)]
    print(f'  + IDA names cross-resolved into 240 pool: {len(ida_into_240):,}')
    fallback_json_240 = _json.dumps(
        f4_240_fallback + direct_240 + ida_into_240,
        separators=(',', ':'))
    fallback_json_by_ver = {
        'f4_221': fallback_json_221,
        'f4_240': fallback_json_240,
    }

    # --- Per-version: parse → build vtable structs → verify anchors → generate ---
    # One AST parse per target so a VR-aware overlay can change the layout for
    # F4VR without affecting OG/NG/AE.  Today all four use empty defines so
    # the parses produce identical results; the seam is here to make adding
    # version-specific layout fixes a one-line change in F4_TARGETS.
    anchors_dir = os.path.join(SCRIPT_DIR, 'anchors')
    print('\nGenerating Ghidra scripts...')
    # Per-version RVA key used both by the generated script's version_key
    # map and by the persisted-bytesig merge below.
    _ver_rva_key = {'f4_og': 'og', 'f4_ng': 'ng', 'f4_ae': 'a',
                    'f4_vr': 'v', 'f4_221': '221', 'f4_240': '240'}

    def _merge_bytesig_csv(fb_json, ver):
        """Merge refs/bytesig_ported_<short>.csv into a fallback pool.

        Written by bytesig_port_combined.py / run_bytesig_port.py; makes
        ported names survive regeneration instead of living only inside
        the previously-generated script.
        """
        short = ver.replace('f4_', '')
        csv_path = os.path.join(SCRIPT_DIR, 'refs',
                                'bytesig_ported_{}.csv'.format(short))
        if not os.path.isfile(csv_path):
            csv_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), 'refs',
                'bytesig_ported_{}.csv'.format(short))
        if not os.path.isfile(csv_path):
            return fb_json
        rva_key = _ver_rva_key[ver]
        layout = target_layouts.get(rva_key)
        if layout is None:
            print('  rejecting persisted bytesig evidence without exact target PE: {}'.format(
                os.path.basename(csv_path)))
            return fb_json
        target_manifest = {
            'sha256': layout.sha256,
            'path': layout.path,
            'machine': layout.machine,
            'pointer_size': layout.pointer_size,
            'image_base': layout.image_base,
            'image_size': layout.image_size,
        }
        try:
            evidence_rows, _identity = _load_bytesig_evidence(
                csv_path, target_manifest)
            target_starts = x64_runtime_function_starts(layout.path)
        except FileNotFoundError:
            print('  skipping legacy pre-identity bytesig evidence {} '
                  '(no sidecar; the byte-sig port step rebuilds it in the '
                  'bound format)'.format(os.path.basename(csv_path)))
            return fb_json
        except (OSError, ValueError) as exc:
            print('  rejecting stale/unbound persisted bytesig evidence {}: {}'.format(
                os.path.basename(csv_path), exc))
            return fb_json
        existing = _json.loads(fb_json)
        used = {s.get(rva_key) for s in existing if s.get(rva_key)}
        n_added = 0
        seen_pairs = set()
        for row in evidence_rows:
            rva = row['target_rva']
            pair = (row['name'], rva)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            if rva not in target_starts:
                continue
            probe = {'t': 'func', rva_key: rva}
            if (not attach_section(probe, rva_key, layout,
                                   declared_kind='func') or
                    probe['t'] != 'func'):
                continue
            if rva in used:
                continue
            used.add(rva)
            entry = {'n': row['name'], 't': 'func', 'sig': '',
                     rva_key: rva,
                     'src': row.get('source_tag') or 'bytesig-port',
                     'sections': probe.get('sections', {}),
                     'target_sha256': {rva_key: layout.sha256}}
            existing.append(entry)
            n_added += 1
        if n_added:
            print('  merged {} persisted bytesig names from {}'.format(
                n_added, os.path.basename(csv_path)))
        return _json.dumps(existing, separators=(',', ':'))

    for ver, fname, fb_json, anchors_name, parse_defines in F4_TARGETS:
        if selected is not None and ver not in selected:
            continue
        if ver == 'f4_240' and not addr_lib.db_240:
            print('\nSKIP F4_240: version-1-11-240-0.bin is missing')
            continue
        print(f'\n--- {ver} ---')
        rva_key = _ver_rva_key[ver]
        target_binding, _target_artifact = _target_binding(rva_key)
        if target_binding is None:
            print('  SKIP: no single exact {} executable; refusing to emit an unbound importer'.format(ver))
            continue
        if ver in fallback_json_by_ver:
            fb_json = fallback_json_by_ver[ver]
        elif fb_json is None:
            fb_json = fallback_json_ae
        fb_json = _merge_bytesig_csv(fb_json, ver)
        # Merge CC0-1.0 f4_decomp Tier-1 + PDB-provenance staging symbols
        # (direct for OG, legacy AL ID + .pdata verified for VR, legacy data/vtbl for NG/AE/221/240).
        try:
            from f4_decomp_corpus import resolve_for_target as _resolve_f4_decomp
            _fb_cur = _json.loads(fb_json)
            _excl_rvas = ({s[rva_key] for s in symbols if s.get(rva_key)}
                          | {s[rva_key] for s in _fb_cur if s.get(rva_key)})
            _excl_names = ({s['n'] for s in symbols if s.get(rva_key) and s.get('n')}
                           | {s['n'] for s in _fb_cur if s.get(rva_key) and s.get('n')})
            _f4d_added = _resolve_f4_decomp(
                rva_key, addr_lib, target_layouts.get(rva_key),
                exclude_rvas=_excl_rvas, exclude_names=_excl_names)
            if _f4d_added:
                _fb_cur.extend(_f4d_added)
                fb_json = _json.dumps(_fb_cur, separators=(',', ':'))
                _f4d_f = sum(1 for x in _f4d_added if x['t'] == 'func')
                _f4d_l = sum(1 for x in _f4d_added if x['t'] == 'label')
                print(f'  merged {len(_f4d_added):,} CC0 f4_decomp symbols ({_f4d_f:,} funcs, {_f4d_l:,} labels)')
        except Exception as _f4d_exc:
            print(f'  WARNING: f4_decomp corpus merge skipped: {_f4d_exc}')
        fb_entries, plain = plain_symbol_names(_json.loads(fb_json), rva_key)
        if plain['renamed']:
            fb_json = _json.dumps(fb_entries, separators=(',', ':'))
            print('  plain fallback names: {:,} renamed (full text kept in '
                  'symbol_text); {:,} names shared by overloads at {:,} '
                  'addresses'.format(plain['renamed'], plain['shared_names'],
                                     plain['shared_addresses']))
        parse_args = list(base_parse_args) + list(parse_defines)
        enums, structs, template_source = collect_types(
            FALLOUT_H, RE_INCLUDE, parse_args,
            verbose=True, category_prefix='/CommonLibF4',
            extra_scope_paths=extra_scopes,
            # Every accepted F4 target is verified as AMD64 above.  Keep the
            # Clang ABI explicit rather than re-inferring it from macro flags.
            target_arch='x64')
        print(f'  found {len(enums)} enums, {len(structs)} structs/classes')
        from clang_types import require_flagship_struct
        require_flagship_struct(structs, 'Actor', 'RE::Actor')

        # Before signatures, vtables and flattening read the records.
        layout_patch = LAYOUT_PATCHES.get(ver)
        if layout_patch is not None:
            layout_patch(structs, enums)
        try:
            from f4_decomp_layouts import apply_f4_decomp_enrichments as _apply_f4d_layouts
            _apply_f4d_layouts(structs, enums, verbose=True)
        except Exception as _f4dl_exc:
            print(f'  WARNING: f4_decomp layout enrichment skipped: {_f4dl_exc}')

        _enrich_symbols(symbols, structs)
        # Parse MSVC demangled prototypes (f4_decomp Tier-1/PDB-staging +
        # 1.11.221/1.11.240 PDB publics + unique f4_decomp name matches for
        # bytesig-ported entries) into structured Ghidra ``sd`` descriptors.
        try:
            from msvc_sig_parser import (
                build_type_index as _build_sig_type_index,
                parse_msvc_prototype as _parse_msvc_proto,
            )
            from f4_decomp_corpus import (
                load_tier1_entries as _load_f4d_t1,
                load_pdb_staging_entries as _load_f4d_st,
            )
            _s_set, _s_al, _e_set, _e_al = _build_sig_type_index(
                structs.keys(), enums.keys())
            _f4d_proto_buckets = {}
            for _row in list(_load_f4d_t1()) + list(_load_f4d_st()):
                if _row.get('kind') == 'func' and _row.get('name') and _row.get('prototype'):
                    _f4d_proto_buckets.setdefault(_row['name'], set()).add(_row['prototype'])
            _f4d_unique_proto = {
                _nm: next(iter(_ps))
                for _nm, _ps in _f4d_proto_buckets.items()
                if len(_ps) == 1
            }
            _fb_list = _json.loads(fb_json)
            _n_fb_sd = 0
            for _sym in _fb_list:
                if _sym.get('t') != 'func' or _sym.get('sd'):
                    continue
                _proto = (_sym.get('sig') or _sym.get('symbol_text')
                          or _f4d_unique_proto.get(_sym.get('n', '')))
                if not _proto or '(' not in _proto:
                    continue
                _sd = _parse_msvc_proto(
                    _proto, _s_set, _s_al, _e_set, _e_al, pointer_size=8)
                if _sd is not None:
                    _sym['sd'] = _sd
                    _n_fb_sd += 1
            if _n_fb_sd:
                fb_json = _json.dumps(_fb_list, separators=(',', ':'))
                print(f'  attached {_n_fb_sd:,} structured MSVC signatures (sd) to fallback symbols')
        except Exception as _sd_exc:
            print(f'  WARNING: fallback MSVC signature attachment skipped: {_sd_exc}')

        # Serialize AFTER improvement: _enrich_symbols mutates 'sd'
        # (structured signature) fields onto the symbol dicts.  A
        # pre-loop dump silently dropped every signature from the
        # generated scripts ("Signatures applied: 0" at apply time).
        symbols_json = _json.dumps(symbols, separators=(',', ':'))

        anchor_path = os.path.join(anchors_dir, anchors_name)
        shift_map_path = os.path.join(
            SCRIPT_DIR, 'refs', 'shift_{}.json'.format(ver))
        emit_vtables, vtable_reason = _allow_vtable_emission(
            ver, anchor_path, shift_map_path)
        vtable_structs = _build_vtable_structs(structs) if emit_vtables else {}
        if emit_vtables:
            _inject_vtable_fields(structs, vtable_structs)
        else:
            print('  VTABLES DISABLED: {}'.format(vtable_reason))
        _flatten_structs(structs)
        _apply_secondary_vtable_typing(structs)

        if emit_vtables:
            # No legacy map is accepted on the correctness path (mirrors the
            # Skyrim emitter); a validated identity-bound map schema would go
            # through its own loader, not this branch.
            shift_map = _load_shift_map_json(shift_map_path)
            if shift_map:
                raise RuntimeError('unvalidated shift map reached vtable emitter')

            # Missing anchors must never be the anchor verifier's historical
            # soft-success path in a correctness build.
            if not os.path.isfile(anchor_path):
                raise RuntimeError(
                    'required vtable anchors are missing: {}'.format(anchor_path))
            _verify_anchors_or_exit(ver, vtable_structs, anchor_path)

        output_path = os.path.join(OUTPUT_DIR, fname)
        n_enums, n_structs = generate_script(
            enums, structs, vtable_structs, output_path,
            version=ver,
            symbols_json=symbols_json,
            fallback_symbols_json=fb_json,
            template_source=template_source,
            project_name='CommonLibF4',
            target_manifest=target_binding,
        )
        print(f'  {fname}: {n_enums} enums, {n_structs} structs')


if __name__ == '__main__':
    main()
