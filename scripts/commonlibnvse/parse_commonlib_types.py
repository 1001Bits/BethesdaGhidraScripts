#!/usr/bin/env python3
"""Parse xNVSE headers and generate a Ghidra import script for Fallout NV.

FNV is the odd one out: x86 (32-bit), no formal versionlib, no
CommonLib-style ``REL::ID`` macros.  Symbol sources, in priority order:

  1. ``addresses.scan_xnvse(...)``  hardcoded VAs scraped from xNVSE
     headers + .cpp (DEFINE_MEMBER_FN, typed-constant addresses, casted
     fn-pointer constants).
  2. ``refs/fnv_names.csv`` (optional)  per-name overrides / additions.
  3. clang AST + record-layouts on a small set of xNVSE entry headers
     for struct/enum types (best-effort: xNVSE uses pre-modern C++ and
     relies on Windows headers, so parse failures are expected and we
     fall back to labels-only).
  4. ``refs/fnv_type_layouts.json`` (reconstructed_types.py): reconstructed
     class layouts and enums; they fill empty stubs and add missing types,
     a real xNVSE layout is never replaced.
  5. Optional: enums, layouts, names, signatures and locals recovered from
     the Xbox debug builds' symbols (on by default; ``--no-debug-symbols``
     or ``BGS_FNV_DEBUG_SYMBOLS=0`` leaves all of it out, together with
     everything from the reconstructed tables whose origin is not known).

Output: ``ghidrascripts/CommonLibImport_FNV.py``.
"""

import json as _json
import os
import sys

SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(os.path.dirname(SCRIPT_DIR))
XNVSE_ROOT  = os.path.join(PROJECT_DIR, 'extern', 'xNVSE')
XNVSE_INCLUDE = os.path.join(XNVSE_ROOT, 'nvse')
XNVSE_NVSE_DIR = os.path.join(XNVSE_INCLUDE, 'nvse')
REFS_DIR    = os.path.join(SCRIPT_DIR, 'refs')
OUTPUT_DIR  = os.path.join(PROJECT_DIR, 'ghidrascripts')

# Entry header for type extraction.  We pick a "umbrella" header that
# pulls in the bulk of the game types; xNVSE doesn't have a single
# Starfield.h-style aggregate, so GameForms.h works as the closest
# equivalent (TESForm + all its subclasses).
ENTRY_HEADER = os.path.join(XNVSE_NVSE_DIR, 'GameForms.h')

sys.path.insert(0, SCRIPT_DIR)
sys.path.insert(0, os.path.join(os.path.dirname(SCRIPT_DIR), 'core'))

from addresses import collect_all as collect_xnvse_symbols
from paths import artifact, resolve_pc_target_binding


def _make_symbols(funcs, labels):
    """Convert addresses output into the SYMBOLS array.

    The script-side ``version_key`` map looks symbols up by the ``'fnv'``
    key (see scripts/core/ghidra_import_gen.py).
    """
    symbols = []
    seen = set()

    for f in funcs:
        full_name = ('{}::{}'.format(f['class_'], f['name'])
                     if f.get('class_') else f['name'])
        key = (full_name, 'func', f['rva'])
        if key in seen:
            continue
        seen.add(key)
        entry = {
            'n':   full_name,
            't':   'func',
            'sig': '',
            'fnv': f['rva'],
            'src': f.get('src', 'xNVSE'),
        }
        if f.get('verified_entry') is True:
            entry['verified_entry'] = True
        if f.get('confidence'):
            entry['confidence'] = f['confidence']
        symbols.append(entry)

    for l in labels:
        key = (l['name'], 'label', l['rva'])
        if key in seen:
            continue
        seen.add(key)
        symbols.append({
            'n':   l['name'],
            't':   'label',
            'sig': '',
            'fnv': l['rva'],
            'src': l.get('src', 'xNVSE'),
        })

    return symbols


def _try_clang_types(verbose=True):
    """Best-effort clang AST parse of xNVSE headers.

    xNVSE was written for a much older C++ standard and relies on
    Windows.h, FNV-specific macros (DEFINE_MEMBER_FN, NiTPointerMap,
    etc.), and an idiosyncratic include layout (everything is rooted at
    ``nvse/nvse/``).  We try ``-std=c++17`` first which matches xNVSE's
    actual buildable standard.

    Returns empty containers on any parse failure so the rest of the
    pipeline still produces a usable labels-only script.
    """
    if not os.path.isfile(ENTRY_HEADER):
        # Same fail-closed rule as a parse failure below: a missing header must
        # not ship a zero-type importer while the run looks successful.
        if os.environ.get('BGS_ALLOW_LABELS_ONLY') != '1':
            raise RuntimeError(
                'xNVSE entry header not found: {}; run `git submodule update '
                '--init` or set BGS_ALLOW_LABELS_ONLY=1 to emit a labels-only '
                'importer'.format(ENTRY_HEADER))
        if verbose:
            print('  xNVSE entry header not found: {}'.format(ENTRY_HEADER))
            print('  BGS_ALLOW_LABELS_ONLY=1: labels-only output '
                  '(no struct/enum types).')
        return {}, {}, {}, ''

    from clang_types import ToolchainMismatchError
    try:
        from clang_types import collect_types, _setup_include_paths
        from ghidra_import_gen import (
            build_vtable_structs,
            inject_vtable_fields,
            flatten_structs,
            apply_secondary_vtable_typing,
        )

        stub_dir   = os.path.join(os.path.dirname(SCRIPT_DIR), 'core', '_clang_stubs')
        parse_args = _setup_include_paths(XNVSE_INCLUDE, stub_dir,
                                          target_arch='x86')
        fnv_prelude = os.path.join(SCRIPT_DIR, '_fnv_clang_prelude.h')
        parse_args = ['-std=c++17', '-fms-compatibility',
                      '-fms-extensions', '-Wno-everything',
                      '-DBUILD_NVSE',
                      '-I' + XNVSE_ROOT,
                      '-include', fnv_prelude,
                      '-U_WIN64', '-U_M_X64',
                      '-D_WIN32', '-D_M_IX86'] + parse_args

        if verbose:
            print('Parsing xNVSE headers via clang AST...')
        enums, structs, template_source = collect_types(
            ENTRY_HEADER, XNVSE_NVSE_DIR, parse_args,
            verbose=verbose,
            root_namespace=None,           # xNVSE doesn't namespace its game types
            category_prefix='/xNVSE',
            target_arch='x86',
            allow_partial=False,
        )

        if verbose:
            print('Building vtable structs...')
        vtable_structs = build_vtable_structs(structs)
        inject_vtable_fields(structs, vtable_structs)
        flatten_structs(structs)
        apply_secondary_vtable_typing(structs)

        if verbose:
            print('  enums:    {}'.format(len(enums)))
            print('  structs:  {}'.format(len(structs)))
            print('  vtables:  {}'.format(len(vtable_structs)))
        return enums, structs, vtable_structs, template_source
    except ToolchainMismatchError:
        # An unpinned compiler must stop generation, not degrade it.
        raise
    except (Exception, SystemExit) as e:
        # clang_types.collect_types() calls sys.exit() when clang.exe
        # isn't on PATH, so catch SystemExit too.
        print('WARNING: xNVSE AST parse failed ({}: {})'.format(
            type(e).__name__, e))
        if os.environ.get('BGS_DEBUG_FNV'):
            import traceback
            traceback.print_exc()
        # Fail closed: a silent labels-only importer ships zero types while the
        # run looks successful.  Labels-only output must be asked for.
        if os.environ.get('BGS_ALLOW_LABELS_ONLY') != '1':
            raise RuntimeError(
                'xNVSE types could not be parsed; fix the headers or set '
                'BGS_ALLOW_LABELS_ONLY=1 to emit a labels-only importer') from e
        print('         BGS_ALLOW_LABELS_ONLY=1: labels-only output '
              '(no struct/enum types).')
        return {}, {}, {}, ''


def _merge_debug_symbol_types(enums, structs):
    """Merge enums and struct layouts from the Xbox debug builds' PDBs."""
    # 2a. PDB-derived enums (3.4k of them; clang produces ~40).  Merge
    # from all 4 PDBs (Debug + Retail + Release-Beta + Release-MemDebug),
    # first-win, WITHOUT clobbering xNVSE enums.
    pdb_enums_paths = [str(artifact(f'{n}_enums.json')) for n in (
        'Fallout_Debug', 'Fallout', 'Fallout_Release_Beta',
        'Fallout_Release_MemDebug')]
    pdb_enums_json = pdb_enums_paths[0]
    try:
        import json as _j
        n_added = 0
        n_total_members = 0
        for p in pdb_enums_paths:
            if not os.path.isfile(p):
                continue
            with open(p, encoding='utf-8') as fh:
                pdb_enums = _j.load(fh)
            for cls, en in pdb_enums.items():
                if cls in enums:
                    continue
                en['values'] = [tuple(v) for v in en.get('values', [])]
                enums[cls] = en
                n_added += 1
                n_total_members += len(en['values'])
        print('PDB enums merged (all 4 builds): {} added '
              '({} members)'.format(n_added, n_total_members))
    except Exception as e:
        print('WARNING: PDB enum merge failed: {}: {}'.format(
            type(e).__name__, e))

    # 2b. PDB-derived type layouts -- merge into structs from ALL 4 PDBs.
    # Debug build wins on collisions (most fields, best layouts); the
    # other builds add structs Debug didn't surface (different inlining
    # may expose types that were optimized away in Debug).
    pdb_types_json = str(artifact('Fallout_Debug_types.json'))
    pdb_extra_types = [str(artifact(f'{n}_types.json')) for n in (
        'Fallout', 'Fallout_Release_Beta', 'Fallout_Release_MemDebug')]
    if os.path.isfile(pdb_types_json):
        try:
            from pdb_types_to_pipeline import convert_pdb_types
            from pathlib import Path
            pdb_typedefs_json = str(artifact('Fallout_Debug_typedefs.json'))
            pdb_structs, n_skip, n_field = convert_pdb_types(
                Path(pdb_types_json),
                Path(pdb_enums_json) if os.path.isfile(pdb_enums_json) else None,
                Path(pdb_typedefs_json) if os.path.isfile(pdb_typedefs_json) else None)
            n_added = 0
            n_upgraded = 0
            for cls, st in pdb_structs.items():
                existing = structs.get(cls)
                if existing is None:
                    structs[cls] = st
                    n_added += 1
                    continue
                # Existing clang entry -- check if it has REAL field data
                ex_fields = existing.get('fields', [])
                non_vft = [f for f in ex_fields
                           if not f.get('name', '').startswith('__vftable')]
                if existing.get('size', 0) == 0 or not non_vft:
                    # Empty clang stub -- upgrade with PDB layout, but keep
                    # clang's class methods + vtable info if any
                    upgraded = dict(st)
                    upgraded['vmethods']         = existing.get('vmethods', {})
                    upgraded['methods']          = existing.get('methods', {})
                    upgraded['has_vtable']       = existing.get('has_vtable', False)
                    upgraded['bases']            = existing.get('bases', [])
                    upgraded['_overload_aliases'] = existing.get('_overload_aliases', {})
                    structs[cls] = upgraded
                    n_upgraded += 1
            print('PDB types merged (Debug): {} new + {} upgraded (skipped: {} '
                  'empty/anon, {} fields total in source)'.format(
                  n_added, n_upgraded, n_skip, n_field))

            # Pull NEW (not in Debug) structs from the other 3 PDBs.
            n_extra = 0
            for extra_path in pdb_extra_types:
                if not os.path.isfile(extra_path):
                    continue
                extra_structs, _, _ = convert_pdb_types(
                    Path(extra_path),
                    Path(pdb_enums_json) if os.path.isfile(pdb_enums_json) else None,
                    # Typedefs are build-independent; without them every
                    # alias-typed field degrades to bytes:N in the 3
                    # non-Debug builds' structs.
                    Path(pdb_typedefs_json) if os.path.isfile(pdb_typedefs_json) else None)
                for cls, st in extra_structs.items():
                    if cls in structs:
                        continue
                    structs[cls] = st
                    n_extra += 1
            print('PDB types merged (other 3 builds): {} new added'.format(n_extra))
        except Exception as e:
            print('WARNING: PDB type merge failed: {}: {}'.format(
                type(e).__name__, e))

    # 2c. After merging PDB inheritance into structs, re-run flatten to
    # cascade base-class fields into derived PDB types.  Without this,
    # the 5,645 PDB classes with bases would only show their own fields
    # in Ghidra, missing all inherited members.
    try:
        from ghidra_import_gen import flatten_structs as _flatten
        before = sum(1 for s in structs.values() if s['fields'])
        _flatten(structs)
        after = sum(1 for s in structs.values() if s['fields'])
        print('Post-PDB flatten: {} -> {} structs with field data'.format(
              before, after))
    except Exception as e:
        print('WARNING: post-PDB flatten failed: {}: {}'.format(
              type(e).__name__, e))


def main(argv=None):
    import argparse
    from pdb_naming import debug_symbols_enabled
    ap = argparse.ArgumentParser(description='Generate the Fallout NV import script.')
    ap.add_argument('--no-debug-symbols', action='store_true',
                    help='leave out everything recovered from the Xbox debug builds '
                         '(PDB enums, layouts, names, signatures, locals); same as '
                         'BGS_FNV_DEBUG_SYMBOLS=0')
    args = ap.parse_args(argv)
    debug_symbols = debug_symbols_enabled() and not args.no_debug_symbols

    print('=== xNVSE -> Ghidra import script (Fallout NV) ===')
    print('PROJECT_DIR     =', PROJECT_DIR)
    print('XNVSE_ROOT      =', XNVSE_ROOT)
    print('ENTRY_HEADER    =', ENTRY_HEADER)
    print('OUTPUT_DIR      =', OUTPUT_DIR)
    print('DEBUG_SYMBOLS   =', 'on' if debug_symbols else 'off')
    print()

    target_binary, target_lineage = resolve_pc_target_binding()
    print('TARGET_BINARY   =', target_binary)

    if not os.path.isdir(XNVSE_ROOT):
        print('ERROR: {} not found.  Run `git submodule update --init` first.'.format(
            XNVSE_ROOT))
        sys.exit(1)

    # 1. Symbol scan: xNVSE headers + optional CSV overlay
    func_syms, label_syms = collect_xnvse_symbols(
        XNVSE_ROOT, REFS_DIR, verbose=True)

    if not func_syms and not label_syms:
        print('ERROR: no symbols extracted from xNVSE.  Check that '
              '`extern/xNVSE/nvse/nvse/` is populated.')
        sys.exit(1)

    # 2. Type extraction via libclang (best-effort)
    enums, structs, vtable_structs, template_source = _try_clang_types(verbose=True)

    # 2a. Reconstructed layouts and enums; they only fill gaps.
    from reconstructed_types import merge_type_layouts
    merge_type_layouts(enums, structs, debug_symbols=debug_symbols)

    # 2b-2d. Enums and layouts from the Xbox debug builds' PDBs (optional).
    if debug_symbols:
        _merge_debug_symbol_types(enums, structs)
    else:
        print('Debug symbols: off -- no PDB enums, layouts, names, signatures '
              'or locals from the Xbox debug builds')

    # 3. Assemble SYMBOLS array.  Where xNVSE only declares a constant at a
    # function entry that a plugin wrapper names, the wrapper's method name
    # becomes the function's name (pdb_naming.promote_wrapper_names).  It is
    # listed ahead of every label, so the importer names the function before
    # the constant lands as a secondary label; xNVSE functions keep theirs.
    from pdb_naming import build_fallback_symbols, promote_wrapper_names
    fb_all = build_fallback_symbols(
        debug_symbols=debug_symbols,
        known_structs={name: st.get('size', 0) for name, st in structs.items()},
        known_enums={name: en.get('size', 4) for name, en in enums.items()})
    promoted = promote_wrapper_names(func_syms, label_syms, fb_all)
    symbols      = _make_symbols(promoted + func_syms, label_syms)
    symbols_json = _json.dumps(symbols, separators=(',', ':'))

    n_func  = sum(1 for s in symbols if s['t'] == 'func')
    n_label = sum(1 for s in symbols if s['t'] == 'label')
    print('\nSymbols: {} total ({} funcs, {} labels; {} wrapper names over '
          'xNVSE constants)'.format(len(symbols), n_func, n_label,
                                    len(promoted)))

    # 3b. PDB-derived fallback symbols (NVSE-known + Xbox dev-kit PDB) plus
    # CC0-1.0 fnv_decomp additions (D8; lowest priority, never overwrites).
    primary_addrs = {s['fnv'] for s in symbols if s.get('fnv')}
    fallback_symbols = [s for s in fb_all if s['a'] not in primary_addrs]
    try:
        from audit_fnv_decomp import load_fnv_decomp_extra
        fb_addrs = primary_addrs | {s['a'] for s in fallback_symbols if s.get('a')}
        extra_fnv = [
            dict(e, a=e['fnv']) for e in load_fnv_decomp_extra(REFS_DIR)
            if e['fnv'] not in fb_addrs
        ]
        if extra_fnv:
            fallback_symbols.extend(extra_fnv)
            print('  + CC0 fnv_decomp additions: {} ({} funcs, {} labels)'.format(
                len(extra_fnv),
                sum(1 for x in extra_fnv if x['t'] == 'func'),
                sum(1 for x in extra_fnv if x['t'] == 'label')))
    except Exception as _fnvd_exc:
        print('  WARNING: fnv_decomp extra merge skipped: {}'.format(_fnvd_exc))
    n_fb_func  = sum(1 for s in fallback_symbols if s['t'] == 'func')
    n_fb_label = sum(1 for s in fallback_symbols if s['t'] == 'label')
    print('Fallback symbols (PDB / NVSE-known / fnv_decomp, new only): {} total ({} funcs, {} labels)'.format(
        len(fallback_symbols), n_fb_func, n_fb_label))
    fallback_symbols_json = _json.dumps(fallback_symbols, separators=(',', ':'))

    # 4. Vtable anchor verification (only if we successfully parsed
    # vtables -- labels-only run skips this).  Fail closed if anchors disagree.
    if vtable_structs:
        from anchor_verifier import verify_or_exit as _verify
        _verify('fnv', vtable_structs,
                os.path.join(SCRIPT_DIR, 'anchors', 'fnv.csv'))
    else:
        print('Skipping vtable anchor verification: no vtable_structs '
              '(labels-only run).')

    # 4b. Named vtable structs for classes whose slot order is proven.  Added
    # after the anchor check, which covers the clang-derived vtables only.
    from reconstructed_types import merge_vtable_slots
    merge_vtable_slots(structs, vtable_structs, debug_symbols=debug_symbols)

    # 5. Generate the Ghidra Jython import script
    from ghidra_import_gen import generate_script
    output_path = os.path.join(OUTPUT_DIR, 'CommonLibImport_FNV.py')
    n_enums, n_structs = generate_script(
        enums, structs, vtable_structs,
        output_path,
        version='fnv',
        symbols_json=symbols_json,
        fallback_symbols_json=fallback_symbols_json,
        template_source=template_source,
        project_name='xNVSE',
        target_manifest=target_lineage,
        target_binary_path=(None if target_lineage else str(target_binary)),
    )
    print('\nWrote {}'.format(output_path))
    print('  {} enums, {} structs, {} vtable structs, {} symbols'.format(
        n_enums, n_structs, len(vtable_structs), len(symbols)))


if __name__ == '__main__':
    main()
