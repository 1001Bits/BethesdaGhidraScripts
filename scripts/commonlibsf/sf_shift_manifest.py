"""Versioned, binary-bound Starfield vtable shift-map schema."""
from __future__ import annotations

import hashlib
import csv
import gzip
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Optional, Sequence, Tuple


SCHEMA_VERSION = 3
LAYOUT_SCHEMA_VERSION = 2
ANCHOR_VERSION = (1, 16, 236, 0)


def normalize_version(version: Sequence[int]) -> Tuple[int, int, int, int]:
    parts = tuple(int(x) for x in version) + (0, 0, 0, 0)
    return parts[:4]


def version_token(version: Sequence[int]) -> str:
    return '-'.join(str(x) for x in normalize_version(version))


def map_path(refs_dir: os.PathLike, version: Sequence[int]) -> Path:
    # Compressed on purpose: a full Starfield map carries per-slot evidence for
    # ~233k slots and runs to ~111 MB as plain JSON, which GitHub refuses to
    # store at all.  gzip brings it to ~3 MB, in line with the layout CSVs that
    # already ship compressed.  Only the container changes; the document, and
    # therefore the semantic-rebuild check, is untouched.
    return Path(refs_dir) / 'shift_sf_{}.json.gz'.format(version_token(version))


def file_sha256(path: os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def layout_identity_path(layout_path: os.PathLike) -> Path:
    return Path(str(layout_path) + '.identity.json')


def read_json_maybe_gzip(path: os.PathLike) -> dict:
    """Read a JSON document, transparently decompressing a ``.gz`` container."""
    path = Path(path)
    if path.suffix == '.gz':
        with gzip.open(str(path), 'rt', encoding='utf-8') as fh:
            return json.load(fh)
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)


def _write_json_atomic(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp',
                                    dir=str(path.parent))
    try:
        payload = (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode('utf-8')
        with os.fdopen(fd, 'wb') as raw:
            if Path(path).suffix == '.gz':
                # mtime=0 and no stored filename: the artifact's own SHA-256 is
                # recorded elsewhere, so it must not change when only the clock
                # does.
                with gzip.GzipFile(filename='', mode='wb', fileobj=raw,
                                   mtime=0) as compressed:
                    compressed.write(payload)
            else:
                raw.write(payload)
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def write_layout_identity(layout_path: os.PathLike,
                          target_version: Sequence[int],
                          target_sha256: str,
                          program_path: str = '',
                          versionlib_path: Optional[os.PathLike] = None,
                          enumeration_method: str = '',
                          function_names_included: bool = False,
                          fingerprint_mode: str = 'none') -> dict:
    """Bind a layout artifact to the exact executable that produced it."""
    layout_path = Path(layout_path)
    if not layout_path.is_file():
        raise ValueError('cannot bind missing SF layout {}'.format(layout_path))
    sha = target_sha256.lower()
    if len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
        raise ValueError('invalid target SHA-256 for SF layout')
    doc = {
        'schema_version': LAYOUT_SCHEMA_VERSION,
        'artifact': layout_path.name,
        'layout_sha256': file_sha256(layout_path),
        'target_version': list(normalize_version(target_version)),
        'target_sha256': sha,
        'program_path': program_path,
        'function_names_included': bool(function_names_included),
        'fingerprint_mode': str(fingerprint_mode),
    }
    if versionlib_path is not None:
        versionlib_path = Path(versionlib_path)
        if not versionlib_path.is_file():
            raise ValueError('missing layout version library {}'.format(
                versionlib_path))
        doc['versionlib'] = versionlib_path.name
        doc['versionlib_sha256'] = file_sha256(versionlib_path)
    if enumeration_method:
        doc['enumeration_method'] = str(enumeration_method)
    _write_json_atomic(layout_identity_path(layout_path), doc)
    return doc


def _layout_evidence_columns(layout_path: Path) -> Tuple[bool, bool]:
    opener = gzip.open if str(layout_path).endswith('.gz') else open
    any_name = False
    any_fingerprint = False
    with opener(layout_path, 'rt', encoding='utf-8', newline='') as fh:
        reader = csv.DictReader(fh)
        fields = set(reader.fieldnames or [])
        if not {'func_name', 'fingerprint'} <= fields:
            raise ValueError('SF layout lacks name/fingerprint evidence columns')
        for row in reader:
            any_name = any_name or bool((row.get('func_name') or '').strip())
            any_fingerprint = any_fingerprint or bool(
                (row.get('fingerprint') or '').strip())
            if any_name and any_fingerprint:
                break
    return any_name, any_fingerprint


def load_layout_identity(layout_path: os.PathLike,
                         target_version: Sequence[int],
                         target_sha256: Optional[str] = None,
                         versionlib_path: Optional[os.PathLike] = None,
                         require_function_names_included: Optional[bool] = None,
                         require_fingerprint_mode: Optional[str] = None) -> dict:
    """Validate a layout's sidecar, content hash, version, and optional PE."""
    layout_path = Path(layout_path)
    identity_path = layout_identity_path(layout_path)
    with identity_path.open('r', encoding='utf-8') as fh:
        doc = json.load(fh)
    if doc.get('schema_version') != LAYOUT_SCHEMA_VERSION:
        raise ValueError('unsupported/missing SF layout identity schema')
    if doc.get('artifact') != layout_path.name:
        raise ValueError('SF layout identity names a different artifact')
    if doc.get('target_version') != list(normalize_version(target_version)):
        raise ValueError('SF layout identity has the wrong target version')
    bound_sha = str(doc.get('target_sha256', '')).lower()
    if (len(bound_sha) != 64 or
            any(character not in '0123456789abcdef' for character in bound_sha)):
        raise ValueError('SF layout identity has no target SHA-256')
    if target_sha256 is not None and bound_sha != target_sha256.lower():
        raise ValueError('SF layout was produced from another executable SHA-256')
    if not layout_path.is_file() or doc.get('layout_sha256') != file_sha256(layout_path):
        raise ValueError('SF layout content does not match its identity sidecar')
    if versionlib_path is not None:
        versionlib_path = Path(versionlib_path)
        if not versionlib_path.is_file():
            raise ValueError('exact SF layout version library is missing')
        if (doc.get('versionlib') != versionlib_path.name or
                doc.get('versionlib_sha256') != file_sha256(versionlib_path)):
            raise ValueError('SF layout enumeration version library changed')
    names_included = doc.get('function_names_included')
    fingerprint_mode = doc.get('fingerprint_mode')
    if not isinstance(names_included, bool):
        raise ValueError('SF layout identity has no function-name policy')
    if fingerprint_mode not in ('none', 'raw-bytes-32'):
        raise ValueError('SF layout identity has an invalid fingerprint mode')
    if (require_function_names_included is not None and
            names_included is not require_function_names_included):
        raise ValueError('SF layout function-name policy is unsafe for this role')
    if (require_fingerprint_mode is not None and
            fingerprint_mode != require_fingerprint_mode):
        raise ValueError('SF layout fingerprint policy is unsafe for this role')
    if (require_function_names_included is not None or
            require_fingerprint_mode is not None):
        any_name, any_fingerprint = _layout_evidence_columns(layout_path)
        if require_function_names_included is True and not any_name:
            raise ValueError('anchor SF layout contains no function-name evidence')
        if require_function_names_included is False and any_name:
            raise ValueError(
                'non-anchor SF layout contains self-confirming function names')
        if require_fingerprint_mode == 'raw-bytes-32' and not any_fingerprint:
            raise ValueError('SF layout contains no fingerprint evidence')
    return doc


def _rebuild_semantic_map(reference_layout: os.PathLike,
                          target_layout: os.PathLike,
                          target_version: Sequence[int],
                          reference_versionlib: Optional[os.PathLike] = None,
                          target_versionlib: Optional[os.PathLike] = None) -> dict:
    """Return the deterministic matcher result for two exact layouts.

    The rebuild must reproduce exactly what the builder did, so when the map
    was derived with Address Library ID matching the same translation has to be
    supplied here.  Both version libraries are SHA-256 bound by the caller, so
    recomputing from them keeps the check independent of the stored map.
    """
    core_dir = Path(__file__).resolve().parent.parent / 'core'
    if str(core_dir) not in sys.path:
        sys.path.insert(0, str(core_dir))
    from vtable_layout import load_csv
    from vtable_matcher import build_shift_map
    translation = None
    if reference_versionlib is not None and target_versionlib is not None:
        from versionlib_map import build_va_translation, read_versionlib
        translation = build_va_translation(
            read_versionlib(str(reference_versionlib)),
            read_versionlib(str(target_versionlib)))
    reference_label = 'sf'
    target_label = 'sf_' + version_token(target_version).replace('-', '_')
    return build_shift_map(
        load_csv(str(reference_layout), reference_label),
        load_csv(str(target_layout), target_label),
        translation).to_json()


def _map_uses_id_matching(doc: dict) -> bool:
    """True when the stored map carries Address Library ID evidence."""
    for section in ('vtables', 'classes'):
        tables = doc.get(section)
        if not isinstance(tables, dict):
            continue
        for table in tables.values():
            if not isinstance(table, dict):
                continue
            evidence = table.get('match_evidence')
            if not isinstance(evidence, dict):
                continue
            for item in evidence.values():
                if isinstance(item, dict) and \
                        item.get('method') == 'address_library_id':
                    return True
    return False


def _require_semantic_match(doc: dict, expected: dict,
                            had_versionlibs: bool = True) -> None:
    for key in ('reference', 'target', 'classes', 'vtables'):
        if doc.get(key) != expected.get(key):
            if not had_versionlibs and _map_uses_id_matching(doc):
                # Rebuilding without the version libraries reproduces only the
                # weaker fingerprint-only match, so the mismatch says nothing
                # about whether the stored map is honest.
                raise ValueError(
                    'SF shift map was derived with Address Library ID matching; '
                    'pass reference_versionlib and target_versionlib to verify it')
            raise ValueError(
                'SF shift map semantic content does not match bound layouts')


def load_validated(path: os.PathLike, target_version: Sequence[int],
                   target_sha256: str, reference_layout: Optional[os.PathLike] = None,
                   target_layout: Optional[os.PathLike] = None,
                   reference_versionlib: Optional[os.PathLike] = None,
                   target_versionlib: Optional[os.PathLike] = None) -> dict:
    """Load a shift map only when all available target identity fields match."""
    doc = read_json_maybe_gzip(path)
    if doc.get('schema_version') != SCHEMA_VERSION:
        raise ValueError('unsupported/missing SF shift schema in {}'.format(path))
    expected_version = list(normalize_version(target_version))
    if doc.get('reference_version') != list(ANCHOR_VERSION):
        raise ValueError('SF shift map has the wrong reference version')
    if doc.get('target_version') != expected_version:
        raise ValueError('SF shift target version {} != {}'.format(
            doc.get('target_version'), expected_version))
    if doc.get('target_sha256', '').lower() != target_sha256.lower():
        raise ValueError('SF shift map target SHA-256 does not match the executable')
    if not isinstance(doc.get('classes'), dict):
        raise ValueError('SF shift map contains no classes object')
    if reference_layout is not None:
        reference_identity = load_layout_identity(
            reference_layout, ANCHOR_VERSION,
            versionlib_path=reference_versionlib,
            require_function_names_included=True,
            require_fingerprint_mode='raw-bytes-32')
        actual = file_sha256(reference_layout)
        if doc.get('reference_layout_sha256') != actual:
            raise ValueError('SF reference vtable layout changed after map creation')
        if doc.get('reference_sha256') != reference_identity.get('target_sha256'):
            raise ValueError('SF shift map reference executable provenance changed')
    if target_layout is not None:
        load_layout_identity(
            target_layout, target_version, target_sha256,
            versionlib_path=target_versionlib,
            require_function_names_included=False,
            require_fingerprint_mode='raw-bytes-32')
        actual = file_sha256(target_layout)
        if doc.get('target_layout_sha256') != actual:
            raise ValueError('SF target vtable layout changed after map creation')
    # The layout hashes prove which observations the map claims to derive
    # from, but do not prove that the stored mapping is actually their
    # deterministic diff.  Rebuild the semantic map before accepting it so
    # an edited/high-coverage JSON cannot launder arbitrary slot mappings by
    # retaining the old identity fields.
    if reference_layout is not None and target_layout is not None:
        _require_semantic_match(
            doc, _rebuild_semantic_map(
                reference_layout, target_layout, target_version,
                reference_versionlib, target_versionlib),
            had_versionlibs=bool(reference_versionlib and target_versionlib))
    return doc


def bind_generated_map(path: os.PathLike, target_version: Sequence[int],
                       target_sha256: str, reference_layout: os.PathLike,
                       target_layout: os.PathLike,
                       reference_versionlib: Optional[os.PathLike] = None,
                       target_versionlib: Optional[os.PathLike] = None) -> dict:
    """Add target identity to build_shift_map.py output and replace atomically."""
    path = Path(path)
    doc = read_json_maybe_gzip(path)
    if not isinstance(doc.get('classes'), dict):
        raise ValueError('generated shift map contains no classes object')
    _require_semantic_match(
        doc, _rebuild_semantic_map(
            reference_layout, target_layout, target_version,
            reference_versionlib, target_versionlib),
        had_versionlibs=bool(reference_versionlib and target_versionlib))
    maps = doc.get('vtables') if isinstance(doc.get('vtables'), dict) \
        else doc['classes']
    matched = sum(len(item.get('ref_to_target', {}))
                  for item in maps.values() if isinstance(item, dict))
    unmatched = sum(len(item.get('unmatched_ref_slots', []))
                    for item in maps.values() if isinstance(item, dict))
    total = matched + unmatched
    critical = {'Actor', 'TESForm', 'PlayerCharacter'}
    missing_critical = [name for name in critical
                        if not isinstance(doc['classes'].get(name), dict)
                        or not doc['classes'][name].get('ref_to_target')]
    if (matched < 10000 or total <= 0 or matched / float(total) < 0.25 or
            missing_critical):
        raise ValueError(
            'generated SF shift map failed coverage validation: '
            'matched={} total={} missing critical={}'.format(
                matched, total, sorted(missing_critical)))
    reference_identity = load_layout_identity(
        reference_layout, ANCHOR_VERSION,
        require_function_names_included=True,
        require_fingerprint_mode='raw-bytes-32')
    load_layout_identity(
        target_layout, target_version, target_sha256,
        require_function_names_included=False,
        require_fingerprint_mode='raw-bytes-32')
    doc.update({
        'schema_version': SCHEMA_VERSION,
        'reference': 'sf',
        'target': 'sf_' + version_token(target_version).replace('-', '_'),
        'reference_version': list(ANCHOR_VERSION),
        'target_version': list(normalize_version(target_version)),
        'target_sha256': target_sha256.lower(),
        'reference_sha256': reference_identity['target_sha256'],
        'reference_layout_sha256': file_sha256(reference_layout),
        'target_layout_sha256': file_sha256(target_layout),
    })
    _write_json_atomic(path, doc)
    return doc


# ---------------------------------------------------------------------------
# Rebinding to a byte-equivalent executable
# ---------------------------------------------------------------------------

def layout_matches_executable(layout_path: os.PathLike, read, image_base: int,
                              limit: int = 20) -> Tuple[int, list]:
    """``(rows, problems)``: every layout row checked against an executable.

    ``read(rva, size)`` returns the executable's bytes (None outside it).
    A row holds when the qword at ``vtable_addr + 8 * slot`` is its
    ``func_addr`` and its fingerprint is the first bytes of that function.
    At most ``limit`` problems are listed (the count is still exact).
    """
    layout_path = Path(layout_path)
    opener = gzip.open if str(layout_path).endswith('.gz') else open
    rows = 0
    problems: list = []
    failed = 0
    with opener(layout_path, 'rt', encoding='utf-8', newline='') as fh:
        for row in csv.DictReader(fh):
            rows += 1
            try:
                vtable = int(row['vtable_addr'], 16) - image_base
                slot = int(row['slot'])
                expected = int(row['func_addr'], 16)
            except (KeyError, TypeError, ValueError):
                failed += 1
                problem = 'row {}: unreadable'.format(rows)
            else:
                raw = read(vtable + 8 * slot, 8)
                actual = int.from_bytes(raw, 'little') if raw and len(raw) == 8 else None
                fingerprint = (row.get('fingerprint') or '').replace(' ', '')
                problem = None
                if actual != expected:
                    problem = 'row {}: {} slot {} is {} not {}'.format(
                        rows, row.get('vtable_id'), slot,
                        None if actual is None else hex(actual), hex(expected))
                elif fingerprint:
                    want = bytes.fromhex(fingerprint)
                    if read(expected - image_base, len(want)) != want:
                        problem = 'row {}: {} slot {} fingerprint differs'.format(
                            rows, row.get('vtable_id'), slot)
                if problem:
                    failed += 1
            if problem and len(problems) < limit:
                problems.append(problem)
    if failed > len(problems):
        problems.append('... {} rows fail in total'.format(failed))
    return rows, problems


def rebind_equivalent_target(layout_path: os.PathLike, map_path: os.PathLike,
                             target_version: Sequence[int], target_sha256: str,
                             read, image_base: int, reference_layout: os.PathLike,
                             reference_versionlib: Optional[os.PathLike] = None,
                             target_versionlib: Optional[os.PathLike] = None,
                             program_path: str = '') -> dict:
    """Bind a target layout and its shift map to ANOTHER file of the same build.

    Steamless output is not byte-reproducible (one run keeps the dead
    ``.bind`` section, another strips it), so the executable a Ghidra program
    was imported from can differ from the one a layout was dumped from while
    every RVA and code byte is the same.  Only when every row of the layout
    holds in ``read`` (``layout_matches_executable``) are the identity
    sidecar and the map rebound -- through ``write_layout_identity`` and
    ``bind_generated_map``, which re-derive and re-validate the mapping.
    """
    rows, problems = layout_matches_executable(layout_path, read, image_base)
    if not rows or problems:
        raise ValueError('layout {} does not hold in the target: {}'.format(
            Path(layout_path).name, '; '.join(problems[:5]) or 'no rows'))
    with layout_identity_path(Path(layout_path)).open('r', encoding='utf-8') as fh:
        previous = json.load(fh)
    method = str(previous.get('enumeration_method') or 'unknown')
    old_sha = str(previous.get('target_sha256') or '')
    if old_sha and old_sha != target_sha256.lower():
        method = '{}; {} rows verified in {} (dumped from {})'.format(
            method.split('; ')[0], rows, target_sha256.lower()[:12], old_sha[:12])
    write_layout_identity(
        layout_path, target_version, target_sha256,
        program_path=program_path or str(previous.get('program_path') or ''),
        versionlib_path=target_versionlib, enumeration_method=method,
        function_names_included=bool(previous.get('function_names_included')),
        fingerprint_mode=str(previous.get('fingerprint_mode') or 'none'))
    doc = bind_generated_map(map_path, target_version, target_sha256, reference_layout,
                             layout_path, reference_versionlib=reference_versionlib,
                             target_versionlib=target_versionlib)
    return {'rows': rows, 'previous_sha256': old_sha, 'target_sha256': doc['target_sha256']}
