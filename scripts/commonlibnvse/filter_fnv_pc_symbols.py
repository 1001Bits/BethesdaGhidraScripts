#!/usr/bin/env python3
"""Drop fnv_pc_symbols.txt rows whose source line is not live release code.

fnv_pc_symbols.txt was scraped from xNVSE and JIP LN NVSE without reading
comments or preprocessor conditionals, so beside real runtime addresses it
carries GECK.exe addresses from ``#if EDITOR`` branches, debug-only and
``#if 0`` code, and breadcrumbs from comments and commented-out code.  Each
row records its origin as ``path:line``.

A row is *located* when its file exists in one of the given source trees and
its address appears as a hex literal on that line -- or, when the line has
drifted since the scrape, anywhere in that file; when the file itself was
renamed or removed, anywhere in the trees.  A located row is dropped
when none of its occurrences is live code in a release RUNTIME build:
blanked by extract_wrapper_targets.strip_source (comments, strings; asm
instructions count as code) or by its preprocessor (``#if EDITOR``,
``_DEBUG``, ``#if 0``, undefined feature switches).  A live ``#define`` is
code.  Rows that cannot be located are kept: missing source is not
evidence against them.

The file is rewritten in place (or to --out); its header is kept and a
FILTER block records the source trees and counts.  Kept rows are copied
byte for byte, so re-running is a no-op.

Run:
    python filter_fnv_pc_symbols.py extern/xNVSE JIP-LN-NVSE=<clone>
"""
from __future__ import annotations

import argparse
import bisect
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from extract_wrapper_targets import (RUNTIME_DEFINES, SourceRoot,
                                     identify_root, iter_sources, preprocess,
                                     read_source, strip_source)

REFS = Path(__file__).resolve().parent / 'refs'
_HEX = re.compile(r'0[xX]([0-9A-Fa-f]+)')

DROP_COMMENT = 'comment or string'
DROP_NOT_COMPILED = 'not compiled in a release RUNTIME build'
KEEP_LIVE = 'live code'
KEEP_UNLOCATED = 'source not located'


@dataclass
class _Source:
    raw: str
    stripped: str               # comments/strings blanked, asm kept
    code: str                   # additionally dead branches/directives blanked
    define_lines: set
    line_starts: List[int]


class SourceIndex:
    """Liveness of address literals in the supplied source trees."""

    def __init__(self, roots: Sequence[SourceRoot]):
        self.roots = list(roots)
        self._cache: Dict[Path, _Source] = {}
        self._by_va: Optional[Dict[int, List[Path]]] = None

    def files_mentioning(self, va: int) -> List[Path]:
        """Every tree file holding *va* as a hex literal (renamed sources)."""
        if self._by_va is None:
            self._by_va = {}
            for root in self.roots:
                for path in iter_sources(root.path, ('.git', '.github')):
                    for m in _HEX.finditer(read_source(path)):
                        files = self._by_va.setdefault(int(m.group(1), 16), [])
                        if path not in files:
                            files.append(path)
        return self._by_va.get(va, [])

    def candidates(self, rel: str) -> List[Path]:
        """Files a scraped ``path`` may name (xNVSE keeps ``nvse/nvse/``)."""
        rel = rel.replace('\\', '/').strip('/')
        if not rel or '..' in rel.split('/'):
            return []
        out = []
        for root in self.roots:
            for path in (root.path / rel, root.path / 'nvse' / rel):
                if path.is_file() and path not in out:
                    out.append(path)
        return out

    def source(self, path: Path) -> _Source:
        if path not in self._cache:
            raw = read_source(path)
            stripped = strip_source(raw, keep_asm=True)
            pre = preprocess(stripped, RUNTIME_DEFINES, raw)
            starts = [0] + [i + 1 for i, ch in enumerate(raw) if ch == '\n']
            self._cache[path] = _Source(raw, stripped, pre.code,
                                        pre.define_lines, starts)
        return self._cache[path]

    @staticmethod
    def _occurrences(src: _Source, va: int, line: Optional[int]) -> List[int]:
        if line is not None:
            if not 1 <= line <= len(src.line_starts):
                return []
            start = src.line_starts[line - 1]
            end = src.raw.find('\n', start)
            end = len(src.raw) if end < 0 else end
        else:
            start, end = 0, len(src.raw)
        return [m.start() for m in _HEX.finditer(src.raw, start, end)
                if int(m.group(1), 16) == va]

    @staticmethod
    def _live(src: _Source, pos: int) -> Tuple[bool, bool]:
        """(is code, is compiled) for the literal starting at *pos*."""
        if not src.stripped[pos].strip():
            return False, False
        if src.code[pos].strip():
            return True, True
        line = bisect.bisect_right(src.line_starts, pos) - 1
        return True, line in src.define_lines

    def verdict(self, va: int, rel: str, line: Optional[int]) -> str:
        files = self.candidates(rel)
        if not files:
            # The scraped file was renamed or removed since: judge the
            # address by every place the trees still mention it.
            files, line = self.files_mentioning(va), None
        found: List[Tuple[_Source, int]] = []
        for path in files:
            src = self.source(path)
            found += [(src, pos) for pos in self._occurrences(src, va, line)]
        if not found:
            # The line drifted since the scrape: any occurrence in the file.
            for path in files:
                src = self.source(path)
                found += [(src, pos) for pos in self._occurrences(src, va, None)]
        if not found:
            return KEEP_UNLOCATED
        states = [self._live(src, pos) for src, pos in found]
        if any(compiled for _code, compiled in states):
            return KEEP_LIVE
        if not any(code for code, _compiled in states):
            return DROP_COMMENT
        return DROP_NOT_COMPILED


def parse_row(line: str) -> Optional[Tuple[int, str, Optional[int]]]:
    """``0xVA|name|path:line`` -> (va, path, line); names may contain '|'."""
    parts = line.split('|')
    if len(parts) < 3:
        return None
    try:
        va = int(parts[0], 16)
    except ValueError:
        return None
    path, _, num = parts[-1].strip().rpartition(':')
    if not path:
        return va, '', None
    return va, path, int(num) if num.isdigit() else None


def filter_rows(lines: Sequence[str], index: SourceIndex
                ) -> Tuple[List[str], List[str], Counter]:
    """Split a symbols file into (header, kept rows, verdict counts)."""
    header: List[str] = []
    kept: List[str] = []
    counts: Counter = Counter()
    in_header = True
    for ln in lines:
        if ln.startswith('#') or not ln.strip():
            if in_header and not ln.startswith('# FILTER'):
                header.append(ln)
            continue
        in_header = False
        row = parse_row(ln)
        verdict = (index.verdict(*row) if row and row[1] else KEEP_UNLOCATED)
        counts[verdict] += 1
        if verdict in (KEEP_LIVE, KEEP_UNLOCATED):
            kept.append(ln)
    while header and not header[-1].strip():
        header.pop()
    return header, kept, counts


def write_filtered(path: Path, header: Sequence[str], kept: Sequence[str],
                   counts: Counter, roots: Sequence[SourceRoot]) -> None:
    dropped = counts[DROP_COMMENT] + counts[DROP_NOT_COMPILED]
    block = [
        '# FILTER=filter_fnv_pc_symbols.py: rows whose address (on its source'
        ' line, else anywhere in that file) is only in comments, strings or'
        ' code a release RUNTIME build does not compile are dropped; rows'
        ' whose source is not found are kept',
    ]
    for root in roots:
        note = ' (%s)' % root.commit_note if root.commit_note else ''
        block.append('# FILTER_SOURCE=%s|%s|%s%s' % (
            root.label, root.url or 'unknown', root.commit or 'unknown', note))
    block.append(
        '# FILTER_RESULT=dropped %d (%s %d, %s %d); kept %d (%s %d, %s %d)' % (
            dropped, DROP_COMMENT, counts[DROP_COMMENT],
            DROP_NOT_COMPILED, counts[DROP_NOT_COMPILED], len(kept),
            KEEP_LIVE, counts[KEEP_LIVE], KEEP_UNLOCATED,
            counts[KEEP_UNLOCATED]))
    lines = list(header) + block + [''] + list(kept)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')


def _parse_root(spec: str) -> SourceRoot:
    label, sep, path = spec.partition('=')
    if not sep:
        path, label = spec, Path(spec).resolve().name
    return SourceRoot(label, Path(path))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('roots', nargs='+', metavar='[LABEL=]DIR',
                    help='source trees the rows were scraped from')
    ap.add_argument('--in', dest='src', type=Path,
                    default=REFS / 'fnv_pc_symbols.txt')
    ap.add_argument('--out', type=Path, help='default: rewrite --in')
    args = ap.parse_args(argv)
    roots = []
    for spec in args.roots:
        root = _parse_root(spec)
        if not root.path.is_dir():
            ap.error('not a directory: %s' % root.path)
        roots.append(identify_root(root))
    lines = args.src.read_text(encoding='utf-8', errors='replace').splitlines()
    header, kept, counts = filter_rows(lines, SourceIndex(roots))
    out = args.out or args.src
    if counts[DROP_COMMENT] + counts[DROP_NOT_COMPILED] == 0 and \
            any(ln.startswith('# FILTER=') for ln in lines):
        print('No rows dropped; %s already filtered, left unchanged' % args.src)
        return 0
    write_filtered(out, header, kept, counts, roots)
    for verdict, n in counts.most_common():
        print('  %-42s %d' % (verdict, n))
    print('Wrote %s: %d rows kept' % (out, len(kept)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
