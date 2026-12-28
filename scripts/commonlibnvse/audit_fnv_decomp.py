#!/usr/bin/env python3
"""Cross-audit and ingest CC0-1.0 Fallout: New Vegas 1.4.0.525 symbols and
exact function boundaries from ``momusdigital/fnv_decomp``.

Compares all 68,657 byte-matched functions and external symbol references in
``fnv_decomp/build/units.json`` against our existing Xbox-PDB-derived FNV
reference tables under ``scripts/commonlibnvse/refs/`` and extracts every
genuinely NEW non-placeholder function/global name into:

  * ``scripts/commonlibnvse/refs/fnv_decomp_extra.csv``
  * ``scripts/commonlibnvse/refs/fnv_decomp_bounds.json.gz``

All emitted symbols are CC0-1.0 Public Domain and filtered through
``scripts/core/symbol_normalize.py`` (no ``FUN_``/``DAT_``/``sub_``/``fnvm_``
placeholders).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPT_DIR.parent.parent
CORE_DIR = REPO_DIR / "scripts" / "core"
REFS_DIR = SCRIPT_DIR / "refs"

if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

from binary_identity import inspect_pe  # noqa: E402
from symbol_normalize import (  # noqa: E402
    SteadyNormalizer,
    bare_qualified_name,
    has_decomp_wrapper,
    is_placeholder_symbol,
    strip_decomp_wrappers,
)

IMAGE_BASE_FNV = 0x400000
EXTRA_CSV = REFS_DIR / "fnv_decomp_extra.csv"
BOUNDS_FILE = REFS_DIR / "fnv_decomp_bounds.json.gz"
META_FILE = REFS_DIR / "fnv_decomp_meta.json"


def _find_llvm_undname() -> str:
    local = REPO_DIR / "tools" / "llvm" / "bin" / (
        "llvm-undname.exe" if os.name == "nt" else "llvm-undname"
    )
    if local.is_file():
        return str(local)
    found = shutil.which("llvm-undname")
    if found:
        return found
    raise FileNotFoundError("llvm-undname not found; run `python run.py setup`")


def _batch_demangle(symbols: Sequence[str], chunk_size: int = 4000) -> Dict[str, str]:
    if not symbols:
        return {}
    tool = _find_llvm_undname()
    unique = sorted(set(s for s in symbols if s and s.startswith("?")))
    out: Dict[str, str] = {}
    for start in range(0, len(unique), chunk_size):
        batch = unique[start:start + chunk_size]
        proc = subprocess.run(
            [tool],
            input="\n".join(batch) + "\n",
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            check=False,
        )
        lines = proc.stdout.splitlines()
        idx = 0
        for sym in batch:
            while idx < len(lines) and lines[idx].strip() != sym:
                idx += 1
            if idx + 1 < len(lines):
                dem = lines[idx + 1].strip()
                if dem and not dem.startswith("error:"):
                    out[sym] = dem
                idx += 2
    return out


def _existing_fnv_rvas(refs_dir: Path = REFS_DIR) -> Set[int]:
    """Collect every RVA already named across our existing FNV ref tables."""
    rvas: Set[int] = set()
    hex_re = re.compile(r"(?:0x)?([0-9a-fA-F]{4,8})")
    # Files whose addresses are already RVAs (never subtract IMAGE_BASE_FNV)
    rva_files = (
        "fnv_function_names.csv",
        "fnv_callgraph_names.csv",
        "fnv_constructor_names.csv",
        "fnv_ghidra_ctor_names.csv",
        "fnv_ghidra_dtor_names.csv",
        "fnv_data_labels.csv",
        "fnv_global_label_names.csv",
        "fnv_ghidra_global_names.csv",
        "fnv_string_xref_names.csv",
        "fnv_string_anchored.csv",
        "fnv_source_file_names.csv",
        "fnv_commonlib_vtable_methods.csv",
        "fnv_thunk_names.csv",
    )
    for fname in rva_files:
        p = refs_dir / fname
        if not p.is_file():
            continue
        is_rva = True
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                if s.startswith("#"):
                    if "ADDRESS_COORDINATE=VA" in s.upper():
                        is_rva = False
                    elif "ADDRESS_COORDINATE=RVA" in s.upper():
                        is_rva = True
                    continue
                first = s.split("|", 1)[0] if "|" in s else s.split(",", 1)[0]
                m = hex_re.fullmatch(first.strip())
                if not m:
                    continue
                val = int(m.group(1), 16)
                rva = val if is_rva else (val - IMAGE_BASE_FNV)
                if rva > 0:
                    rvas.add(rva)
    return rvas


_SYNTHETIC_FNV_RE = re.compile(
    r"(?:^|::)(?:_?FUN_|_?DAT_|sub_|unk_|loc_|\$SG\d+|"
    r"[A-Z]\d{1,4}(?:$|::)|"
    r"[0-9A-F]{5,}[A-Za-z]|"
    r"g_0[01][0-9a-fA-F]{5,}|"
    r"fnv(?:Float|Double|Int|UInt|Str|Data|Const|Global|Table|Ptr|Arr)_|"
    r"(?:original)?[Rr]untime(?:Callback|Float|Int|Init|Setting|Var|Static)|"
    r"Owner_[0-9a-fA-F]{5,}|Limit\d+|"
    r"BaseDtorCls|SaveLoadElem[A-Z]|Struct_[0-9A-Fa-f]+|Class_[0-9A-Fa-f]+)"
)


def _is_clean_fnv_name(name: str) -> bool:
    if not name or is_placeholder_symbol(name) or "`" in name:
        return False
    if name in ("void", "int", "float", "double", "bool", "char", "unsigned"):
        return False
    if _SYNTHETIC_FNV_RE.search(name):
        return False
    if re.search(r"_(?:00|01)[0-9a-fA-F]{6}\b", name):
        return False
    if re.search(r"_[0-9a-fA-F]{6}(?:$|::)", name):
        return False
    return True


def _classify_rva_in_pe(manifest: Optional[dict], rva: int) -> Optional[str]:
    if manifest is None:
        return "func"
    for sec in manifest.get("sections", ()):
        start = int(sec["rva"])
        span = max(int(sec["virtual_size"]), int(sec["raw_size"]))
        if start <= rva < start + span:
            return "func" if sec.get("executable") else "label"
    return None


def audit_and_extract(
    repo_dir: Path,
    out_dir: Path = REFS_DIR,
    pe_path: Optional[Path] = None,
) -> Dict[str, int]:
    """Cross-audit ``momusdigital/fnv_decomp`` and write genuinely new CC0 symbols."""
    repo_dir = Path(repo_dir)
    out_dir = Path(out_dir)
    units_path = repo_dir / "build" / "units.json"
    if not units_path.is_file():
        raise FileNotFoundError(f"missing build/units.json in {repo_dir}")

    commit = "unknown"
    try:
        commit = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        pass

    manifest = inspect_pe(str(pe_path), include_sha256=False) if pe_path and pe_path.is_file() else None
    raw = json.loads(units_path.read_text(encoding="utf-8"))
    units = raw if isinstance(raw, list) else raw.get("units", ())

    steady = SteadyNormalizer()
    all_bounds: Dict[int, int] = {}
    decomp_funcs: Dict[int, Tuple[int, str]] = {}
    decomp_syms: Dict[int, str] = {}

    for u in units:
        for fn in u.get("functions", ()):
            va = int(fn["address"], 16)
            rva = va - IMAGE_BASE_FNV
            if rva <= 0:
                continue
            size = int(fn.get("size", 0))
            all_bounds[rva] = max(all_bounds.get(rva, 0), size)
            sym = steady(str(fn.get("symbol") or ""))
            if not is_placeholder_symbol(sym) and not has_decomp_wrapper(sym):
                decomp_funcs.setdefault(rva, (size, sym))
        for raw_sym, raw_addr in u.get("symbols", {}).items():
            sym = steady(str(raw_sym))
            if is_placeholder_symbol(sym) or has_decomp_wrapper(sym):
                continue
            addrs = raw_addr if isinstance(raw_addr, list) else [raw_addr]
            for a in addrs:
                if not isinstance(a, str):
                    continue
                try:
                    rva = int(a, 16) - IMAGE_BASE_FNV
                except ValueError:
                    continue
                if rva > 0:
                    decomp_syms.setdefault(rva, sym)

    for rva, sym in list(decomp_syms.items()):
        if rva in all_bounds:
            if rva not in decomp_funcs and not sym.startswith("??_7"):
                decomp_funcs[rva] = (all_bounds[rva], sym)
            del decomp_syms[rva]

    existing = _existing_fnv_rvas(out_dir)
    all_mangled = [s for _, s in decomp_funcs.values()] + list(decomp_syms.values())
    demangled = _batch_demangle(all_mangled)

    extra_rows = []
    seen_names: Set[str] = set()
    n_existing_overlap = 0
    for rva in sorted(decomp_funcs):
        if rva in existing:
            n_existing_overlap += 1
            continue
        size, sym = decomp_funcs[rva]
        sec_kind = _classify_rva_in_pe(manifest, rva)
        if sec_kind != "func":
            continue
        if sym.startswith("?"):
            dem = demangled.get(sym, "")
            name = bare_qualified_name(strip_decomp_wrappers(dem))
        else:
            dem = sym
            name = strip_decomp_wrappers(sym)
        if not _is_clean_fnv_name(name):
            continue
        if name in seen_names:
            continue
        seen_names.add(name)
        extra_rows.append((f"0x{rva:x}", "func", name, dem, sym))

    for rva in sorted(decomp_syms):
        if rva in existing:
            n_existing_overlap += 1
            continue
        sym = decomp_syms[rva]
        sec_kind = _classify_rva_in_pe(manifest, rva)
        if sec_kind != "label":
            continue
        if sym.startswith("??_7"):
            continue  # vtables handled by RTTI pass
        if sym.startswith("?"):
            dem = demangled.get(sym, "")
            name = bare_qualified_name(strip_decomp_wrappers(dem))
        else:
            dem = sym
            name = strip_decomp_wrappers(sym)
        if not _is_clean_fnv_name(name):
            continue
        if name in seen_names:
            continue
        seen_names.add(name)
        extra_rows.append((f"0x{rva:x}", "label", name, dem, sym))

    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / EXTRA_CSV.name).open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["rva", "kind", "name", "prototype", "mangled"])
        w.writerows(extra_rows)

    bounds_list = [[rva, all_bounds[rva]] for rva in sorted(all_bounds)]
    with gzip.open(out_dir / BOUNDS_FILE.name, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "schema": 1,
                "source": "momusdigital/fnv_decomp",
                "commit": commit,
                "license": "CC0-1.0",
                "image_base": IMAGE_BASE_FNV,
                "count": len(bounds_list),
                "bounds": bounds_list,
            },
            gz,
            separators=(",", ":"),
        )

    stats = {
        "commit": commit,
        "total_bounds": len(bounds_list),
        "decomp_named_funcs": len(decomp_funcs),
        "decomp_named_syms": len(decomp_syms),
        "existing_overlap": n_existing_overlap,
        "new_funcs": sum(1 for r in extra_rows if r[1] == "func"),
        "new_labels": sum(1 for r in extra_rows if r[1] == "label"),
    }
    (out_dir / META_FILE.name).write_text(
        json.dumps(stats, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"fnv_decomp audit: bounds={stats['total_bounds']:,}, "
        f"decomp_named={stats['decomp_named_funcs']:,}f/{stats['decomp_named_syms']:,}s, "
        f"overlap={stats['existing_overlap']:,}, "
        f"NEW={stats['new_funcs']:,}f/{stats['new_labels']:,}l"
    )
    return stats


def load_fnv_decomp_extra(refs_dir: Path = REFS_DIR) -> List[Dict[str, object]]:
    """Load extra CC0 ``fnv_decomp`` symbols for ``parse_commonlib_types.py``."""
    p = Path(refs_dir) / EXTRA_CSV.name
    if not p.is_file():
        return []
    out: List[Dict[str, object]] = []
    with p.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            try:
                rva = int(row["rva"], 16)
            except (KeyError, ValueError):
                continue
            name = (row.get("name") or "").strip()
            if not name or rva <= 0:
                continue
            out.append({
                "n": name,
                "t": (row.get("kind") or "func").strip(),
                "sig": (row.get("prototype") or "").strip(),
                "fnv": rva,
                "src": "fnv_decomp-cc0",
            })
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True, help="Path to momusdigital/fnv_decomp checkout")
    ap.add_argument("--out-dir", default=str(REFS_DIR))
    ap.add_argument("--pe", default=str(REPO_DIR / "exes" / "fnv" / "og" / "FalloutNV.exe"))
    args = ap.parse_args(argv)
    audit_and_extract(Path(args.repo), Path(args.out_dir), Path(args.pe) if args.pe else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
