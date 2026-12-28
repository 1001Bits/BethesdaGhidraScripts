#!/usr/bin/env python3
"""Extract and load CC0-1.0 Fallout 4 1.10.163 symbols, prototypes, function
boundaries, and third-party library metadata from ``momusdigital/f4_decomp``.

Artifacts written under ``scripts/commonlibf4/refs/`` (all CC0-1.0):
  * ``f4_decomp_tier1.tsv.gz``       -- clean unwrapped global C++ functions &
                                        data/vtable symbols (zero f4m_ wrappers)
  * ``f4_decomp_pdb_staging.tsv.gz`` -- staging Class::Method & vtable symbols
                                        STRICTLY filtered to .cpp units carrying
                                        ``// src:`` PDB/RTTI provenance
  * ``f4_decomp_third_party.json``   -- compiler-identified 3rd-party library
                                        ranges (vs2005 DXAudio, vs2008 nvapi,
                                        vs2010 zlib/libpng/PCRE/expat)
  * ``f4_decomp_og_bounds.json.gz``  -- exact (rva, size) boundaries for all
                                        ~270k Fallout 4 1.10.163 functions
  * ``f4_decomp_meta.json``          -- pinned upstream commit, license, counts,
                                        and 16-probe ``.text`` image_check spec

Also provides ``build-og-json`` to generate a public-domain
``fallout4_og_funcs.json`` directly consumable by ``apply_og_names.py``
(replacing the previously required private IDA dump).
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
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPT_DIR.parent.parent
CORE_DIR = REPO_DIR / "scripts" / "core"
REFS_DIR = SCRIPT_DIR / "refs"

if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))
_SF_DIR = REPO_DIR / "scripts" / "commonlibsf"
if str(_SF_DIR) not in sys.path:
    sys.path.append(str(_SF_DIR))

from pe_layout import attach_section, x64_runtime_function_starts  # noqa: E402
from symbol_normalize import (  # noqa: E402
    SteadyNormalizer,
    bare_qualified_name,
    has_decomp_wrapper,
    is_placeholder_symbol,
    strip_decomp_wrappers,
)

IMAGE_BASE_OG = 0x140000000
LEGACY_ID_LIMIT = 1600000

TIER1_FILE = REFS_DIR / "f4_decomp_tier1.tsv.gz"
STAGING_FILE = REFS_DIR / "f4_decomp_pdb_staging.tsv.gz"
THIRD_PARTY_FILE = REFS_DIR / "f4_decomp_third_party.json"
BOUNDS_FILE = REFS_DIR / "f4_decomp_og_bounds.json.gz"
META_FILE = REFS_DIR / "f4_decomp_meta.json"

_SRC_PROVENANCE_RE = re.compile(
    r"//\s*src:\s*(.+)$", re.IGNORECASE | re.MULTILINE
)
_AUTHORITATIVE_SRC_RE = re.compile(
    r"\b(?:PC_PDB|PDB|RTTI|CommonLib|F4SE|Havok|Scaleform|nvapi|zlib|libpng|pcre|expat)\b",
    re.IGNORECASE,
)
_THIRD_PARTY_LABELS = {
    "vs2005": "DirectXAudio (MSVC 2005 SP1)",
    "vs2008": "NVIDIA nvapi (MSVC 2008 SP1)",
    "vs2010": "zlib/libpng/PCRE/expat (MSVC 2010)",
}


def _find_llvm_undname() -> str:
    env = os.environ.get("BGS_LLVM_UNDNAME")
    if env and os.path.isfile(env):
        return env
    local = REPO_DIR / "tools" / "llvm" / "bin" / (
        "llvm-undname.exe" if os.name == "nt" else "llvm-undname"
    )
    if local.is_file():
        return str(local)
    found = shutil.which("llvm-undname")
    if found:
        return found
    raise FileNotFoundError(
        "llvm-undname not found; run `python run.py setup` to install pinned LLVM"
    )


def _batch_demangle(symbols: Sequence[str], chunk_size: int = 4000) -> Dict[str, str]:
    """Demangle MSVC mangled symbols via ``llvm-undname`` in fast chunks."""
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
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        lines = proc.stdout.splitlines()
        # llvm-undname outputs: <mangled>\n<demangled>\n<blank>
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


def _scan_source_provenance(repo_dir: Path) -> Dict[str, str]:
    """Scan ``src/**/*.cpp`` headers for ``// src:`` provenance lines."""
    provenance: Dict[str, str] = {}
    src_root = repo_dir / "src"
    if not src_root.is_dir():
        return provenance
    for cpp in src_root.rglob("*.cpp"):
        try:
            with cpp.open("r", encoding="utf-8", errors="replace") as fh:
                head = "".join(fh.readline() for _ in range(40))
        except OSError:
            continue
        hits = [m.group(1).strip() for m in _SRC_PROVENANCE_RE.finditer(head)]
        if hits:
            rel = cpp.relative_to(repo_dir).as_posix()
            provenance[rel] = " | ".join(hits[:2])[:180]
    return provenance


def _is_authoritative_provenance(prov: str) -> bool:
    return bool(prov and _AUTHORITATIVE_SRC_RE.search(prov))


def _is_scoped_mangled(mangled: str) -> bool:
    """True when an MSVC mangled symbol belongs to a class/namespace scope."""
    clean = strip_decomp_wrappers(mangled)
    if not clean.startswith("?"):
        return False
    if clean.startswith(("??_7", "??0", "??1")):
        return True
    head = clean.split("@@", 1)[0].lstrip("?")
    parts = [p for p in head.split("@") if p]
    return len(parts) >= 2


def _clean_display_name(raw_sym: str, demangled_map: Dict[str, str]) -> Tuple[Optional[str], str]:
    """Return ``(clean_qualified_name, clean_prototype)`` for a symbol."""
    if not raw_sym:
        return None, ""
    if raw_sym.startswith("?"):
        dem = demangled_map.get(raw_sym, "")
        if not dem:
            return None, ""
        dem_clean = strip_decomp_wrappers(dem)
        bare = bare_qualified_name(dem_clean)
        if not bare or is_placeholder_symbol(bare):
            return None, ""
        # Drop Ghidra/MSVC compiler-generated RTTI/string/guard helper noise
        if any(bad in bare for bad in ("`string'", "`RTTI ", "`vftable'", "`vbtable'")):
            if raw_sym.startswith("??_7"):
                # Keep vtable class name as VTABLE_<Class>
                m = re.search(r"for\s+'([^']+)'", dem_clean)
                cls = m.group(1) if m else bare.replace("::`vftable'", "").strip()
                cls = strip_decomp_wrappers(cls)
                return ("VTABLE_" + cls) if cls else None, dem_clean
            return None, ""
        return bare, dem_clean
    cleaned = strip_decomp_wrappers(raw_sym)
    if not cleaned or is_placeholder_symbol(cleaned):
        return None, ""
    return cleaned, cleaned


def build_from_checkout(repo_dir: Path, out_dir: Path = REFS_DIR) -> Dict[str, object]:
    """Build all CC0 reference artifacts from a local ``momusdigital/f4_decomp`` tree."""
    repo_dir = Path(repo_dir)
    out_dir = Path(out_dir)
    units_dir = repo_dir / "build" / "units"
    if not units_dir.is_dir():
        raise FileNotFoundError(f"missing build/units in {repo_dir}")

    commit = "unknown"
    try:
        commit = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        pass

    image_check_path = repo_dir / "build" / "image_check.json"
    image_check = (
        json.loads(image_check_path.read_text(encoding="utf-8"))
        if image_check_path.is_file() else {}
    )

    print("  Scanning src/ for // src: provenance comments ...")
    src_prov = _scan_source_provenance(repo_dir)
    auth_files = sum(1 for v in src_prov.values() if _is_authoritative_provenance(v))
    print(f"  Found // src: comments in {len(src_prov):,} files ({auth_files:,} authoritative PDB/RTTI)")

    steady = SteadyNormalizer()
    all_bounds: Dict[int, int] = {}
    tier1_funcs: Dict[int, Tuple[int, str, str, str]] = {}     # rva -> (size, sym, compiler, prov)
    tier1_data: Dict[int, Tuple[str, str, str]] = {}           # rva -> (kind, sym, prov)
    staging_funcs: Dict[int, Tuple[int, str, str, str]] = {}   # rva -> (size, sym, compiler, prov)
    staging_vtables: Dict[int, Tuple[str, str]] = {}           # rva -> (sym, prov)
    third_party_funcs: Dict[str, List[Tuple[int, int, str]]] = {
        k: [] for k in _THIRD_PARTY_LABELS
    }

    unit_files = sorted(units_dir.glob("*.json"))
    for uf in unit_files:
        payload = json.loads(uf.read_text(encoding="utf-8"))
        for u in payload.get("units", ()):
            src_rel = u.get("source", "")
            compiler = u.get("compiler", "vs2012")
            prov = src_prov.get(src_rel, "")
            is_auth = _is_authoritative_provenance(prov)

            for fn in u.get("functions", ()):
                va = int(fn["address"], 16)
                rva = va - IMAGE_BASE_OG
                if rva <= 0:
                    continue
                size = int(fn.get("size", 0))
                all_bounds[rva] = max(all_bounds.get(rva, 0), size)
                sym = steady(str(fn.get("symbol") or ""))

                if compiler in third_party_funcs:
                    third_party_funcs[compiler].append((rva, size, sym))

                if is_placeholder_symbol(sym):
                    continue
                if not has_decomp_wrapper(sym):
                    tier1_funcs[rva] = (size, sym, compiler, prov or "f4_decomp-global")
                elif is_auth and _is_scoped_mangled(sym):
                    staging_funcs.setdefault(rva, (size, sym, compiler, prov))

            for raw_sym, raw_addr in u.get("symbols", {}).items():
                sym = steady(str(raw_sym))
                if is_placeholder_symbol(sym):
                    continue
                addrs = raw_addr if isinstance(raw_addr, list) else [raw_addr]
                for a in addrs:
                    if not isinstance(a, str):
                        continue
                    try:
                        rva = int(a, 16) - IMAGE_BASE_OG
                    except ValueError:
                        continue
                    if rva <= 0:
                        continue
                    if not has_decomp_wrapper(sym):
                        kind = "vtable" if sym.startswith("??_7") else "sym"
                        tier1_data.setdefault(rva, (kind, sym, "f4_decomp-symmap"))
                    elif sym.startswith("??_7") and is_auth:
                        staging_vtables.setdefault(rva, (sym, prov))

    # Promote clean Tier-1 symbol-table entries that land on known function starts
    for rva, (kind, sym, prov) in list(tier1_data.items()):
        if rva in all_bounds:
            if rva not in tier1_funcs and kind != "vtable":
                tier1_funcs[rva] = (all_bounds[rva], sym, "vs2012", prov)
            del tier1_data[rva]

    # Remove Tier-1 addresses from Tier-2 staging so tiers stay disjoint
    for rva in list(staging_funcs):
        if rva in tier1_funcs:
            del staging_funcs[rva]
    for rva in list(staging_vtables):
        if rva in tier1_data or rva in tier1_funcs:
            del staging_vtables[rva]

    # Collect every mangled symbol for one fast batch demangle
    to_demangle = (
        [v[1] for v in tier1_funcs.values()]
        + [v[1] for v in tier1_data.values()]
        + [v[1] for v in staging_funcs.values()]
        + [v[0] for v in staging_vtables.values()]
    )
    print(f"  Demangling {len(set(to_demangle)):,} unique MSVC symbols via llvm-undname ...")
    demangled_map = _batch_demangle(to_demangle)

    out_dir.mkdir(parents=True, exist_ok=True)

    # Write Tier 1 TSV.GZ
    tier1_rows = []
    for rva in sorted(tier1_funcs):
        size, sym, compiler, prov = tier1_funcs[rva]
        name, proto = _clean_display_name(sym, demangled_map)
        if not name:
            continue
        tier1_rows.append((f"0x{rva:x}", size, "func", sym, name, proto, compiler, prov))
    for rva in sorted(tier1_data):
        kind, sym, prov = tier1_data[rva]
        name, proto = _clean_display_name(sym, demangled_map)
        if not name:
            continue
        out_kind = "label"
        tier1_rows.append((f"0x{rva:x}", 0, out_kind, sym, name, proto, "vs2012", prov))

    with gzip.open(out_dir / TIER1_FILE.name, "wt", encoding="utf-8", newline="") as gz:
        w = csv.writer(gz, delimiter="\t", lineterminator="\n")
        w.writerow(["rva", "size", "kind", "mangled", "name", "prototype", "compiler", "provenance"])
        w.writerows(tier1_rows)

    # Write Tier 2 PDB-provenance staging TSV.GZ
    staging_rows = []
    for rva in sorted(staging_funcs):
        size, sym, compiler, prov = staging_funcs[rva]
        name, proto = _clean_display_name(sym, demangled_map)
        if not name or "::" not in name:
            continue
        staging_rows.append((f"0x{rva:x}", size, "func", sym, name, proto, compiler, prov))
    for rva in sorted(staging_vtables):
        sym, prov = staging_vtables[rva]
        name, proto = _clean_display_name(sym, demangled_map)
        if not name:
            continue
        staging_rows.append((f"0x{rva:x}", 0, "label", sym, name, proto, "vs2012", prov))

    with gzip.open(out_dir / STAGING_FILE.name, "wt", encoding="utf-8", newline="") as gz:
        w = csv.writer(gz, delimiter="\t", lineterminator="\n")
        w.writerow(["rva", "size", "kind", "mangled", "name", "prototype", "compiler", "provenance"])
        w.writerows(staging_rows)

    # Write D6 third-party library ranges
    tp_payload = {
        "schema": 1,
        "source": "momusdigital/f4_decomp",
        "commit": commit,
        "license": "CC0-1.0",
        "target": "Fallout 4 PC 1.10.163",
        "image_base": hex(IMAGE_BASE_OG),
        "libraries": {},
    }
    for comp, items in third_party_funcs.items():
        if not items:
            continue
        items.sort(key=lambda x: x[0])
        # Coalesce contiguous/nearby function ranges (gap <= 0x1000) into blocks
        ranges = []
        cur_lo = items[0][0]
        cur_hi = items[0][0] + items[0][1]
        cur_n = 1
        for rva, sz, _ in items[1:]:
            if rva <= cur_hi + 0x1000:
                cur_hi = max(cur_hi, rva + sz)
                cur_n += 1
            else:
                ranges.append({"start_rva": hex(cur_lo), "end_rva": hex(cur_hi), "functions": cur_n})
                cur_lo, cur_hi, cur_n = rva, rva + sz, 1
        ranges.append({"start_rva": hex(cur_lo), "end_rva": hex(cur_hi), "functions": cur_n})
        tp_payload["libraries"][comp] = {
            "label": _THIRD_PARTY_LABELS[comp],
            "function_count": len(items),
            "min_rva": hex(items[0][0]),
            "max_rva": hex(items[-1][0] + items[-1][1]),
            "ranges": ranges,
        }
    (out_dir / THIRD_PARTY_FILE.name).write_text(
        json.dumps(tp_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    # Write D4 exact OG function bounds (compact [[rva, size], ...] list)
    bounds_list = [[rva, all_bounds[rva]] for rva in sorted(all_bounds)]
    with gzip.open(out_dir / BOUNDS_FILE.name, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "schema": 1,
                "source": "momusdigital/f4_decomp",
                "commit": commit,
                "license": "CC0-1.0",
                "image_base": IMAGE_BASE_OG,
                "count": len(bounds_list),
                "bounds": bounds_list,
            },
            gz,
            separators=(",", ":"),
        )

    t1_f = sum(1 for r in tier1_rows if r[2] == "func")
    t1_l = sum(1 for r in tier1_rows if r[2] == "label")
    st_f = sum(1 for r in staging_rows if r[2] == "func")
    st_l = sum(1 for r in staging_rows if r[2] == "label")
    meta = {
        "schema": 1,
        "source": "https://github.com/momusdigital/f4_decomp",
        "commit": commit,
        "license": "CC0-1.0",
        "target": "Fallout 4 PC 1.10.163",
        "image_base": hex(IMAGE_BASE_OG),
        "counts": {
            "og_total_bounds": len(bounds_list),
            "tier1_funcs": t1_f,
            "tier1_labels": t1_l,
            "pdb_staging_funcs": st_f,
            "pdb_staging_labels": st_l,
            "third_party_funcs": sum(len(v) for v in third_party_funcs.values()),
        },
        "image_check": image_check,
    }
    (out_dir / META_FILE.name).write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"  Wrote CC0 f4_decomp refs: Tier1={t1_f:,}f/{t1_l:,}l, "
        f"PDB-staging={st_f:,}f/{st_l:,}l, bounds={len(bounds_list):,}, "
        f"third_party={meta['counts']['third_party_funcs']:,}"
    )
    return meta


def _load_tsv_gz(path: Path) -> List[Dict[str, object]]:
    if not path.is_file():
        return []
    rows: List[Dict[str, object]] = []
    with gzip.open(path, "rt", encoding="utf-8", newline="") as gz:
        reader = csv.DictReader(gz, delimiter="\t")
        for row in reader:
            try:
                rva = int(row["rva"], 16)
                size = int(row.get("size") or 0)
            except (KeyError, ValueError):
                continue
            rows.append({
                "rva": rva,
                "size": size,
                "kind": row.get("kind", "func"),
                "mangled": row.get("mangled", ""),
                "name": row.get("name", ""),
                "prototype": row.get("prototype", ""),
                "compiler": row.get("compiler", "vs2012"),
                "provenance": row.get("provenance", ""),
            })
    return rows


def load_tier1_entries(refs_dir: Path = REFS_DIR) -> List[Dict[str, object]]:
    return _load_tsv_gz(Path(refs_dir) / TIER1_FILE.name)


def load_pdb_staging_entries(refs_dir: Path = REFS_DIR) -> List[Dict[str, object]]:
    return _load_tsv_gz(Path(refs_dir) / STAGING_FILE.name)


def load_third_party_ranges(refs_dir: Path = REFS_DIR) -> Dict[str, object]:
    p = Path(refs_dir) / THIRD_PARTY_FILE.name
    if not p.is_file():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def classify_third_party_rva(rva: int, tp_data: Optional[Dict[str, object]] = None) -> Optional[str]:
    """Return third-party library label for an OG 1.10.163 RVA, or None."""
    data = tp_data if tp_data is not None else load_third_party_ranges()
    for comp, info in (data.get("libraries") or {}).items():
        for rng in info.get("ranges", ()):
            lo = int(rng["start_rva"], 16)
            hi = int(rng["end_rva"], 16)
            if lo <= rva < hi:
                return str(info.get("label") or comp)
    return None


def load_image_check(refs_dir: Path = REFS_DIR) -> Dict[str, object]:
    p = Path(refs_dir) / META_FILE.name
    if not p.is_file():
        return {}
    return json.loads(p.read_text(encoding="utf-8")).get("image_check") or {}


def resolve_for_target(
    rva_key: str,
    addr_lib,
    target_layout,
    *,
    refs_dir: Path = REFS_DIR,
    include_pdb_staging: bool = True,
    exclude_rvas: Optional[set] = None,
    exclude_names: Optional[set] = None,
) -> List[Dict[str, object]]:
    """Resolve CC0 ``f4_decomp`` symbols onto *rva_key* (``og``, ``v``, ``ng``, ``a``, ``221``, ``240``).

    - ``og`` (1.10.163): direct RVA mapping, section-validated against OG PE.
    - ``v``  (VR 1.2.72): resolved via shared legacy (<1.6M) Address Library IDs;
      every function RVA is gated on ``Fallout4VR.exe``'s ``.pdata`` runtime-function
      starts, and every label on a valid non-executable section.
    - ``ng``/``a``/``221``/``240``: legacy (<1.6M) data/vtable IDs resolved directly
      (function porting into NG/240 is handled by the byte-sig porter in D3).
    """
    if target_layout is None:
        return []
    entries = list(load_tier1_entries(refs_dir))
    if include_pdb_staging:
        entries.extend(load_pdb_staging_entries(refs_dir))
    if not entries:
        return []

    target_starts = x64_runtime_function_starts(target_layout.path)
    used_rvas = set(exclude_rvas or ())
    used_names = set(exclude_names or ())

    # Build OG RVA -> legacy AL IDs (<1.6M) once
    og_rva_to_ids: Dict[int, List[int]] = {}
    if rva_key != "og":
        for id_val, og_rva in addr_lib.og_db.items():
            if id_val < LEGACY_ID_LIMIT:
                og_rva_to_ids.setdefault(og_rva, []).append(id_val)

    db_map = {
        "v": addr_lib.vr_db,
        "ng": addr_lib.ng_db,
        "a": addr_lib.ae_db,
        "221": addr_lib.db_221,
        "240": addr_lib.db_240,
    }
    target_db = db_map.get(rva_key)

    resolved: List[Dict[str, object]] = []
    for row in entries:
        og_rva = int(row["rva"])
        kind = str(row["kind"])
        name = str(row["name"])
        if not name or name in used_names:
            continue

        if rva_key == "og":
            dst_rva = og_rva
        else:
            if target_db is None:
                continue
            # For NG/AE/221/240, only legacy data/vtable IDs are in the shared range
            if rva_key != "v" and kind == "func":
                continue
            ids = og_rva_to_ids.get(og_rva)
            if not ids:
                continue
            matches = sorted({target_db[i] for i in ids if i in target_db})
            if len(matches) != 1:
                continue
            dst_rva = matches[0]

        if dst_rva in used_rvas:
            continue
        if kind == "func" and target_starts and dst_rva not in target_starts:
            continue

        src_tag = (
            "f4_decomp-tier1"
            if row["provenance"] in ("f4_decomp-global", "f4_decomp-symmap")
            or not str(row["provenance"]).startswith("PC_PDB")
            else "f4_decomp-pdb"
        )
        sym_entry = {
            "n": name,
            "t": kind,
            "sig": str(row.get("prototype") or ""),
            rva_key: dst_rva,
            "src": src_tag,
        }
        if not attach_section(sym_entry, rva_key, target_layout, declared_kind=kind):
            continue
        sym_entry.setdefault("target_sha256", {})[rva_key] = target_layout.sha256
        used_rvas.add(dst_rva)
        used_names.add(name)
        resolved.append(sym_entry)

    return resolved


def build_og_funcs_json(
    out_path: Path,
    *,
    refs_dir: Path = REFS_DIR,
    include_pdb_staging: bool = True,
    include_unnamed_bounds: bool = True,
    bind_exe: Optional[Path] = None,
) -> Dict[str, int]:
    """Generate an open CC0 ``fallout4_og_funcs.json`` for ``apply_og_names.py``."""
    out_path = Path(out_path)
    named: Dict[int, str] = {}
    for row in load_tier1_entries(refs_dir):
        if row["kind"] == "func":
            # Prefer clean mangled symbol (for Ghidra's Microsoft demangler!)
            mangled = str(row["mangled"] or "")
            named[int(row["rva"])] = mangled if mangled.startswith("?") else str(row["name"])
    if include_pdb_staging:
        for row in load_pdb_staging_entries(refs_dir):
            if row["kind"] == "func" and int(row["rva"]) not in named:
                # Strip f4m_ wrapper from mangled name if possible, else use clean name
                mangled = strip_decomp_wrappers(str(row["mangled"] or ""))
                named[int(row["rva"])] = mangled if mangled.startswith("?") else str(row["name"])

    bounds_path = Path(refs_dir) / BOUNDS_FILE.name
    bounds: Dict[int, int] = {}
    if bounds_path.is_file():
        with gzip.open(bounds_path, "rt", encoding="utf-8") as gz:
            data = json.load(gz)
        for rva, sz in data.get("bounds", ()):
            bounds[int(rva)] = int(sz)

    functions = []
    seen = set()
    for rva in sorted(bounds if include_unnamed_bounds else named):
        sz = bounds.get(rva, 16)
        nm = named.get(rva)
        if not nm:
            if not include_unnamed_bounds:
                continue
            nm = f"sub_{IMAGE_BASE_OG + rva:X}"
        functions.append({
            "start": f"0x{IMAGE_BASE_OG + rva:x}",
            "end": f"0x{IMAGE_BASE_OG + rva + max(sz, 1):x}",
            "name": nm,
        })
        seen.add(rva)
    for rva, nm in sorted(named.items()):
        if rva in seen:
            continue
        functions.append({
            "start": f"0x{IMAGE_BASE_OG + rva:x}",
            "end": f"0x{IMAGE_BASE_OG + rva + 16:x}",
            "name": nm,
        })

    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "image_base": hex(IMAGE_BASE_OG),
        "source": "momusdigital/f4_decomp (CC0-1.0)",
        "functions": functions,
    }
    out_path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")

    if bind_exe is not None:
        from binary_identity import inspect_pe, match_text_probes
        from evidence_identity import write_binding

        img_chk = load_image_check(refs_dir)
        if img_chk:
            ok, hits, need = match_text_probes(str(bind_exe), img_chk)
            if not ok:
                raise RuntimeError(
                    f"{bind_exe} failed f4_decomp OG 1.10.163 .text probe check ({hits}/{need})"
                )
        manifest = inspect_pe(str(bind_exe))
        write_binding(str(out_path), manifest, kind="og_funcs_json", coordinate="VA")

    return {"total": len(functions), "named": len(named)}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="Extract CC0 refs from a local f4_decomp checkout")
    b.add_argument("--repo", required=True, help="Path to momusdigital/f4_decomp checkout")
    b.add_argument("--out-dir", default=str(REFS_DIR))

    og = sub.add_parser("build-og-json", help="Generate fallout4_og_funcs.json for apply_og_names.py")
    og.add_argument("--out", required=True, help="Output JSON path")
    og.add_argument("--bind-exe", help="Optional OG 1.10.163 Fallout4.exe to verify & bind sidecar")
    og.add_argument("--named-only", action="store_true", help="Omit unnamed sub_ bounds")
    og.add_argument("--tier1-only", action="store_true", help="Exclude PDB-provenance staging tier")

    args = ap.parse_args(argv)
    if args.cmd == "build":
        build_from_checkout(Path(args.repo), Path(args.out_dir))
        return 0
    if args.cmd == "build-og-json":
        stats = build_og_funcs_json(
            Path(args.out),
            include_pdb_staging=not args.tier1_only,
            include_unnamed_bounds=not args.named_only,
            bind_exe=Path(args.bind_exe) if args.bind_exe else None,
        )
        print(f"Wrote {args.out}: {stats['total']:,} functions ({stats['named']:,} named)")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
