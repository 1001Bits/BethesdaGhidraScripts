"""Shared helpers for cross-version byte-signature porting (SSE & Fallout 4)."""
from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_file(path: Path) -> str:
    """Stream-hash a file in 1 MB chunks without loading large PEs into RAM."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def section_for_rva(manifest: dict, rva: int) -> str:
    """Return the PE section name containing *rva*, handling both PE manifests
    (``virtual_size``/``raw_size``) and Ghidra program manifests (``size``)."""
    for section in manifest.get("sections", ()):
        start = int(section.get("rva", 0))
        span = max(
            int(section.get("virtual_size", 0)),
            int(section.get("raw_size", 0)),
            int(section.get("size", 0)),
        )
        if start <= rva < start + span:
            return section.get("name", "")
    return ""


def rename_function_namespaced(program, func, qualified_name: str, source_type) -> None:
    """Rename *func* to *qualified_name*, creating Ghidra parent namespaces for ``::``."""
    parts = [p for p in qualified_name.split("::") if p] if "::" in qualified_name else []
    if len(parts) > 1 and hasattr(program, "getGlobalNamespace"):
        symtab = program.getSymbolTable()
        ns = program.getGlobalNamespace()
        for part in parts[:-1]:
            existing = symtab.getNamespace(part, ns)
            ns = (existing if existing is not None
                  else symtab.createNameSpace(ns, part, source_type))
        func.getSymbol().setNameAndNamespace(parts[-1], ns, source_type)
    else:
        func.setName(qualified_name, source_type)
