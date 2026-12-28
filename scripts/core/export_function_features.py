#!/usr/bin/env python3
r"""Export per-function features of a Ghidra program for fuzzy matching (read-only).

``port_names_by_body.py`` matches functions by exact masked bodies, which only
works between builds of one compiler.  Games that share engine code but were
compiled differently (Fallout 4 -> Fallout 76 -> Starfield) are matched on
features the code generator does not decide; ``port_names_fuzzy.py`` reads
the file this tool writes.  One JSON record per function::

    rva      entry RVA                 name/source  qualified name, symbol source
    thunk    1 for a thunk             fid          1 for a Function ID guess
    size     body bytes                insns        instruction count
    calls    ordered direct callees (entry RVAs; thunks resolved, tail jumps
             included, calls into imports listed under ``imports``)
    fnrefs   ordered functions whose address the body takes (callbacks)
    strings  referenced string literals (defined string data, or undefined
             printable ASCII/UTF-16 in read-only data)
    vtables  decorated RTTI class of every referenced vtable (``vtable[-1]``
             -> CompleteObjectLocator -> TypeDescriptor, read from the image)
    types    decorated name of every referenced RTTI TypeDescriptor
             (``dynamic_cast`` sites)
    imports  referenced import names
    consts   immediate scalars of at least 0x1000 that are not image VAs, as
             32-bit values when they fit (so ``mov eax`` and ``mov rax``
             spell one constant alike)

The first line is a header with the program's import SHA-256 (cross-checked
with its BGS target manifest), the program path and the executable it was
imported from; ``--exe`` additionally requires the file on disk to be that
executable.  The program is opened read-only and never saved.

Usage (Ghidra GUI closed)::

    py -3.13 scripts/core/export_function_features.py \
        --program-path /Fallout4/Fallout4_NG_1_10_984.exe \
        --out build/program_features/ng.features.jsonl.gz [--max-heap 8g]
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import re
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
from vtable_label_check import ColError, read_vtable_col  # noqa: E402

GHIDRA_DIR = Path(os.environ.get("GHIDRA_INSTALL_DIR") or (REPO / "tools" / "ghidra"))
FORMAT = "bgs-function-features v1"
FEATURE_DIR = REPO / "build" / "program_features"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MIN_CONST = 0x1000
MIN_RAW_STRING = 4
MAX_STRING = 512
LIST_FIELDS = ("calls", "fnrefs", "strings", "vtables", "types", "imports", "consts")


class FeatureFileError(ValueError):
    """A feature file that is malformed, truncated or not bound to an executable."""


def canonical_constant(signed):
    """One spelling per constant: 32-bit when it fits, else unsigned 64-bit."""
    if -(1 << 31) <= signed < (1 << 32):
        return signed & 0xFFFFFFFF
    return signed & 0xFFFFFFFFFFFFFFFF


def _printable(byte):
    return 32 <= byte < 127 or byte in (9, 10, 13)


def raw_string(image, rva):
    """Printable NUL-terminated ASCII or UTF-16LE text at ``rva``, else None."""
    raw = image.read_cstring(rva, MAX_STRING + 1)
    if raw is None:
        return None
    if len(raw) >= MIN_RAW_STRING:
        return raw.decode("ascii") if len(raw) <= MAX_STRING and all(
            _printable(b) for b in raw) else None
    if len(raw) != 1 or not _printable(raw[0]):
        return None
    units = []
    for index in range(MAX_STRING + 1):
        pair = image.read(rva + 2 * index, 2)
        if pair is None or pair[1] != 0:
            return None
        if pair[0] == 0:
            break
        if not _printable(pair[0]):
            return None
        units.append(pair[0])
    else:
        return None
    return bytes(units).decode("ascii") if len(units) >= MIN_RAW_STRING else None


def type_descriptor_name(image, rva):
    """Decorated class name of an x64 RTTI TypeDescriptor at ``rva``, else None.

    ``{pVFTable, spare, char name[]}``: the vftable pointer lies in the image,
    ``spare`` is zero and the name is a decorated type (``.?AVActor@@``).
    """
    raw = image.read(rva, 16)
    if raw is None:
        return None
    vfptr, spare = struct.unpack("<QQ", raw)
    if spare or not image.image_base <= vfptr < image.image_base + image.image_size:
        return None
    name = image.read_cstring(rva + 16, 1024)
    if not name or not name.startswith(b".?A"):
        return None
    return name.decode("latin-1")


def _import_name(label):
    name = str(label or "")
    return name[6:] if name.startswith("__imp_") else name


def _unique(values):
    return list(dict.fromkeys(values))


class GhidraImage:
    """``vtable_label_check.SectionImage``'s reader interface over program memory."""

    def __init__(self, program):
        import jpype
        self._memory = program.getMemory()
        self._base = program.getImageBase()
        self.image_base = int(self._base.getOffset())
        loaded = self._memory.getLoadedAndInitializedAddressSet()
        self.image_size = int(loaded.getMaxAddress().getOffset()) - self.image_base + 1
        self._buffer = jpype.JArray(jpype.JByte)

    def _bytes(self, rva, size):
        if rva < 0 or size <= 0 or rva >= self.image_size:
            return b""
        size = min(size, self.image_size - rva)
        try:
            buffer = self._buffer(size)
            got = int(self._memory.getBytes(self._base.add(rva), buffer, 0, size))
        except Exception:  # noqa: BLE001 -- unmapped or uninitialized: nothing to read
            return b""
        return bytes(b & 0xFF for b in list(buffer)[:max(got, 0)])

    def read(self, rva, size):
        data = self._bytes(rva, size)
        return data if len(data) == size else None

    def read_cstring(self, rva, limit=4096):
        out = bytearray()
        while len(out) < limit:
            chunk = self._bytes(rva + len(out), min(64, limit - len(out)))
            if not chunk:
                return None
            end = chunk.find(b"\0")
            if end >= 0:
                return bytes(out + chunk[:end])
            out += chunk
        return None


class FeatureExtractor:
    """Feature records of one program's functions (see the module docstring).

    ``image`` reads bytes by RVA (``read``/``read_cstring``/``image_base``/
    ``image_size``); ``source_of(symbol)`` is the symbol source as
    ``export_program_names`` writes it; ``fid_of(function, name, source)``
    says whether the name is a Function ID guess.
    """

    def __init__(self, program, image, source_of, fid_of=None):
        self.base = int(program.getImageBase().getOffset())
        self.functions = program.getFunctionManager()
        self.references = program.getReferenceManager()
        self.listing = program.getListing()
        self.memory = program.getMemory()
        self.image = image
        self.source_of = source_of
        self.fid_of = fid_of or (lambda _function, _name, _source: False)
        self._code, self._data = {}, {}

    def record(self, function):
        entry = function.getEntryPoint()
        body = function.getBody()
        name = str(function.getName(True))
        source = self.source_of(function.getSymbol())
        found = {field: [] for field in LIST_FIELDS}
        for site in self.references.getReferenceSourceIterator(body, True):
            for reference in self.references.getReferencesFrom(site):
                hit = self._classify(reference, body)
                if hit is not None:
                    found[hit[0]].append(hit[1])
        insns, consts = 0, set()
        top = self.base + self.image.image_size
        for instruction in self.listing.getInstructions(body, True):
            insns += 1
            for index in range(instruction.getNumOperands()):
                scalar = instruction.getScalar(index)
                if scalar is None:
                    continue
                value = canonical_constant(int(scalar.getSignedValue()))
                if value >= MIN_CONST and not self.base <= value < top:
                    consts.add(value)
        return {
            "rva": int(entry.getOffset()) - self.base,
            "name": name,
            "source": source,
            "thunk": 1 if function.isThunk() else 0,
            "fid": 1 if self.fid_of(function, name, source) else 0,
            "size": int(body.getNumAddresses()),
            "insns": insns,
            "calls": _unique(found["calls"]),
            "fnrefs": _unique(found["fnrefs"]),
            "strings": _unique(found["strings"]),
            "vtables": sorted(set(found["vtables"])),
            "types": sorted(set(found["types"])),
            "imports": sorted(set(found["imports"])),
            "consts": sorted(consts),
        }

    def _classify(self, reference, body):
        """``(field, value)`` for one reference out of a function body, or None."""
        if reference.isExternalReference():
            return "imports", _import_name(reference.getExternalLocation().getLabel())
        to = reference.getToAddress()
        if not to.isMemoryAddress() or body.contains(to):
            return None
        kind = reference.getReferenceType()
        if kind.isCall() or kind.isJump():
            code = self._code_target(to)
            if code is not None:
                return code
            # ``call [slot]`` may point its reference at the import slot.
            return self._data_target(to) if kind.isCall() else None
        if kind.isFlow():
            return None
        return self._data_target(to)

    def _code_target(self, to):
        """``("calls", rva)`` / ``("imports", name)`` for a function entry, else None."""
        offset = int(to.getOffset())
        if offset not in self._code:
            function = self.functions.getFunctionAt(to)
            result = None
            if function is not None:
                if function.isThunk():
                    thunked = function.getThunkedFunction(True)
                    if thunked is not None:
                        function = thunked
                if function.isExternal():
                    result = ("imports", _import_name(function.getName()))
                else:
                    result = ("calls", int(function.getEntryPoint().getOffset()) - self.base)
            self._code[offset] = result
        return self._code[offset]

    def _data_target(self, to):
        offset = int(to.getOffset())
        if offset not in self._data:
            self._data[offset] = self._classify_data(to, offset - self.base)
        return self._data[offset]

    def _classify_data(self, to, rva):
        for slot in self.references.getReferencesFrom(to):
            if slot.isExternalReference():       # an import address table slot
                return "imports", _import_name(slot.getExternalLocation().getLabel())
        block = self.memory.getBlock(to)
        if block is None or not block.isInitialized():
            return None
        if block.isExecute():
            code = self._code_target(to)
            return ("fnrefs", code[1]) if code and code[0] == "calls" else code
        data = self.listing.getDataAt(to)
        if data is not None and data.hasStringValue():
            value = data.getValue()
            text = str(value) if value is not None else ""
            return ("strings", text) if text else None
        try:
            return "vtables", read_vtable_col(self.image, rva).decorated_name
        except ColError:
            pass
        decorated = type_descriptor_name(self.image, rva)
        if decorated:
            return "types", decorated
        if (data is None or not data.isDefined()) and not block.isWrite():
            text = raw_string(self.image, rva)
            if text:
                return "strings", text
        return None


def export_records(functions, extractor, limit=0, progress=None):
    """Records of every non-external function, in entry order."""
    records = []
    for function in functions:
        if function.isExternal():
            continue
        records.append(extractor.record(function))
        if progress is not None and len(records) % 20000 == 0:
            progress(len(records))
        if limit and len(records) >= limit:
            break
    return records


def write_features(path, header, records):
    """Write a gzip JSON-lines feature file atomically (no half-written file)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    header = dict(header, format=FORMAT, functions=len(records))
    temp = path.with_name(path.name + ".tmp")
    try:
        with open(temp, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed:
                with io.TextIOWrapper(packed, encoding="utf-8", newline="\n") as handle:
                    handle.write(json.dumps(header, sort_keys=True) + "\n")
                    for record in sorted(records, key=lambda r: r["rva"]):
                        handle.write(json.dumps(record, separators=(",", ":")) + "\n")
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()
    return path


def read_features(path):
    """``(header, {rva: record})`` of a file this tool wrote; refuses a bad one."""
    try:
        with gzip.open(path, "rt", encoding="utf-8", newline="\n") as handle:
            header = json.loads(handle.readline() or "null")
            if not isinstance(header, dict) or header.get("format") != FORMAT:
                raise FeatureFileError("{}: not a {} file".format(path, FORMAT))
            sha = str(header.get("exe_sha256") or "").lower()
            if not SHA256_RE.match(sha):
                raise FeatureFileError("{}: exe_sha256 is not a SHA-256 ({!r})".format(
                    path, header.get("exe_sha256")))
            header["exe_sha256"] = sha
            records = {}
            for line in handle:
                record = json.loads(line)
                for field in LIST_FIELDS:
                    record.setdefault(field, [])
                records[int(record["rva"])] = record
    except (OSError, EOFError, ValueError, KeyError) as error:
        if isinstance(error, FeatureFileError):
            raise
        raise FeatureFileError("{}: unreadable feature file ({})".format(path, error)) from error
    if len(records) != header.get("functions"):
        raise FeatureFileError("{}: {} records, header says {}".format(
            path, len(records), header.get("functions")))
    return header, records


JAVA_EXPORTER = HERE / "ExportFunctionFeatures.java"


def export_via_java(project, program, out_path, *, sha, program_path,
                    executable, limit=0, echo_stdout=True):
    """Run ``ExportFunctionFeatures.java`` inside Ghidra's JVM (~50x faster).

    Writes the exact same ``bgs-function-features v1`` gzipped JSONL format
    atomically and verifies the completion sentinel.
    """
    import java.lang
    from generic.jar import ResourceFile
    from ghidra.app.script import GhidraScriptUtil
    from pyghidra_result import ghidra_script, require_script_success

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    props = {
        "bgs.features.out": str(out_path.resolve()),
        "bgs.features.sha256": str(sha).lower(),
        "bgs.features.program": str(program_path),
        "bgs.features.executable": str(executable or ""),
        "bgs.features.limit": str(int(limit or 0)),
    }
    saved = {k: java.lang.System.getProperty(k) for k in props}
    for k, v in props.items():
        java.lang.System.setProperty(k, v)
    host = GhidraScriptUtil.acquireBundleHostReference()
    try:
        bundle_dir = ResourceFile(str(JAVA_EXPORTER.parent.resolve()))
        bundle = host.add(bundle_dir, True, False)
        host.enable(bundle)
        stdout, stderr = ghidra_script(
            str(JAVA_EXPORTER), project, program,
            echo_stdout=echo_stdout, echo_stderr=True)
        require_script_success(stderr, JAVA_EXPORTER.name)
        done = next((ln for ln in (stdout or "").splitlines()
                     if ln.strip().startswith("BGS-FEATURES-DONE ")), None)
        if not done:
            raise RuntimeError("ExportFunctionFeatures.java returned without completion sentinel")
        return int(done.strip().split()[1])
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
        for k, prev in saved.items():
            if prev is None:
                java.lang.System.clearProperty(k)
            else:
                java.lang.System.setProperty(k, prev)


def default_out(program_path):
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", program_path.strip("/"))
    return FEATURE_DIR / "{}.features.jsonl.gz".format(stem)


def main():
    from ghidra_project import default_projects_dir
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program-path", required=True)
    ap.add_argument("--out", help="default build/program_features/<program>.features.jsonl.gz")
    ap.add_argument("--exe", help="the executable the program was imported from; refused "
                    "unless its SHA-256 is the program's")
    ap.add_argument("--project-dir", default=str(default_projects_dir()))
    ap.add_argument("--project-name", default="Combined")
    ap.add_argument("--max-heap", default="4g",
                    help="JVM heap, e.g. 12g for a 100+ MB executable (default %(default)s)")
    ap.add_argument("--limit", type=int, default=0,
                    help="smoke test: export only the first N functions (the header marks "
                         "the file partial and the matcher refuses it)")
    ap.add_argument("--python-fallback", action="store_true",
                    help="use the pure-Python JPype FeatureExtractor instead of "
                         "ExportFunctionFeatures.java")
    args = ap.parse_args()

    exe_sha = None
    if args.exe:
        from binary_identity import inspect_pe
        exe_sha = inspect_pe(args.exe)["sha256"].lower()

    from runtime_guard import start_pyghidra
    start_pyghidra(GHIDRA_DIR, max_heap=args.max_heap)
    from ghidra.util.task import ConsoleTaskMonitor
    import java.lang
    from binary_identity import _program_executable_path
    from evidence_identity import EvidenceIdentityError, program_sha256
    from ghidra_project import find_program, open_program, open_user_project
    from reset_fid_false_names import _bookmark_names, _source, fid_origin

    out = Path(args.out) if args.out else default_out(args.program_path)
    monitor = ConsoleTaskMonitor()
    started = time.time()
    use_java = (not args.python_fallback) and JAVA_EXPORTER.is_file()
    with open_user_project(args.project_dir, args.project_name) as project:
        domain_file = find_program(project.getProjectData().getRootFolder(), args.program_path)
        if domain_file is None:
            raise SystemExit("{} is not in the project".format(args.program_path))
        consumer = java.lang.Object()
        program = open_program(domain_file, consumer, monitor, write=False)
        try:
            try:
                sha = program_sha256(program)
            except EvidenceIdentityError as error:
                raise SystemExit("{}: {}".format(args.program_path, error))
            if exe_sha is not None and exe_sha != sha:
                raise SystemExit("{} was imported from {}, but --exe is {}".format(
                    args.program_path, sha[:12], exe_sha[:12]))
            executable = _program_executable_path(program)
            base = int(program.getImageBase().getOffset())

            if use_java:
                n_exported = export_via_java(
                    project, program, out,
                    sha=sha, program_path=args.program_path,
                    executable=executable, limit=args.limit)
            else:
                def fid_of(function, name, source):
                    if source != "ANALYSIS":
                        return False
                    return bool(fid_origin(name, source, str(function.getComment() or ""),
                                           _bookmark_names(program, function.getEntryPoint())))

                extractor = FeatureExtractor(program, GhidraImage(program), _source, fid_of)
                records = export_records(
                    program.getFunctionManager().getFunctions(True), extractor, args.limit,
                    lambda n: print("  {} functions ({:.0f}s)".format(n, time.time() - started)))
                header = {"exe_sha256": sha, "program": args.program_path, "executable": executable,
                          "image_base": "0x{:X}".format(base), "partial": bool(args.limit),
                          "generator": "export_function_features.py"}
                write_features(out, header, records)
                n_exported = len(records)
        finally:
            program.release(consumer)

    print("exported {} functions from {} (exe {}, {}) in {:.0f}s -> {}".format(
        n_exported, args.program_path, sha[:12], executable, time.time() - started, out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
