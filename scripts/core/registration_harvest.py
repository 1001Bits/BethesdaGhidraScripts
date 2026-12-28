"""P-code registry harvester for Papyrus, console, Scaleform and factories.

The pass looks for a repeated direct registration call receiving exactly one
identifier-like string and one executable function pointer.  It never scans
raw instruction bytes.  Candidates are aggregated by registration callee and
must be one-to-one before they can be applied.  Evidence is always written to
CSV -- atomically, and only by a healthy run: a decompiler that does not
start, or fails (almost) every function, raises before the previous CSV is
touched; mutation is dry-run unless ``BGS_ENRICH_APPLY=go``.

The evidence CSV lists every accepted registration whatever its handler is
called now.  ``BGS_SCORE_TABLE=<csv>`` (scoring mode, never with
``BGS_ENRICH_APPLY=go``) also writes them as a ``bgs-name-table v1`` (source
``registration``) with the names the apply step would give, medium
confidence included (evidence ``registry_high``/``registry_medium``), for
``score_name_table.py``.
"""

import collections
import os
import re
import sys


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from evidence_identity import bind_evidence, program_sha256  # noqa: E402
from review_queue import (open_decompiler, program_tag,  # noqa: E402
                          require_decompile_health, write_csv_atomically)


APPLY = os.environ.get("BGS_ENRICH_APPLY", "dry").lower() == "go"
SCORE_TABLE = os.environ.get("BGS_SCORE_TABLE", "")
MAX_FUNCS = int(os.environ.get("BGS_REGISTRY_MAX_FUNCS", "0") or 0)
MIN_SITES = int(os.environ.get("BGS_REGISTRY_MIN_SITES", "4") or 4)
MARKER = "[BGS:registry]"
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_:.<>-]{1,95}$")
_DEFAULT_FUNCTION = re.compile(r"^(?:FUN|thunk_FUN)_[0-9A-Fa-f]+$")


def _same_address_space(address, address_space):
    try:
        return bool(address.getAddressSpace().equals(address_space))
    except Exception:
        try:
            return address.getAddressSpace() == address_space
        except Exception:
            return False


def _is_default_image_address(address, address_space, memory,
                              image_start, image_end):
    if address is None or not _same_address_space(address, address_space):
        return False
    try:
        offset = int(address.getOffset())
    except Exception:
        return False
    return (image_start <= offset < image_end and
            bool(memory.contains(address)))


def _is_overwritable(function, default_source):
    symbol = function.getSymbol()
    return bool(symbol is not None and symbol.getSource() == default_source and
                _DEFAULT_FUNCTION.fullmatch(function.getName() or ""))


def aggregate_observations(observations, min_sites=4):
    """Return unambiguous registry rows from observation dictionaries."""
    by_callee = collections.defaultdict(list)
    for row in observations:
        by_callee[row["callee"]].append(row)
    accepted = []
    global_names_by_handler = collections.defaultdict(set)
    global_handlers_by_name = collections.defaultdict(set)
    for row in observations:
        global_names_by_handler[row["handler"]].add(row["name"])
        global_handlers_by_name[row["name"]].add(row["handler"])
    for callee, rows in by_callee.items():
        callsites = {row["callsite"] for row in rows}
        names = {row["name"] for row in rows}
        if len(callsites) < min_sites or len(names) < min_sites:
            continue
        argument_pairs = {
            (row.get("name_arg"), row.get("handler_arg")) for row in rows
        }
        # A direct registration API has a stable calling convention.  If the
        # apparent identifier/handler move between argument positions, these
        # observations do not describe one proven registry contract.
        if (len(argument_pairs) != 1 or
                None in next(iter(argument_pairs))):
            continue
        names_by_handler = collections.defaultdict(set)
        handlers_by_name = collections.defaultdict(set)
        for row in rows:
            names_by_handler[row["handler"]].add(row["name"])
            handlers_by_name[row["name"]].add(row["handler"])
        for row in rows:
            if len(names_by_handler[row["handler"]]) != 1:
                continue
            if len(handlers_by_name[row["name"]]) != 1:
                continue
            # Different registration APIs can reuse a handler or identifier.
            # A global rename is safe only when the association remains
            # one-to-one across every registry family we observed.
            if len(global_names_by_handler[row["handler"]]) != 1:
                continue
            if len(global_handlers_by_name[row["name"]]) != 1:
                continue
            confidence = "high" if len(callsites) >= max(8, min_sites) else "medium"
            accepted.append(dict(row, confidence=confidence,
                                 registry_sites=len(callsites)))
    unique = {}
    for row in accepted:
        unique[(row["callee"], row["name"], row["handler"])] = row
    return sorted(unique.values(), key=lambda row: (
        row["callee"], row["name"], row["handler"]))


def handler_name(name):
    """The function name a registered handler receives."""
    return "Registered_" + re.sub(r"[^A-Za-z0-9_]", "_", name)


def score_rows(rows, image_start):
    """Name-table rows ``(rva, name, kind, evidence)`` of every accepted
    registration (``aggregate_observations``), whatever the handler is
    called now; offsets are image VAs, ``image_start`` the image base."""
    return [(row["handler"] - image_start, handler_name(row["name"]), "func",
             "registry_%s callee=0x%X sites=%d name=%s" % (
                 row["confidence"], row["callee"] - image_start,
                 row["registry_sites"], row["name"]))
            for row in rows]


def _signed_const(vn):
    """Sign-extend a constant Pcode varnode according to its byte width."""
    raw = int(vn.getOffset())
    bits = int(vn.getSize()) * 8
    if bits > 0 and raw & (1 << (bits - 1)):
        return raw - (1 << bits)
    return raw


def _resolve_address(vn, address_space, memory, image_start=0,
                     image_end=(1 << 64), depth=0):
    from ghidra.program.model.pcode import PcodeOp
    if vn is None or depth > 6:
        return None
    if vn.isAddress():
        address = vn.getAddress()
        return address if _is_default_image_address(
            address, address_space, memory, image_start, image_end) else None
    if vn.isConstant():
        try:
            address = address_space.getAddress(vn.getOffset())
        except Exception:
            return None
        return address if _is_default_image_address(
            address, address_space, memory, image_start, image_end) else None
    definition = vn.getDef()
    if definition is None:
        return None
    opcode = definition.getOpcode()
    if opcode in (PcodeOp.COPY, PcodeOp.CAST):
        return _resolve_address(
            definition.getInput(0), address_space, memory,
            image_start, image_end, depth + 1)
    if (opcode == PcodeOp.PTRSUB and definition.getNumInputs() >= 2 and
            definition.getInput(0).isConstant() and
            int(definition.getInput(0).getOffset()) == 0):
        # ``&global`` / string literal / function address: PTRSUB(const 0, VA).
        # Input 0 is the RAM space base, never an image address.
        return _resolve_address(
            definition.getInput(1), address_space, memory,
            image_start, image_end, depth + 1)
    if opcode in (PcodeOp.PTRSUB, PcodeOp.INT_ADD):
        base = _resolve_address(
            definition.getInput(0), address_space, memory,
            image_start, image_end, depth + 1)
        delta = definition.getInput(1)
        if base is None or not delta.isConstant():
            return None
        try:
            result = base.add(_signed_const(delta))
        except Exception:
            return None
        return result if _is_default_image_address(
            result, address_space, memory, image_start, image_end) else None
    if opcode == PcodeOp.PTRADD:
        base = _resolve_address(
            definition.getInput(0), address_space, memory,
            image_start, image_end, depth + 1)
        index = definition.getInput(1)
        scale = definition.getInput(2)
        if (base is None or not index.isConstant() or
                not scale.isConstant()):
            return None
        try:
            result = base.add(_signed_const(index) * int(scale.getOffset()))
        except Exception:
            return None
        return result if _is_default_image_address(
            result, address_space, memory, image_start, image_end) else None
    return None


def _read_identifier(memory, address):
    block = memory.getBlock(address)
    if block is None or block.isExecute():
        return None
    raw = bytearray()
    for index in range(97):
        try:
            value = memory.getByte(address.add(index)) & 0xFF
        except Exception:
            return None
        if value == 0:
            break
        if value < 0x20 or value > 0x7E:
            return None
        raw.append(value)
    if not raw or len(raw) > 96:
        return None
    try:
        value = raw.decode("ascii")
    except Exception:
        return None
    return value if _IDENT.match(value) else None


def _target_sha(program):
    # This also rejects disagreement between Ghidra's import metadata and a
    # BGS target manifest instead of silently preferring either assertion.
    return program_sha256(program)


def _append_comment(listing, address, text):
    from ghidra.program.model.listing import CommentType
    old = listing.getComment(CommentType.PLATE, address) or ""
    lines = [line for line in old.splitlines()
             if not line.startswith(MARKER)]
    lines.append(text)
    new = "\n".join(line for line in lines if line)
    if new == old:
        return False
    listing.setComment(address, CommentType.PLATE, new)
    return True


def run():
    if SCORE_TABLE and APPLY:
        raise RuntimeError("BGS_SCORE_TABLE is a dry run: unset BGS_ENRICH_APPLY")
    from ghidra.app.decompiler import DecompInterface
    from ghidra.program.model.pcode import PcodeOp
    from ghidra.program.model.symbol import SourceType

    program = currentProgram  # noqa: F821
    # Establish exact target provenance before any output or Program mutation.
    # A detached/legacy Program with no executable SHA-256 is not a safe
    # source of persistent improvement evidence.
    target_sha = _target_sha(program)
    from target_pe import driver_target_manifest
    # BGS_TARGET_PE (launcher-verified) or the recorded import path; either
    # way the file is identity-verified against the Program here.
    backing_manifest = driver_target_manifest(program)
    memory = program.getMemory()
    fm = program.getFunctionManager()
    listing = program.getListing()
    address_space = program.getAddressFactory().getDefaultAddressSpace()
    image_start = int(backing_manifest["image_base"])
    image_end = image_start + int(backing_manifest["image_size"])
    observations = []
    decompiler = DecompInterface()
    scanned = attempted = failed = 0
    failures = []
    try:
        open_decompiler(decompiler, program, "registry-harvest")
        for function in fm.getFunctions(True):
            if MAX_FUNCS and scanned >= MAX_FUNCS:
                break
            scanned += 1
            try:
                if not _is_default_image_address(
                        function.getEntryPoint(), address_space, memory,
                        image_start, image_end):
                    continue
                attempted += 1
                result = decompiler.decompileFunction(function, 30, monitor)  # noqa: F821
                if not result or not result.decompileCompleted():
                    failed += 1
                    if len(failures) < 5:
                        failures.append("%s: %s" % (
                            function.getName(),
                            result.getErrorMessage() if result else "no result"))
                    continue
                for op in result.getHighFunction().getPcodeOps():
                    if op.getOpcode() != PcodeOp.CALL or op.getNumInputs() < 3:
                        continue
                    target = op.getInput(0)
                    if not target.isAddress():
                        continue
                    target_address = target.getAddress()
                    callsite_address = op.getSeqnum().getTarget()
                    if (not _is_default_image_address(
                            target_address, address_space, memory,
                            image_start, image_end) or
                            not _is_default_image_address(
                                callsite_address, address_space, memory,
                                image_start, image_end)):
                        continue
                    callee_fn = fm.getFunctionAt(target_address)
                    if callee_fn is None:
                        continue
                    names = []
                    handlers = []
                    for index in range(1, op.getNumInputs()):
                        address = _resolve_address(
                            op.getInput(index), address_space, memory,
                            image_start, image_end)
                        if address is None:
                            continue
                        name = _read_identifier(memory, address)
                        if name:
                            names.append((index, name, address))
                        block = memory.getBlock(address)
                        if block is not None and block.isExecute():
                            handler = fm.getFunctionAt(address)
                            if handler is not None and address != callee_fn.getEntryPoint():
                                handlers.append((index, handler))
                    if len(names) != 1 or len(handlers) != 1:
                        continue
                    name_arg, name, string_addr = names[0]
                    handler_arg, handler = handlers[0]
                    observations.append({
                        "callee": callee_fn.getEntryPoint().getOffset(),
                        "callsite": op.getSeqnum().getTarget().getOffset(),
                        "caller": function.getEntryPoint().getOffset(),
                        "name_arg": name_arg,
                        "handler_arg": handler_arg,
                        "name": name,
                        "string": string_addr.getOffset(),
                        "handler": handler.getEntryPoint().getOffset(),
                    })
            except Exception as exc:  # noqa: BLE001  (one bad function, not the pass)
                failed += 1
                if len(failures) < 5:
                    failures.append("%s: %s" % (function.getName(), exc))
                continue
    finally:
        decompiler.dispose()
    # Before anything is written or applied: a broken decompiler must not
    # replace the last good evidence with an empty CSV (nor print the sentinel).
    require_decompile_health("registry-harvest", attempted, failed, failures)

    rows = aggregate_observations(observations, MIN_SITES)
    out_path = os.environ.get("BGS_REGISTRY_CSV") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "refs",
        "registrations_%s.csv" % program_tag(program))
    write_csv_atomically(
        out_path,
        ["program", "target_sha256", "address_coordinate",
         "registry_callee", "callsite", "caller", "name_arg",
         "handler_arg", "name", "string_address", "handler",
         "confidence", "registry_sites"],
        [[program.getName(), target_sha, "VA", "0x%X" % row["callee"],
          "0x%X" % row["callsite"], "0x%X" % row["caller"],
          row["name_arg"], row["handler_arg"], row["name"],
          "0x%X" % row["string"],
          "0x%X" % row["handler"], row["confidence"],
          row["registry_sites"]] for row in rows])
    bind_evidence(out_path, program, "registration_evidence", "VA")
    if SCORE_TABLE:
        from apply_name_table import write_table
        write_table(SCORE_TABLE, target_sha, "registration",
                    "registration_harvest.py scoring mode (every accepted registration)",
                    score_rows(rows, image_start))
        print("registry-harvest (%s): SCORING  %d accepted -> %s" % (
            program.getName(), len(rows), SCORE_TABLE))

    applied = 0
    rename_failed = 0
    success = False
    had_parent_transaction = (
        APPLY and program.getCurrentTransactionInfo() is not None)
    tx = program.startTransaction("BGS registration improvement") if APPLY else None
    try:
        if APPLY:
            for row in rows:
                if row["confidence"] != "high":
                    continue
                address = address_space.getAddress(row["handler"])
                block = memory.getBlock(address)
                function = fm.getFunctionAt(address)
                if (not _is_default_image_address(
                        address, address_space, memory, image_start, image_end) or
                        block is None or not block.isExecute() or function is None):
                    continue
                note = "%s name=%s registry=0x%X sites=%d" % (
                    MARKER, row["name"], row["callee"], row["registry_sites"])
                changed = _append_comment(listing, address, note)
                if _is_overwritable(function, SourceType.DEFAULT):
                    try:
                        function.setName(handler_name(row["name"]), SourceType.ANALYSIS)
                        changed = True
                    except Exception as exc:
                        rename_failed += 1
                        if rename_failed <= 5:
                            print("  WARN registration rename failed at 0x%X (%s): %s" % (
                                row["handler"], row["name"], exc))
                if changed:
                    applied += 1
        success = True
    finally:
        if tx is not None:
            committed = bool(program.endTransaction(tx, success))
            if success and not had_parent_transaction and not committed:
                raise RuntimeError(
                    "registration improvement transaction did not commit")

    print("registry-harvest (%s): scanned=%d raw=%d accepted=%d %s=%d -> %s" % (
        program.getName(), scanned, len(observations), len(rows),
        "applied" if APPLY else "would-apply-high",
        applied if APPLY else sum(1 for row in rows
                                  if row["confidence"] == "high"), out_path))
    if failed:
        print("  %d of %d decompile(s) failed (first: %s)"
              % (failed, attempted, "; ".join(failures[:3])))


from pyghidra_result import completion_line, script_program  # noqa: E402

if script_program(globals()) is not None:
    run()
    # Positive proof of execution; launchers fail closed without it.
    print(completion_line("registration_harvest"))
