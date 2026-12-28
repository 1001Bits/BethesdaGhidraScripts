# Copyright (c) 2026 Asciimov. SPDX-License-Identifier: MIT
r"""Name functions after the XOR-obfuscated name strings they pass to a reporter.

Some executables hide their strings with compile-time XOR obfuscation: the
code writes the encoded bytes to the stack as immediates, XORs them with key
vectors loaded from ``.rdata`` and finishes the tail with a byte loop
(``xor byte ptr [rax], key; inc rax; dec rcx; jne``), then passes the decoded
buffer on.  Elder Scrolls Online decodes the names its Lua API functions
report in their argument errors this way: the function's own name
(``GetUnitName_lua``) and the argument's.

The reporters are the functions called right after such byte loops (at least
``MIN_REPORTER_SITES`` times).  Each function holding reporter calls is
replayed from its start: the stack writes, key loads, XORs and byte loops are
followed and the strings in the argument registers read at each reporter
call.  A function is named when its calls agree on one name that no other
function passes: with ``--suffix`` (ESO: ``_lua``) the one string ending in it
in an argument slot wherever that slot decoded, without it the string passed
in the same slot at every call.

Reads the executable only.  Writes a ``bgs-name-table v1`` CSV for
``apply_name_table.py``::

    py -3.12 scripts/core/xor_string_names.py exes/eso/live/eso64.exe --out-dir build/name_tables
"""
from __future__ import annotations

import argparse
import bisect
import collections
import hashlib
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

# xor byte ptr [r], imm8 ; lea r, [r+1] ; sub rcx, 1 ; jne
TAIL_LOOP_RE = re.compile(rb"\x80[\x30-\x33\x36\x37].\x48\x8D[\x40-\x43\x46\x47]\x01\x48\x83\xE9\x01\x75",
                          re.S)
REPORTER_WINDOW = 40          # bytes from a tail loop to the call it feeds
MIN_REPORTER_SITES = 20
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,95}\Z")
ARG_REGS = ("rdx", "r8", "r9")


def pe_image(data):
    """``(image base, sections, runtime functions)``; runtime functions are
    ``(begin, end, parent begin or None)`` sorted by begin, from ``.pdata``."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsections = struct.unpack_from("<H", data, pe + 6)[0]
    opt = struct.unpack_from("<H", data, pe + 20)[0]
    base = struct.unpack_from("<Q", data, pe + 48)[0]
    exc_rva, exc_size = struct.unpack_from("<II", data, pe + 24 + 112 + 3 * 8)
    sections = []
    for index in range(nsections):
        off = pe + 24 + opt + index * 40
        name = data[off:off + 8].split(b"\0", 1)[0].decode("latin1")
        _vsize, rva, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        flags = struct.unpack_from("<I", data, off + 36)[0]
        sections.append((name, rva, raw_size, raw_ptr, flags))

    def offset(rva):
        for _n, start, size, raw, _f in sections:
            if start <= rva < start + size:
                return raw + rva - start
        return None

    functions = []
    pdata = offset(exc_rva) if exc_size else None
    for k in range(exc_size // 12 if pdata is not None else 0):
        begin, end, unwind = struct.unpack_from("<III", data, pdata + 12 * k)
        parent = None
        uo = offset(unwind & ~1) if unwind else None
        if uo is not None and not unwind & 1 and (data[uo] >> 3) & 4:     # UNW_FLAG_CHAININFO
            codes = data[uo + 2]
            co = uo + 4 + 2 * (codes + (codes & 1))
            if co + 12 <= len(data):
                parent = struct.unpack_from("<I", data, co)[0]
        if begin and end > begin:
            functions.append((begin, end, parent))
    functions.sort()
    return base, sections, functions


class Image:
    """An executable's bytes, sections and ``.pdata`` functions (parsed from the PE
    unless given)."""

    def __init__(self, data, base=None, sections=None, functions=None):
        self.data = data
        if sections is None:
            base, sections, functions = pe_image(data)
        self.base, self.sections, self.functions = base, sections, sorted(functions)
        self.begins = [f[0] for f in self.functions]
        self.parent = {b: p for b, _e, p in self.functions if p}

    def offset(self, rva):
        for _n, start, size, raw, _f in self.sections:
            if start <= rva < start + size:
                return raw + rva - start
        return None

    def read(self, rva, size):
        if size <= 0:
            return b"" if size == 0 else None
        for _n, start, sec_size, raw, _f in self.sections:
            if start <= rva < start + sec_size:
                if rva + size > start + sec_size:
                    return None
                off = raw + rva - start
                chunk = self.data[off:off + size]
                return chunk if len(chunk) == size else None
        return None

    def function_at(self, rva):
        """``(begin, end)`` of the ``.pdata`` entry holding ``rva``, or None."""
        i = bisect.bisect_right(self.begins, rva) - 1
        if i < 0 or not self.functions[i][0] <= rva < self.functions[i][1]:
            return None
        return self.functions[i][:2]

    def primary(self, begin):
        seen = set()
        while begin in self.parent and begin not in seen:
            seen.add(begin)
            begin = self.parent[begin]
        return begin

    def code_sections(self):
        for name, rva, size, raw, flags in self.sections:
            if flags & 0x20000000:
                yield rva, self.data[raw:raw + size]


def find_reporters(image, min_sites=MIN_REPORTER_SITES):
    """``{reporter rva: sites}`` of functions called right after byte XOR loops."""
    counts = collections.Counter()
    for start, code in image.code_sections():
        for m in TAIL_LOOP_RE.finditer(code):
            window = code[m.end():m.end() + REPORTER_WINDOW]
            for k in range(len(window) - 4):
                if window[k] == 0xE8:
                    at = m.end() + k
                    counts[start + at + 5 + struct.unpack_from("<i", code, at + 1)[0]] += 1
                    break
    return {rva: n for rva, n in counts.items() if n >= min_sites}


def reporter_calls(image, reporters):
    """``{function begin: [call rva]}`` of the ``.pdata`` entries calling a reporter."""
    calls = collections.defaultdict(list)
    for start, code in image.code_sections():
        for m in re.finditer(rb"\xE8", code):
            at = m.start()
            if at + 5 <= len(code) and start + at + 5 + struct.unpack_from("<i", code, at + 1)[0] in reporters:
                holder = image.function_at(start + at)
                if holder:
                    calls[holder].append(start + at)
    return calls


class Replay:
    """Follows the stack string building of one function with capstone.

    A linear sweep from the function start: forward branches are ignored (each
    string is built straight before its use), short backward loops are run
    while their counter is known, and only what string building needs is
    tracked: stack bytes, XMM registers, integer and stack-pointer registers
    and the zero flag."""

    MAX_LOOP_BYTES = 0x40       # a decoding loop's body is this short
    MAX_LOOP_ITERATIONS = 256   # ... and runs at most this often (strings are short)
    MAX_STEPS_FACTOR = 8        # executed instructions per decoded instruction, at most

    def __init__(self, image):
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        from capstone import x86
        self.x86 = x86
        self.image = image
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

    def run(self, begin, end, call_sites):
        """``{call rva: {register: string}}`` for the given call sites."""
        x86 = self.x86
        image = self.image
        code = image.read(begin, end - begin)
        if not code:
            return {}
        insns = list(self.md.disasm(code, begin))
        at_index = {ins.address: k for k, ins in enumerate(insns)}
        stack = {}                     # (base, offset) -> byte
        xmm = {}                       # register name -> 16 bytes
        # register -> ("ptr", base, offset) | ("int", value).  rsp starts as the
        # entry stack pointer, so rsp and rbp slots share one frame.
        regs = {"rsp": ("ptr", "frame", 0)}
        zero = None                    # the zero flag, when known
        loops = collections.Counter()  # backward jump -> iterations in a row
        prologue = True                # until the first non-prologue instruction
        fixed = set()                  # frame registers, fixed in the body
        wanted = set(call_sites)
        out = {}

        def reg_of(op):
            return _full(insns[0].reg_name(op.reg)) if op.type == x86.X86_OP_REG else None

        def mem_key(ins, op):
            mem = op.mem
            if mem.index != 0 or mem.base == 0:
                return None
            base = _full(ins.reg_name(mem.base))
            if base == "rip":
                return ("rip", ins.address + ins.size + mem.disp)
            value = regs.get(base)
            if value and value[0] == "ptr":
                return (value[1], value[2] + mem.disp)
            if base in ("rbp", "rsp"):
                return (base, mem.disp)
            return None

        def load(key, size):
            if key is None:
                return None
            if key[0] == "rip":
                return image.read(key[1], size)
            values = [stack.get((key[0], key[1] + k)) for k in range(size)]
            return None if None in values else bytes(values)

        def store(key, value):
            if key is not None and key[0] != "rip":
                for k, byte in enumerate(value):
                    stack[(key[0], key[1] + k)] = byte

        def forget(key, size):
            if key is not None and key[0] != "rip":
                for k in range(size):
                    stack.pop((key[0], key[1] + k), None)

        def string_at(value):
            if not value or value[0] != "ptr":
                return None
            raw = bytearray()
            for k in range(96):
                byte = stack.get((value[1], value[2] + k))
                if byte is None:
                    return None
                if byte == 0:
                    break
                raw.append(byte)
            text = raw.decode("latin1")
            return text if IDENT_RE.match(text) else None

        index, steps, limit = 0, 0, self.MAX_STEPS_FACTOR * len(insns) + 1000
        while index < len(insns) and steps < limit:
            ins = insns[index]
            index += 1
            steps += 1
            name, ops = ins.mnemonic, ins.operands
            if prologue and not _prologue_step(ins):
                prologue = False
                fixed = {r for r in ("rsp", "rbp") if regs.get(r, ("",))[0] == "ptr"
                         and regs[r][1] == "frame"}
            if name in ("push", "pop"):
                if prologue and name == "push":
                    regs["rsp"] = ("ptr", "frame", regs["rsp"][2] - 8)
                elif name == "pop" and reg_of(ops[0]) not in fixed:
                    regs.pop(reg_of(ops[0]), None)
                continue
            if ops and ops[0].type == x86.X86_OP_REG and reg_of(ops[0]) in fixed \
                    and name not in ("cmp", "test"):
                continue                           # the epilogue's frame changes
            if ins.address in wanted:
                found = {}
                for reg in ARG_REGS:
                    text = string_at(regs.get(reg))
                    if text:
                        found[reg] = text
                out[ins.address] = found
            if name == "call":
                for reg in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
                    regs.pop(reg, None)
                for k in range(6):
                    xmm.pop("xmm%d" % k, None)
                zero = None
                continue
            if name in ("jne", "jnz") and ops and ops[0].type == x86.X86_OP_IMM:
                target = ops[0].imm
                if zero is False and ins.address - self.MAX_LOOP_BYTES <= target < ins.address \
                        and target in at_index and loops[ins.address] < self.MAX_LOOP_ITERATIONS:
                    loops[ins.address] += 1
                    index = at_index[target]
                else:
                    loops[ins.address] = 0
                continue
            if name.startswith("j"):
                continue
            if name == "lea" and ops[0].type == x86.X86_OP_REG:
                reg = reg_of(ops[0])
                mem = ops[1].mem
                base = _full(ins.reg_name(mem.base)) if mem.base else None
                if mem.index == 0 and base in regs and regs[base][0] == "int":
                    regs[reg] = ("int", (regs[base][1] + mem.disp) & 0xFFFFFFFFFFFFFFFF)
                else:
                    key = mem_key(ins, ops[1])
                    if key and key[0] != "rip":
                        regs[reg] = ("ptr", key[0], key[1])
                    else:
                        regs.pop(reg, None)
                continue
            if name in ("sub", "add", "dec", "inc") and ops[0].type == x86.X86_OP_REG:
                reg = reg_of(ops[0])
                if name in ("dec", "inc"):
                    delta = -1 if name == "dec" else 1
                elif len(ops) == 2 and ops[1].type == x86.X86_OP_IMM:
                    delta = ops[1].imm if name == "add" else -ops[1].imm
                else:
                    delta = None
                value = regs.get(reg)
                if delta is None or value is None:
                    regs.pop(reg, None)
                    zero = None
                elif value[0] == "int":
                    width = ops[0].size * 8
                    result = (value[1] + delta) & ((1 << width) - 1)
                    regs[reg] = ("int", result)
                    zero = result == 0
                else:
                    regs[reg] = ("ptr", value[1], value[2] + delta)
                    zero = None
                continue
            if name == "mov" and len(ops) == 2:
                if ops[0].type == x86.X86_OP_MEM:
                    key = mem_key(ins, ops[0])
                    size = ops[0].size
                    source = regs.get(reg_of(ops[1])) if ops[1].type == x86.X86_OP_REG else None
                    if ops[1].type == x86.X86_OP_IMM:
                        store(key, (ops[1].imm & ((1 << (8 * size)) - 1)).to_bytes(size, "little"))
                    elif source and source[0] == "int":
                        store(key, (source[1] & ((1 << (8 * size)) - 1)).to_bytes(size, "little"))
                    else:
                        forget(key, size)
                    continue
                reg = reg_of(ops[0])
                if ops[1].type == x86.X86_OP_IMM:
                    regs[reg] = ("int", ops[1].imm & ((1 << (8 * ops[0].size)) - 1))
                elif ops[1].type == x86.X86_OP_REG and reg_of(ops[1]) in regs:
                    regs[reg] = regs[reg_of(ops[1])]
                else:
                    regs.pop(reg, None)
                continue
            if name == "xor" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG \
                    and ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
                regs[reg_of(ops[0])] = ("int", 0)
                zero = True
                continue
            if name == "xor" and len(ops) == 2 and ops[0].type == x86.X86_OP_MEM \
                    and ops[1].type == x86.X86_OP_IMM:
                key = mem_key(ins, ops[0])
                size = ops[0].size
                old = load(key, size)
                if old is not None:
                    mask = (ops[1].imm & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
                    store(key, bytes(a ^ b for a, b in zip(old, mask)))
                    zero = not any(a ^ b for a, b in zip(old, mask))
                else:
                    forget(key, size)
                    zero = None
                continue
            if name in ("movdqu", "movdqa", "movups", "movaps", "movq", "movsd", "movlps") and len(ops) == 2:
                size = 8 if name in ("movq", "movsd", "movlps") else 16
                if ops[0].type == x86.X86_OP_REG and ins.reg_name(ops[0].reg).startswith("xmm"):
                    reg = ins.reg_name(ops[0].reg)
                    if ops[1].type == x86.X86_OP_MEM:
                        value = load(mem_key(ins, ops[1]), size)
                    else:
                        value = xmm.get(ins.reg_name(ops[1].reg))
                    if value is not None:
                        xmm[reg] = value[:size].ljust(16, b"\0")
                    else:
                        xmm.pop(reg, None)
                    continue
                if ops[0].type == x86.X86_OP_MEM:
                    key = mem_key(ins, ops[0])
                    value = xmm.get(ins.reg_name(ops[1].reg)) if ops[1].type == x86.X86_OP_REG else None
                    if value is not None:
                        store(key, value[:size])
                    else:
                        forget(key, size)
                    continue
            if name in ("xorps", "pxor", "xorpd") and len(ops) == 2 and ops[0].type == x86.X86_OP_REG:
                reg = ins.reg_name(ops[0].reg)
                if ops[1].type == x86.X86_OP_REG and ins.reg_name(ops[1].reg) == reg:
                    xmm[reg] = b"\0" * 16
                    continue
                if ops[1].type == x86.X86_OP_MEM:
                    other = load(mem_key(ins, ops[1]), 16)
                else:
                    other = xmm.get(ins.reg_name(ops[1].reg))
                if reg in xmm and other is not None:
                    xmm[reg] = bytes(a ^ b for a, b in zip(xmm[reg], other))
                else:
                    xmm.pop(reg, None)
                continue
            # Anything else: forget what it writes; it may change the flags.
            zero = None
            for op in ops:
                if op.type == x86.X86_OP_REG and op.access & 2:      # CS_AC_WRITE
                    reg = ins.reg_name(op.reg)
                    xmm.pop(reg, None)
                    regs.pop(_full(reg), None)
                elif op.type == x86.X86_OP_MEM and op.access & 2:
                    forget(mem_key(ins, op), max(op.size, 1))
        return out


_FULL = {}
for _q, _d, _w, _b in (("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"), ("rcx", "ecx", "cx", "cl"),
                       ("rdx", "edx", "dx", "dl"), ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
                       ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl")):
    for _r in (_q, _d, _w, _b):
        _FULL[_r] = _q
for _n in range(8, 16):
    for _s in ("", "d", "w", "b"):
        _FULL["r%d%s" % (_n, _s)] = "r%d" % _n


def _full(reg):
    return _FULL.get(reg, reg)


def _prologue_step(ins):
    """True for an x64 prologue instruction: a push, the stack allocation, the
    frame pointer set from the stack pointer, a register save or the
    ``__chkstk`` size."""
    name, text = ins.mnemonic, ins.op_str
    dest, _, source = text.partition(", ")
    if name == "push" or (name == "sub" and dest == "rsp"):
        return True
    if name in ("mov", "lea") and dest in ("rbp", "rax", "r11") and ("rsp" in source or "rax" in source
                                                                   or "r11" in source):
        return True
    if name in ("mov", "movaps", "movdqa", "movups") and "[" in dest and \
            any(base in dest for base in ("[rsp", "[rax", "[r11")) and "ptr" in dest and \
            not source.startswith(("0x", "-")) and source[:1].isalpha():
        return True
    return name == "mov" and dest == "eax" and source.startswith("0x")


def decode(image, reporters):
    """``{function begin: [(call rva, {register: string})]}`` (``.pdata`` entries)."""
    replay = Replay(image)
    found = {}
    for (begin, end), sites in sorted(reporter_calls(image, reporters).items()):
        strings = replay.run(begin, end, sites)
        found[begin] = [(site, strings.get(site, {})) for site in sorted(sites)]
    return found


def attribute(image, found, suffix=None):
    """``(rows, stats)``: name each function whose reporter calls agree on one name."""
    stats = collections.Counter()
    per_function = collections.defaultdict(list)
    for begin, calls in found.items():
        per_function[image.primary(begin)] += calls
    names = {}
    for function, calls in per_function.items():
        stats["functions"] += 1
        decoded = [strings for _site, strings in calls if strings]
        if not decoded:
            stats["nothing-decoded"] += 1
            continue
        # The name: one register slot holding a single string wherever it decoded
        # (with a suffix, ending in it; without one, at every call).
        common = None
        for reg in ARG_REGS:
            values = [strings.get(reg) for strings in decoded]
            distinct = {v for v in values if v is not None}
            if len(distinct) != 1:
                continue
            value = distinct.pop()
            if (value.endswith(suffix) if suffix else None not in values):
                common = value
                break
        if common is None:
            stats["no-common-name"] += 1
            continue
        names[function] = (common, len(decoded))
    holders = collections.Counter(name for name, _n in names.values())
    rows = []
    for function, (name, count) in sorted(names.items()):
        if holders[name] > 1:
            stats["name-in-several"] += 1
            continue
        rows.append((function, name, "func", "xor-decoded name, {} reporter calls".format(count)))
    stats["named"] = len(rows)
    return rows, stats


def scan(path, suffix=None):
    data = Path(path).read_bytes()
    image = Image(data)
    reporters = find_reporters(image)
    found = decode(image, reporters)
    rows, stats = attribute(image, found, suffix)
    stats["reporters"] = len(reporters)
    stats["reporter-calls"] = sum(len(calls) for calls in found.values())
    return hashlib.sha256(data).hexdigest(), reporters, found, rows, stats


def main(argv=None):
    from apply_name_table import write_table
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("exe", type=Path)
    ap.add_argument("--suffix", help="keep only names ending in this (ESO: _lua)")
    ap.add_argument("--out-dir", type=Path, default=REPO / "build" / "name_tables")
    ap.add_argument("--dump", type=Path, help="write every decoded call to this text file")
    args = ap.parse_args(argv)
    sha256, reporters, found, rows, stats = scan(args.exe, args.suffix)
    if args.dump:
        with args.dump.open("w", encoding="utf-8") as handle:
            for rva, n in sorted(reporters.items()):
                handle.write("reporter 0x{:08X} after {} byte loops\n".format(rva, n))
            for begin, calls in sorted(found.items()):
                for site, strings in calls:
                    handle.write("0x{:08X} 0x{:08X} {}\n".format(begin, site, strings))
    out = args.out_dir / sha256[:12] / "xor_names.csv"
    write_table(out, sha256, "xor_names", "xor_string_names.py XOR-obfuscated reporter strings", rows)
    print("{} reporters, {} calls in {} functions; {} named, {} without a common name, "
          "{} decoding nothing, {} names in several -> {}".format(
              stats["reporters"], stats["reporter-calls"], stats["functions"], stats["named"],
              stats["no-common-name"], stats["nothing-decoded"], stats["name-in-several"], out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
