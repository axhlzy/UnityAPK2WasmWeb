#!/usr/bin/env python3
"""Translate a closed AArch64 ELF export to freestanding WebAssembly."""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
from bisect import bisect_right
from heapq import heapify, heappop, heappush
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
from capstone.arm64_const import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

from crypto_aarch64 import crypto_simd
from elf_aarch64 import inspect
from lse_aarch64 import lse_atomic
from simd_aarch64 import float_simd, integer_simd

LOAD_BIAS = 0x10000

# AArch64-only EL0/EL1, baseline FP/ASIMD, and no optional extensions.
_ID_REGISTERS = {
    "id_aa64pfr0_el1": 0x11,
    "id_aa64pfr1_el1": 0,
    "id_aa64zfr0_el1": 0,
    "id_aa64isar0_el1": 0,
    "id_aa64isar1_el1": 0,
}


class Unsupported(ValueError):
    pass


def landing_pads(table, offset, extent):
    """Read the Itanium LSDA call-site table (landing pads relative to FDE start)."""
    def byte():
        nonlocal offset
        value = table[offset]
        offset += 1
        return value

    def uleb():
        value = 0
        for shift in range(0, 64, 7):
            part = byte()
            value |= (part & 127) << shift
            if part < 128:
                return value
        raise Unsupported("invalid LSDA ULEB128")

    if byte() != 0xff:
        raise Unsupported("explicit LPStart in LSDA")
    if byte() != 0xff:
        uleb()  # Offset to the type table; not needed for CFG discovery.
    encoding = byte()
    width = {2: 2, 3: 4, 4: 8}.get(encoding)
    if encoding != 1 and width is None:
        raise Unsupported(f"unsupported LSDA call-site encoding {encoding:#x}")

    def field():
        nonlocal offset
        if width is None:
            return uleb()
        value = int.from_bytes(table[offset:offset + width], "little")
        offset += width
        return value

    size = uleb()
    end = offset + size
    if end > len(table):
        raise Unsupported("truncated LSDA call-site table")
    pads = set()
    while offset < end:
        field()  # Protected call-site start.
        field()  # Protected call-site length.
        pad = field()
        uleb()   # Action index.
        if offset > end or pad >= extent:
            raise Unsupported("invalid LSDA landing pad")
        if pad:
            pads.add(pad)
    return pads


class Image:
    def __init__(self, path, libraries=(), infer_callbacks=()):
        self.loads = []
        self.code_ranges = []
        self.readonly_ranges = []
        self.symbols = {}
        self.unresolved = {}
        self.imports = {}
        self.initializers = []
        self.plt_ranges = []
        self.modules = {}
        self.plt_slots = {}
        self.function_pointer_roots = {}
        self.callback_entries = set()
        self.unwind_ends = set()
        self.unwind_ranges = {}
        self.exception_pads = {}
        self.base = LOAD_BIAS
        end = self.base
        modules = []
        exports = {}
        with ExitStack() as stack:
            for path in (path, *libraries):
                report = inspect(path)
                unsupported = set(report["relocations"]) - {"RELA", "PLT"}
                if unsupported:
                    raise Unsupported(f"{path.name}: unsupported relocation tables: {', '.join(sorted(unsupported))}")
                stream = stack.enter_context(path.open("rb"))
                elf = ELFFile(stream)
                alignment = max(4096, *(s["alignment"] for s in report["loads"]))
                bias = (end + alignment - 1) & -alignment
                plt = elf.get_section_by_name(".plt")
                if plt is not None:
                    start = bias + plt["sh_addr"]
                    self.plt_ranges.append((start, start + plt["sh_size"]))
                loads = [{**s, "address": s["address"] + bias} for s in report["loads"]]
                # Older linkers put .rodata in the same executable PT_LOAD as .text.
                # When section metadata exists, use it to separate code from data.
                for section in elf.iter_sections():
                    flags, size = section["sh_flags"], section["sh_size"]
                    if not flags & 2 or not size or section["sh_type"] == "SHT_NOBITS":
                        continue
                    start = bias + section["sh_addr"]
                    if flags & 4:
                        self.code_ranges.append((start, start + size))
                    elif not flags & 1:
                        self.readonly_ranges.append((start, start + size))
                if not elf.num_sections():
                    self.code_ranges.extend((s["address"], s["address"] + s["file_size"])
                                            for s in loads if s["flags"] & 1)
                    self.readonly_ranges.extend((s["address"], s["address"] + s["file_size"])
                                                for s in loads if s["flags"] == 4)
                end = max(s["address"] + s["memory_size"] for s in loads)
                self.modules[path.name] = (bias, end)
                if end - self.base > 128 << 20:
                    raise Unsupported("guest image exceeds 128 MiB")
                dynamic = next(s for s in elf.iter_segments() if s["p_type"] == "PT_DYNAMIC")
                if path.name in infer_callbacks and elf.get_section_by_name(".eh_frame") is not None:
                    lsda = elf.get_section_by_name(".gcc_except_table")
                    lsda_bytes = lsda.data() if lsda is not None else b""
                    for row in elf.get_dwarf_info().EH_CFI_entries():
                        if isinstance(row, FDE):
                            start = bias + row["initial_location"]
                            self.callback_entries.add(start)
                            if row["address_range"]:
                                end_pc = start + row["address_range"]
                                self.unwind_ends.add(end_pc)
                                self.unwind_ranges[start] = max(end_pc, self.unwind_ranges.get(start, 0))
                            if lsda is not None and row.lsda_pointer:
                                offset = row.lsda_pointer - lsda["sh_addr"]
                                if 0 <= offset < len(lsda_bytes):
                                    pads = landing_pads(lsda_bytes, offset, row["address_range"])
                                    if pads:
                                        self.exception_pads[start] = {start + pad for pad in pads}
                dynsym = elf.get_section_by_name(".dynsym")
                modules.append((stream, loads, bias, dynamic, dynsym, path.name))
                self.loads.extend(loads)
                if dynsym is not None:
                    for sym in dynsym.iter_symbols():
                        info = sym["st_info"]
                        if ((isinstance(sym["st_shndx"], int) or sym["st_shndx"] == "SHN_ABS")
                                and info["bind"] in ("STB_GLOBAL", "STB_WEAK")
                                and info["type"] not in ("STT_GNU_IFUNC", "STT_LOOS", "STT_TLS")
                                and sym["st_other"]["visibility"] in ("STV_DEFAULT", "STV_PROTECTED")):
                            exports.setdefault(sym.name, bias + sym["st_value"])
                for table in (dynsym, elf.get_section_by_name(".symtab")):
                    if table is None:
                        continue
                    for sym in table.iter_symbols():
                        if sym["st_info"]["type"] == "STT_FUNC" and isinstance(sym["st_shndx"], int):
                            if path.name in infer_callbacks:
                                self.callback_entries.add(bias + sym["st_value"])
                            addr = bias + sym["st_value"]
                            self.symbols[f"{path.name}!{sym.name}"] = addr
                            if len(modules) == 1:
                                self.symbols[sym.name] = addr
            self.data = bytearray(end - self.base)
            for stream, loads, bias, dynamic, dynsym, module_name in modules:
                for s in loads:
                    start = s["address"] - self.base
                    stream.seek(s["offset"])
                    self.data[start:start + s["file_size"]] = stream.read(s["file_size"])
                for table in dynamic.get_relocation_tables().values():
                    for reloc in table.iter_relocations():
                        kind = reloc["r_info_type"]
                        if kind == 0:
                            continue
                        addr = bias + reloc["r_offset"]
                        if not any(s["address"] <= addr <= s["address"] + s["memory_size"] - 8 for s in loads):
                            raise Unsupported(f"relocation outside segment at {addr:#x}")
                        index = reloc["r_info_sym"]
                        if kind == 1027 and not index:
                            target = bias
                        elif kind in (257, 1025, 1026) and index and dynsym is not None:
                            sym = dynsym.get_symbol(index)
                            if sym["st_shndx"] == "SHN_UNDEF":
                                target = exports.get(sym.name)
                                if target is None and sym["st_info"]["bind"] == "STB_WEAK" and kind != 1026:
                                    # Unresolved weak data/GOT symbols have address zero in ELF.
                                    target = 0
                                if target is None:
                                    if kind != 1026:
                                        self.unresolved[addr] = (sym.name, reloc["r_addend"])
                                        continue
                                    target = self.imports.setdefault(sym.name, 0x7ffe000000000000 + len(self.imports))
                            elif ((isinstance(sym["st_shndx"], int) or sym["st_shndx"] == "SHN_ABS")
                                  and sym["st_info"]["type"] not in ("STT_GNU_IFUNC", "STT_LOOS")):
                                # Bionic resolves defined non-TLS symbols relative to load_bias,
                                # including GNU ld's absolute section-end markers.
                                target = bias + sym["st_value"]
                            else:
                                raise Unsupported(f"unsupported symbolic relocation at {addr:#x}")
                        else:
                            raise Unsupported(f"unsupported AArch64 relocation {kind} at {addr:#x}")
                        struct.pack_into("<Q", self.data, addr - self.base,
                                         (target + reloc["r_addend"]) & ((1 << 64) - 1))
                        if kind == 1026:
                            self.plt_slots[addr] = target + reloc["r_addend"]
                        elif kind in (257, 1027) or (kind == 1025 and sym["st_info"]["type"] == "STT_FUNC"):
                            # Vtables and function-valued GOT entries survive stripping.
                            # Do not scan raw pointer-looking words.
                            pc = target + reloc["r_addend"]
                            if self.is_code(pc) and any(
                                    s["address"] <= addr <= s["address"] + s["file_size"] - 8 for s in loads
                            ) and not self.is_code(addr):
                                self.function_pointer_roots.setdefault(module_name, set()).add(pc)
            # The CLI takes DSOs in consumer-first order. Run constructors
            # dependency-first, with each module's DT_INIT before INIT_ARRAY.
            for _, _, bias, dynamic, _, _ in reversed(modules):
                tags = {tag.entry.d_tag: tag.entry.d_val for tag in dynamic.iter_tags()}
                if tags.get("DT_INIT"):
                    self.initializers.append(bias + tags["DT_INIT"])
                if tags.get("DT_INIT_ARRAYSZ"):
                    size = tags["DT_INIT_ARRAYSZ"]
                    offset = bias + tags.get("DT_INIT_ARRAY", 0) - self.base
                    if size % 8 or not 0 <= offset <= len(self.data) - size:
                        raise Unsupported("invalid AArch64 init array")
                    data = memoryview(self.data)[offset:offset + size]
                    self.initializers.extend(pc for pc, in struct.iter_unpack("<Q", data) if pc)

    def is_code(self, pc):
        return not pc % 4 and any(lo <= pc <= hi - 4 for lo, hi in self.code_ranges)

    def instruction(self, pc):
        if not self.is_code(pc):
            raise Unsupported(f"branch to non-code address {pc:#x}")
        off = pc - self.base
        return self.data[off:off + 4]


def register(ins, operand):
    if operand.type != ARM64_OP_REG:
        raise Unsupported("expected integer register")
    name = ins.reg_name(operand.reg)
    if name in ("lr", "fp"):
        name = {"lr": "x30", "fp": "x29"}[name]
    if name in ("xzr", "wzr"):
        return None, 32 if name[0] == "w" else 64
    if name in ("sp", "wsp"):
        return "cpu->sp", 32 if name == "wsp" else 64
    if name[0] in "xw" and name[1:].isdigit():
        return f"cpu->x[{name[1:]}]", 32 if name[0] == "w" else 64
    raise Unsupported(f"unsupported register {name}")


def constant(n):
    return f"UINT64_C({n & ((1 << 64) - 1)})"


def value(ins, op):
    bits = 64
    if op.type == ARM64_OP_IMM:
        result = constant(op.imm)
    else:
        reg, bits = register(ins, op)
        result = f"(uint{bits}_t){reg}" if reg else "0u"
    return shifted(op, result, bits)


def shifted(op, result, bits):
    from capstone import arm64_const as a
    if op.ext:
        exts = (a.ARM64_EXT_UXTB, a.ARM64_EXT_UXTH, a.ARM64_EXT_UXTW, a.ARM64_EXT_UXTX,
                a.ARM64_EXT_SXTB, a.ARM64_EXT_SXTH, a.ARM64_EXT_SXTW, a.ARM64_EXT_SXTX)
        if op.ext not in exts:
            raise Unsupported("extended operand")
        index = exts.index(op.ext)
        width = (8, 16, 32, 64)[index % 4]
        ty = "int" if index >= 4 else "uint"
        result = f"(uint64_t)({ty}{width}_t)({result})"
        bits = 64
    shift = op.shift.value
    if shift:
        kind = op.shift.type
        if kind == a.ARM64_SFT_LSL:
            return f"((uint{bits}_t)({result}) << {shift})"
        if kind == a.ARM64_SFT_LSR:
            return f"((uint{bits}_t)({result}) >> {shift})"
        if kind == a.ARM64_SFT_ASR:
            return f"(uint{bits}_t)((int{bits}_t)({result}) >> {shift})"
        if kind == a.ARM64_SFT_ROR:
            return f"(((uint{bits}_t)({result}) >> {shift}) | ((uint{bits}_t)({result}) << {bits - shift}))"
        raise Unsupported("unknown shift")
    return result


def assign(ins, op, expr):
    reg, bits = register(ins, op)
    return f"{reg} = (uint{bits}_t)({expr});" if reg else ""


def render(ins, enqueue, callees, local_targets=(), no_fallthrough=False, poll_signals=False):
    ops = ins.operands
    m = ins.mnemonic
    next_pc = ins.address + 4

    def jump(pc):
        enqueue(pc)
        if poll_signals and pc <= ins.address:
            return f"{{ if (SIGNAL_POLL && ++cpu->poll == 1024) signal_checkpoint(cpu, {constant(pc)}); goto L_{pc:x}; }}"
        return f"goto L_{pc:x};"

    def read(i):
        return value(ins, ops[i])

    def write(i, expr):
        return assign(ins, ops[i], expr)
    if m.startswith(("cas", "swp", "ldadd", "stadd", "ldclr", "stclr", "ldeor", "steor",
                     "ldset", "stset", "ldsmin", "stsmin", "ldsmax", "stsmax",
                     "ldumin", "stumin", "ldumax", "stumax")):
        atomic = lse_atomic(m, ins.op_str)
        if atomic is not None:
            return atomic + " " + jump(next_pc)
    scalar_simd = (m in ("cmeq", "fcvtzs", "fcvtzu", "fmadd", "fmsub", "fnmadd", "fnmsub")
                   and ins.op_str.startswith(("s", "d")))
    if re.search(r"\bv\d+\.", ins.op_str) or scalar_simd:
        try:
            if m.startswith("f") or m in ("scvtf", "ucvtf"):
                vec = float_simd(m, ins.op_str)
            else:
                vec = crypto_simd(m, ins.op_str)
                if vec is None:
                    vec = integer_simd(m, ins.op_str)
        except ValueError as exc:
            raise Unsupported(str(exc)) from exc
        if vec is not None:
            return vec + " " + jump(next_pc)
    if m in ("brk", "udf", "hlt"):
        return "TRAP(10, return_pc, 0);"

    if m in ("paciasp", "autiasp", "xpaclri", "autia1716", "autib1716"):
        # Model execution on an AArch64 target without the optional PAuth
        # extension: these HINT encodings do not change LR. RET still checks it.
        return jump(next_pc)
    if m == "ret" and not ins.op_str:
        return "if (cpu->x[30] != return_pc) TRAP(2, return_pc, cpu->x[30]); return;"
    def after_call():
        if no_fallthrough:
            return "if (cpu->unwind) return; TRAP(1, return_pc, cpu->x[30]);"
        return ("if (cpu->unwind) { if (cpu->sp != caller_sp) return; goto ResumeJump; } "
                + jump(next_pc))
    if m == "b" and ops[0].type == ARM64_OP_IMM:
        return jump(ops[0].imm)
    if m == "bl":
        target = ops[0].imm
        callees.add(target)
        ra = constant(next_pc)
        return f"uint64_t caller_sp = cpu->sp; cpu->x[30] = {ra}; F_{target:x}(cpu, {ra}); " + after_call()
    if m == "blr":
        ra = constant(next_pc)
        return f"uint64_t caller_sp = cpu->sp; t = {read(0)}; cpu->x[30] = {ra}; dispatch(cpu, t, {ra}); " + after_call()
    if m == "br":
        if local_targets:
            cases = " ".join(f"case {constant(target)}: {jump(target)}" for target in local_targets)
            return f"switch ({read(0)}) {{ {cases} default: TRAP(11, {read(0)}, return_pc); }}"
        return f"dispatch(cpu, {read(0)}, return_pc); return;"
    if m in ("cbz", "cbnz", "tbz", "tbnz"):
        predicate = read(0)
        if m.startswith("tb"):
            predicate = f"({predicate} & (UINT64_C(1) << {ops[1].imm}))"
        op = "!=" if m.endswith("nz") else "=="
        return f"if ({predicate} {op} 0) {jump(ops[-1].imm)} " + jump(next_pc)
    cond = {"eq": "z", "ne": "!z", "mi": "n", "pl": "!n", "hs": "c", "lo": "!c",
            "hi": "c && !z", "ls": "!c || z", "ge": "n == v", "lt": "n != v",
            "gt": "!z && n == v", "le": "z || n != v", "vs": "v", "vc": "!v"}
    def condition(name):
        name = {"cs": "hs", "cc": "lo"}.get(name, name)
        if name in ("al", "nv"):
            return "1"
        if name not in cond:
            raise Unsupported(f"unknown condition {name}")
        return re.sub(r"\b[nzcv]\b", lambda f: f"cpu->{f[0]}", cond[name])

    if m.startswith("b."):
        return f"if ({condition(m[2:])}) {jump(ops[0].imm)} " + jump(next_pc)
    if m in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
        pred = condition(ins.op_str.rsplit(",", 1)[1].strip())
        if m in ("cset", "csetm"):
            yes, no = ("1u" if m == "cset" else "UINT64_MAX"), "0u"
        elif m in ("cinc", "cinv", "cneg"):
            no = read(1)
            yes = {"cinc": f"({no} + 1u)", "cinv": f"(~({no}))", "cneg": f"(0u - ({no}))"}[m]
        else:
            yes, other = read(1), read(2)
            no = {"csel": other, "csinc": f"({other} + 1u)",
                  "csinv": f"(~({other}))", "csneg": f"(0u - ({other}))"}[m]
        code = write(0, f"({pred}) ? ({yes}) : ({no})")
    elif m in ("adc", "adcs", "sbc", "sbcs", "ngc", "ngcs"):
        _, bits = register(ins, ops[0])
        lhs, rhs = ("0u", read(1)) if m.startswith("ng") else (read(1), read(2))
        if not m.startswith("ad"):
            rhs = f"~({rhs})"
        expr = f"carry{bits}(cpu, {lhs}, {rhs}, {int(m.endswith('s'))})"
        # ADCS/SBCS with a zero-register destination still update NZCV.
        code = write(0, expr) or f"(void){expr};"
    elif m in ("ccmp", "ccmn"):
        _, bits = register(ins, ops[0])
        pred = condition(ins.op_str.rsplit(",", 1)[1].strip())
        fallback = ops[2].imm
        code = f"if ({pred}) flags{bits}(cpu, {read(0)}, {read(1)}, {int(m == 'ccmp')}); else {{"
        code += " ".join(f"cpu->{flag} = {(fallback >> bit) & 1};" for bit, flag in enumerate("vczn"))
        code += "}"
    elif m in ("tst", "ands", "bics"):
        test = m == "tst"
        first = 0 if test else 1
        _, bits = register(ins, ops[first])
        rhs = read(first + 1)
        if m == "bics":
            rhs = f"~({rhs})"
        code = (f"t = (uint{bits}_t)(({read(first)}) & ({rhs})); "
                f"cpu->n = t >> {bits - 1}; cpu->z = !t; cpu->c = cpu->v = 0;")
        if not test:
            code += write(0, "t")
    elif m in ("cmp", "cmn", "adds", "subs"):
        compare = m in ("cmp", "cmn")
        src = 0 if compare else 1
        _, bits = register(ins, ops[src])
        code = f"t = flags{bits}(cpu, {read(src)}, {read(src + 1)}, {int(m in ('cmp', 'subs'))});"
        if not compare:
            code += write(0, "t")
    elif m == "mov" and ins.op_str.startswith("v"):
        names = [re.fullmatch(r"v(\d+)\.(8b|16b|4h|8h|2s|4s|2d)", x.strip())
                 for x in ins.op_str.split(",")]
        if len(names) != 2 or not all(names) or names[0][2] != names[1][2]:
            raise Unsupported("SIMD MOV arrangement")
        dst, src = (f"cpu->simd[{n[1]}]" for n in names)
        high = f"{src}[1]" if names[0][2] in ("16b", "8h", "4s", "2d") else "0u"
        code = f"{dst}[0] = {src}[0]; {dst}[1] = {high};"
    elif m == "mov":
        code = write(0, read(1))
    elif m == "movk":
        dst, _ = register(ins, ops[0])
        mask = constant(~(0xffff << ops[1].shift.value))
        code = write(0, f"({dst} & {mask}) | {read(1)}")
    elif m in ("adr", "adrp"):
        code = write(0, constant(ops[1].imm))
    elif m in ("add", "sub", "mul", "and", "orr", "eor", "lsl", "lsr") and len(ops) == 3:
        operator = {"add": "+", "sub": "-", "mul": "*", "and": "&", "orr": "|", "eor": "^", "lsl": "<<", "lsr": ">>"}[m]
        _, bits = register(ins, ops[0])
        right = read(2)
        if m in ("lsl", "lsr"):
            right = f"({right} & {bits - 1}u)"
        code = write(0, f"(uint{bits}_t)({read(1)}) {operator} {right}")
    elif m in ("bic", "orn", "eon", "mvn") and (m == "mvn" or len(ops) == 3):
        if m == "mvn":
            expr = f"~({read(1)})"
        else:
            op = {"bic": "&", "orn": "|", "eon": "^"}[m]
            expr = f"({read(1)}) {op} ~({read(2)})"
        code = write(0, expr)
    elif m == "extr":
        _, bits = register(ins, ops[0])
        shift = ops[3].imm
        expr = read(2) if shift == 0 else f"(({read(2)} >> {shift}) | ((uint64_t)({read(1)}) << {bits - shift}))"
        code = write(0, expr)
    elif m in ("asr", "ror"):
        _, bits = register(ins, ops[0])
        n = f"(({read(2)}) & {bits - 1}u)"
        x = read(1)
        expr = (f"(int{bits}_t)({x}) >> {n}" if m == "asr" else
                f"(({x}) >> {n}) | (({x}) << ((0u - {n}) & {bits - 1}u))")
        code = write(0, expr)
    elif m in ("ubfx", "sbfx", "ubfiz", "sbfiz", "bfi", "bfxil", "bfc", "ubfm", "sbfm", "bfm"):
        dst, bits = register(ins, ops[0])
        src = "0u" if m == "bfc" else read(1)
        lsb, length = (op.imm for op in ops[-2:])
        if m in ("ubfm", "sbfm", "bfm"):
            if length >= lsb:
                length = length - lsb + 1
                m = {"ubfm": "ubfx", "sbfm": "sbfx", "bfm": "bfxil"}[m]
            else:
                lsb, length = bits - lsb, length + 1
                m = {"ubfm": "ubfiz", "sbfm": "sbfiz", "bfm": "bfi"}[m]
        if not (0 <= lsb < bits and 1 <= length <= bits - lsb):
            raise Unsupported("invalid bitfield bounds")
        mask = (1 << length) - 1
        extract = m in ("ubfx", "sbfx", "bfxil")
        field = f"((uint64_t)({src}) >> {lsb})" if extract else f"(uint64_t)({src})"
        if m in ("sbfx", "sbfiz"):
            sign = constant(1 << (length - 1))
            field = f"((({field} & {constant(mask)}) ^ {sign}) - {sign})"
        else:
            field = f"({field} & {constant(mask)})"
        if not extract:
            field = f"({field} << {lsb})"
        if m in ("bfi", "bfxil", "bfc"):
            keep = constant(~(mask << (0 if extract else lsb)))
            field = f"(({dst or '0u'}) & {keep}) | {field}"
        code = write(0, field)
    elif m in ("udiv", "sdiv"):
        _, bits = register(ins, ops[0])
        signed = m == "sdiv"
        ty = ("int" if signed else "uint") + f"{bits}_t"
        code = f"{ty} a = ({ty})({read(1)}), b = ({ty})({read(2)}); "
        overflow = f"b == -1 && a == INT{bits}_MIN ? a : " if signed else ""
        code += write(0, f"!b ? 0 : {overflow}a / b")
    elif m in ("clz", "cls", "rbit", "rev", "rev16", "rev32", "rev64"):
        _, bits = register(ins, ops[0])
        code = f"uint{bits}_t a = {read(1)}; "
        if m == "cls":
            code += f"a ^= (uint{bits}_t)((int{bits}_t)a >> {bits - 1}); "
        if m in ("clz", "cls"):
            builtin = "__builtin_clz" if bits == 32 else "__builtin_clzll"
            expr = f"(a ? {builtin}(a) : {bits}) - {int(m == 'cls')}"
        elif m == "rbit":
            expr = f"reverse_bits(a, {bits})"
        else:
            n = {"rev": bits, "rev16": 16, "rev32": 32, "rev64": 64}[m]
            mask = (1 << n) - 1
            expr = " | ".join(f"((uint{bits}_t)__builtin_bswap{n}((a >> {k}) & {constant(mask)}) << {k})"
                              for k in range(0, bits, n))
        code += write(0, expr)
    elif m in ("umull", "smull", "umaddl", "smaddl", "umsubl", "smsubl", "umulh", "smulh"):
        ty = "int32_t" if m.startswith("s") else "uint32_t"
        if m.endswith("h"):
            expr = f"multiply_high({read(1)}, {read(2)}, {int(m.startswith('s'))})"
        else:
            product = f"((uint64_t)({ty})({read(1)}) * (uint64_t)({ty})({read(2)}))"
            expr = product if m.endswith("ll") else f"({read(3)}) {'-' if 'sub' in m else '+'} {product}"
        code = write(0, expr)
    elif m in ("crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch", "crc32cw", "crc32cx"):
        n = {"b": 1, "h": 2, "w": 4, "x": 8}[m[-1]]
        polynomial = "0x82f63b78u" if m[5] == "c" else "0xedb88320u"
        code = write(0, f"crc32_step({read(1)}, {read(2)}, {n}, {polynomial})")
    elif m == "neg":
        code = write(0, f"0u - ({read(1)})")
    elif m == "negs":
        _, bits = register(ins, ops[0])
        code = f"t = flags{bits}(cpu, 0u, {read(1)}, 1); " + write(0, "t")
    elif m in ("madd", "msub", "mneg"):
        product = f"((uint64_t)({read(1)}) * ({read(2)}))"
        accum = "0u" if m == "mneg" else read(3)
        code = write(0, f"({accum}) {'+' if m == 'madd' else '-'} {product}")
    elif m in ("sxtb", "sxth", "sxtw", "uxtb", "uxth"):
        width = {"b": 8, "h": 16, "w": 32}[m[-1]]
        ty = "int" if m.startswith("s") else "uint"
        code = write(0, f"({ty}{width}_t)({read(1)})")
    elif m in ("ldxp", "ldaxp", "stxp", "stlxp"):
        load = m.startswith("ld")
        arg = 0 if load else 1
        _, bits = register(ins, ops[arg])
        width = bits // 8
        mo = ops[arg + 2]
        base = ins.reg_name(mo.mem.base)
        address = "cpu->sp" if base == "sp" else f"cpu->x[{ {'fp': '29', 'lr': '30'}.get(base, base[1:]) }]"
        size = 2 * width
        code = f"t = {address}; if (t & {size - 1}u) TRAP(12, t, return_pc); (void)address(t, {size}); "
        if load:
            code += (f"load_pair(cpu, t, {width}); " + write(0, "cpu->exclusive_value")
                     + write(1, "cpu->exclusive_second"))
        else:
            code += (f"unsigned stored = store_pair(cpu, t, {width}, {read(1)}, {read(2)}); "
                     + write(0, "!stored"))
    elif m in ("ld1r", "ld2r", "ld3r", "ld4r"):
        match = re.fullmatch(r"\{([^}]+)\}, \[(x\d+|sp|fp|lr)\](?:, (#(?:0x[0-9a-f]+|\d+)|x\d+|fp|lr))?", ins.op_str)
        if not match:
            raise Unsupported("SIMD replicate arrangement")
        names, base, increment = match.groups()
        regs = [re.fullmatch(r"v(\d+)\.(8b|16b|4h|8h|2s|4s|1d|2d)", name.strip()) for name in names.split(",")]
        if len(regs) != int(m[2]) or not all(regs) or len({r[2] for r in regs}) != 1:
            raise Unsupported("SIMD replicate register list")
        shape = regs[0][2]
        width = {"b": 1, "h": 2, "s": 4, "d": 8}[shape[-1]]
        repeat = constant(((1 << 64) - 1) // ((1 << (width * 8)) - 1))
        large = int(shape[:-1]) * width == 16
        aliases = {"fp": "29", "lr": "30"}
        addr = "cpu->sp" if base == "sp" else f"cpu->x[{aliases.get(base, base[1:])}]"
        code = " ".join(
            f"t = (uint64_t)load{width}({addr} + {i * width}u) * {repeat}; "
            f"cpu->simd[{reg[1]}][0] = t; cpu->simd[{reg[1]}][1] = {'t' if large else '0u'};"
            for i, reg in enumerate(regs))
        if increment:
            step = (f"{int(increment[1:], 0)}u" if increment.startswith("#")
                    else f"cpu->x[{aliases.get(increment, increment[1:])}]")
            code += f"{addr} += {step};"
    elif m in ("ld1", "st1", "ld2", "st2", "ld3", "st3", "ld4", "st4") and \
            (shape := re.fullmatch(r"\{([^}]+)\}, \[(x\d+|sp|fp|lr)\](?:, (#(?:0x[0-9a-f]+|\d+)|x\d+))?", ins.op_str)):
        names, base, increment = shape.groups()
        registers = [re.fullmatch(r"v(\d+)\.(8b|16b|4h|8h|2s|4s|1d|2d)", name.strip())
                     for name in names.split(",")]
        if not all(registers) or len({n[2] for n in registers}) != 1:
            raise Unsupported("SIMD structure register arrangement")
        shape = registers[0][2]
        count, width = int(shape[:-1]), {"b": 1, "h": 2, "s": 4, "d": 8}[shape[-1]]
        nst = int(m[-1])
        if nst != 1 and nst != len(registers):
            raise Unsupported("SIMD structure register count")
        addr = "cpu->sp" if base == "sp" else f"cpu->x[{ {'fp': '29', 'lr': '30'}.get(base, base[1:]) }]"
        code = f"t = {addr}; "
        for j, reg in enumerate(registers):
            if m.startswith("ld"):
                code += f"cpu->simd[{reg[1]}][0] = cpu->simd[{reg[1]}][1] = 0; "
            for lane in range(count):
                at = (j * count + lane if nst == 1 else lane * nst + j) * width
                word, shift = divmod(lane * width * 8, 64)
                slot = f"cpu->simd[{reg[1]}][{word}]"
                if m.startswith("ld"):
                    code += f"{slot} |= (uint64_t)load{width}(t + {at}u) << {shift}; "
                else:
                    code += f"store{width}(t + {at}u, {slot} >> {shift}); "
        if increment:
            step = (f"{int(increment[1:], 0)}u" if increment.startswith("#")
                    else f"cpu->x[{increment[1:]}]")
            code += f"{addr} = t + {step};"
    elif m in ("ld1", "st1", "ld2", "st2", "ld3", "st3", "ld4", "st4"):
        match = re.fullmatch(r"\{([^}]+)\}\[(0x[0-9a-f]+|\d+)\], \[(x\d+|sp|fp|lr)\](?:, (#(?:0x[0-9a-f]+|\d+)|x\d+|fp|lr))?", ins.op_str)
        if not match:
            raise Unsupported("SIMD lane access arrangement")
        names, lane, base, increment = match.groups()
        regs = [re.fullmatch(r"v(\d+)\.([bhsd])", name.strip()) for name in names.split(",")]
        if len(regs) != int(m[-1]) or not all(regs) or len({r[2] for r in regs}) != 1:
            raise Unsupported("SIMD lane access register list")
        width = {"b": 1, "h": 2, "s": 4, "d": 8}[regs[0][2]]
        lane = int(lane, 0)
        if lane >= 16 // width:
            raise Unsupported("SIMD lane out of range")
        word, shift = divmod(lane * width * 8, 64)
        mask = constant(~(((1 << (width * 8)) - 1) << shift))
        aliases = {"fp": "29", "lr": "30"}
        addr = "cpu->sp" if base == "sp" else f"cpu->x[{aliases.get(base, base[1:])}]"
        lines = []
        for index, reg in enumerate(regs):
            slot = f"cpu->simd[{reg[1]}][{word}]"
            mem = f"{addr} + {index * width}u"
            if m.startswith("st"):
                lines.append(f"store{width}({mem}, {slot} >> {shift});")
            else:
                lines.append(f"{slot} = ({slot} & {mask}) | ((uint64_t)load{width}({mem}) << {shift});")
        if increment:
            step = (f"{int(increment[1:], 0)}u" if increment.startswith("#")
                    else f"cpu->x[{aliases.get(increment, increment[1:])}]")
            lines.append(f"{addr} += {step};")
        code = " ".join(lines)
    elif m in ("ldxr", "ldaxr", "stxr", "stlxr", "ldxrb", "ldaxrb", "stxrb", "stlxrb",
               "ldxrh", "ldaxrh", "stxrh", "stlxrh"):
        load = m.startswith("ld")
        arg = 0 if load else 1
        _, bits = register(ins, ops[arg])
        width = 1 if m.endswith("b") else 2 if m.endswith("h") else bits // 8
        mo = ops[arg + 1]
        if mo.type != ARM64_OP_MEM or mo.mem.index or mo.mem.disp or ins.writeback:
            raise Unsupported("exclusive address must be a base register")
        name = ins.reg_name(mo.mem.base)
        base = "cpu->sp" if name == "sp" else f"cpu->x[{ {'fp': '29', 'lr': '30'}.get(name, name[1:]) }]"
        code = f"t = {base}; if (t & {width - 1}u) TRAP(13, t, return_pc); "
        if load:
            code += (f"cpu->exclusive_value = atomic_read{width}(t); " + write(0, "cpu->exclusive_value")
                     + f"cpu->exclusive = t; cpu->exclusive_size = {width};")
        else:
            code += (f"unsigned stored = cpu->exclusive_size == {width} && cpu->exclusive == t && "
                     f"atomic_replace{width}(t, cpu->exclusive_value, {read(1)}); "
                     "cpu->exclusive_size = 0; " + write(0, "!stored"))
    elif m == "mrs" and ins.op_str.rsplit(",", 1)[-1].strip().lower() == "tpidr_el0":
        code = write(0, "cpu->tls_base")
    elif m == "mrs" and (sysreg := ins.op_str.rsplit(", ", 1)[-1]) in _ID_REGISTERS:
        code = write(0, constant(_ID_REGISTERS[sysreg]))
    elif m == "stg":
        # The ABI does not advertise MTE. Executing STG is illegal on this CPU.
        return "FAULT(0u, 0u, 5);"
    elif m == "mrs" and ins.op_str.endswith(", nzcv"):
        code = write(0, " | ".join(f"(uint64_t)cpu->{flag} << {28 + bit}" for bit, flag in enumerate("vczn")))
    elif m == "msr" and ins.op_str.startswith("nzcv, "):
        code = f"t = {read(1)}; " + " ".join(
            f"cpu->{flag} = (t >> {28 + bit}) & 1u;" for bit, flag in enumerate("vczn"))
    elif m == "mrs" and (sysreg := ins.op_str.rsplit(", ", 1)[-1]) in ("fpcr", "fpsr"):
        code = write(0, f"cpu->{sysreg}")
    elif m == "msr" and (sysreg := ins.op_str.split(", ", 1)[0]) in ("fpcr", "fpsr"):
        code = f"cpu->{sysreg} = (uint32_t)({read(1)});"
    elif m in ("sev", "sevl", "wfe"):
        # Event wait is a hint and can wake spuriously. Guest polling loops
        # still observe shared memory and the scheduler's signal checkpoints.
        code = ""
    elif m == "clrex":
        code = "cpu->exclusive_size = 0;"
    elif m in ("ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldp", "stp", "ldur", "stur", "ldar", "stlr",
               "ldarb", "ldarh", "stlrb", "stlrh",
               "ldurb", "ldurh", "sturb", "sturh", "ldrsb", "ldrsh", "ldrsw", "ldursb", "ldursh", "ldursw", "ldpsw"):
        signed = m in ("ldrsb", "ldrsh", "ldrsw", "ldursb", "ldursh", "ldursw", "ldpsw")
        pair = m in ("ldp", "stp", "ldpsw")
        load = m.startswith("ld")
        dst = ins.reg_name(ops[0].reg)
        simd = dst[0] in "bhsdq" and dst[1:].isdigit()
        if simd:
            width = {"b": 1, "h": 2, "s": 4, "d": 8, "q": 16}[dst[0]]
        else:
            _, bits = register(ins, ops[0])
            width = 1 if m.endswith("b") else 2 if m.endswith("h") else 4 if m.endswith("sw") else bits // 8
        mo = ops[1 + pair]
        update = ""
        if mo.type == ARM64_OP_IMM and m == "ldr":
            code = f"t = {constant(mo.imm)};"
        elif mo.type == ARM64_OP_MEM:
            regname = ins.reg_name(mo.mem.base)
            reg = "cpu->sp" if regname == "sp" else f"cpu->x[{ {'fp': '29', 'lr': '30'}.get(regname, regname[1:]) }]"
            offset = constant(mo.mem.disp)
            if mo.mem.index:
                name = ins.reg_name(mo.mem.index)
                index = {"fp": "29", "lr": "30"}.get(name, name[1:])
                bits = 32 if name.startswith("w") else 64
                expr = "0u" if name.endswith("zr") else f"(uint{bits}_t)cpu->x[{index}]"
                offset = shifted(mo, expr, bits)
            code = f"t = {reg} + {offset};"
            if ins.writeback:
                update = f"{reg} = t;" if len(ops) == 2 + pair else f"{reg} = t + {read(2 + pair)};"
        else:
            raise Unsupported("unsupported load/store addressing")
        prefix = code
        code = ""
        stack_access = (mo.type == ARM64_OP_MEM and regname == "sp"
                        and not mo.mem.index and not m.startswith(("ldar", "stlr")))
        if stack_access:
            span = width * (2 if pair else 1)
            prefix += f"unsigned char *s = stack_address(cpu, t, {span}u);"
        fast = []
        for i in range(2 if pair else 1):
            addr = f"t + {i * width}u"
            if simd:
                reg = f"cpu->simd[{ins.reg_name(ops[i].reg)[1:]}]"
                if load:
                    code += f"{reg}[0] = load{min(width, 8)}({addr});"
                    code += f"{reg}[1] = " + (f"load8({addr} + 8u);" if width == 16 else "0;")
                else:
                    code += f"store{min(width, 8)}({addr}, {reg}[0]);"
                    if width == 16:
                        code += f"store8({addr} + 8u, {reg}[1]);"
                if stack_access:
                    for lane in range(2 if width == 16 else 1):
                        size = min(width, 8)
                        slot = f"{reg}[{lane}]"
                        ptr = f"s + {i * width + lane * 8}u"
                        if load:
                            fast.append(f"{slot} = raw_load{size}({ptr});")
                        else:
                            fast.append(f"raw_store{size}({ptr}, {slot});")
                    if load and width != 16:
                        fast.append(f"{reg}[1] = 0;")
            elif m.startswith(("ldar", "stlr")):
                code += (write(i, f"atomic_read{width}({addr})") if load
                         else f"atomic_write{width}({addr}, {read(i)});")
            else:
                if load:
                    expr = f"load{width}({addr})"
                    code += write(i, f"(int{8 * width}_t){expr}" if signed else expr)
                else:
                    code += f"store{width}({addr}, {read(i)});"
                if stack_access:
                    ptr = f"s + {i * width}u"
                    if load:
                        expr = f"raw_load{width}({ptr})"
                        fast.append(write(i, f"(int{8 * width}_t){expr}" if signed else expr))
                    else:
                        fast.append(f"raw_store{width}({ptr}, {read(i)});")
        code = prefix + ("if (s) {" + "".join(fast) + "} else {" + code + "}" if stack_access else code)
        code += update
    elif m in ("movi", "mvni") or (m in ("bic", "orr") and len(ops) == 2):
        dest = ins.op_str.split(",", 1)[0].strip()
        simd = re.fullmatch(r"v(\d+)\.(\d+)([bhsd])", dest)
        if simd:
            regno, lanes, fmt = simd.groups()
            width = {"b": 8, "h": 16, "s": 32, "d": 64}[fmt]
            bits = int(lanes) * width
        elif re.fullmatch(r"d\d+", dest):
            regno, width, bits = dest[1:], 64, 64
        else:
            raise Unsupported("unknown SIMD immediate arrangement")
        lane_mask = (1 << width) - 1
        imm = ops[1].imm << ops[1].shift.value
        if "msl" in ins.op_str:
            imm |= (1 << ops[1].shift.value) - 1
        if m == "mvni":
            imm = ~imm
        word = constant((imm & lane_mask) * (((1 << 64) - 1) // lane_mask))
        if m in ("bic", "orr"):
            reg = f"cpu->simd[{regno}]"
            op = "&= ~" if m == "bic" else "|= "
            code = f"{reg}[0] {op}{word};"
            code += f"{reg}[1] {op}{word};" if bits == 128 else f"{reg}[1] = 0;"
        else:
            code = f"cpu->simd[{regno}][0] = {word}; cpu->simd[{regno}][1] = {word if bits == 128 else '0u'};"
    elif m in ("fcvtl", "fcvtl2"):
        pair = re.fullmatch(r"v(\d+)\.2d, v(\d+)\.(2s|4s)", ins.op_str)
        if not pair or pair[3] != ("4s" if m == "fcvtl2" else "2s"):
            raise Unsupported("unsupported floating-point widening arrangement")
        dst, src = pair[1], pair[2]
        word = int(m == "fcvtl2")
        code = (f"t = cpu->simd[{src}][{word}]; "
                f"cpu->simd[{dst}][0] = box_d(unbox_s(t)); "
                f"cpu->simd[{dst}][1] = box_d(unbox_s(t >> 32));")
    elif m in ("fneg", "fabs", "fcvt"):
        dst, src = (ins.reg_name(o.reg) for o in ops)
        if any(n[0] not in "sd" or not n[1:].isdigit() for n in (dst, src)):
            raise Unsupported("scalar floating-point operand required")
        dg, sg = (f"cpu->simd[{n[1:]}]" for n in (dst, src))
        raw = f"{sg}[0]"
        sign = constant(1 << (31 if src[0] == "s" else 63))
        expr = {"fneg": f"{raw} ^ {sign}", "fabs": f"{raw} & ~{sign}",
                "fcvt": f"box_{dst[0]}(unbox_{src[0]}({raw}))"}[m]
        code = f"{dg}[0] = {expr}; {dg}[1] = 0;"
    elif m in ("fsqrt", "fabd", "fmax", "fmin", "fmaxnm", "fminnm",
               "frintp", "frintm", "frinta", "frintz", "frintx", "frinti", "frintn"):
        args = [ins.reg_name(o.reg) for o in ops]
        dst = args[0]
        if dst[0] not in "sd" or any(a[0] != dst[0] or not a[1:].isdigit() for a in args):
            raise Unsupported("expected scalar floating-point operation")
        fmt = dst[0]
        vals = [f"unbox_{fmt}(cpu->simd[{a[1:]}][0])" for a in args[1:]]
        if m.startswith("frint"):
            fn = {"frintp": "__builtin_ceil", "frintm": "__builtin_floor", "frinta": "nearest_away",
                  "frintz": "__builtin_trunc", "frintx": "nearest_even", "frinti": "nearest_even",
                  "frintn": "nearest_even"}[m]
            expr = f"{fn}({vals[0]})"
        elif m == "fsqrt":
            expr = f"__builtin_sqrt{('f' if fmt == 's' else '')}({vals[0]})"
        elif m == "fabd":
            expr = f"__builtin_fabs{('f' if fmt == 's' else '')}({vals[0]} - {vals[1]})"
        else:
            a, b = vals
            expr = f"fp_{m[1:4]}({a}, {b})"
            if m.endswith("nm"):
                expr = f"({a} != {a} ? {b} : {b} != {b} ? {a} : {expr})"
        code = f"cpu->simd[{dst[1:]}][0] = box_{fmt}({expr}); cpu->simd[{dst[1:]}][1] = 0;"
    elif m == "fmov":
        from capstone.arm64_const import ARM64_OP_FP
        dst = ins.reg_name(ops[0].reg)
        src = ins.reg_name(ops[1].reg) if ops[1].type == ARM64_OP_REG else ""
        if len(ops) != 2:
            raise Unsupported("FMOV operands")
        upper = re.fullmatch(r"(x\d+|xzr), v(\d+)\.d\[1\]", ins.op_str)
        insert = re.fullmatch(r"v(\d+)\.d\[1\], (x\d+|xzr)", ins.op_str)
        is_scalar = dst[0] in "sdh" and dst[1:].isdigit()
        if upper:
            code = write(0, f"cpu->simd[{upper[2]}][1]")
        elif insert:
            code = f"cpu->simd[{insert[1]}][1] = {read(1)};"
        elif "[" in ins.op_str:
            raise Unsupported("FMOV lane")
        elif is_scalar:
            if ops[1].type == ARM64_OP_FP:
                fmt = {"h": "<e", "s": "<f", "d": "<d"}[dst[0]]
                raw = constant(int.from_bytes(struct.pack(fmt, ops[1].fp), "little"))
            elif src and src[0] in "sdh" and src[1:].isdigit():
                raw = f"cpu->simd[{src[1:]}][0]"
            else:
                raw = read(1)
            ty = {"h": "uint16_t", "s": "uint32_t", "d": "uint64_t"}[dst[0]]
            code = f"cpu->simd[{dst[1:]}][0] = ({ty})({raw}); cpu->simd[{dst[1:]}][1] = 0;"
        elif src and src[0] in "sdh" and src[1:].isdigit():
            code = write(0, f"cpu->simd[{src[1:]}][0]")
        else:
            raise Unsupported("FMOV operands")
    elif m in ("scvtf", "ucvtf"):
        dst = ins.reg_name(ops[0].reg)
        scaled = len(ops) == 3 and ops[2].type == ARM64_OP_IMM
        if (len(ops) != 2 and not scaled) or dst[0] not in "sd" or not dst[1:].isdigit():
            raise Unsupported("unsupported integer-to-float conversion")
        src = ins.reg_name(ops[1].reg)
        if src[0] in "sd" and src[1:].isdigit():
            bits = 32 if src[0] == "s" else 64
            raw = f"cpu->simd[{src[1:]}][0]"
        else:
            _, bits = register(ins, ops[1])
            raw = read(1)
        ty = "int" if m == "scvtf" else "uint"
        fmt = dst[0]
        reg = f"cpu->simd[{dst[1:]}]"
        fp = "float" if fmt == "s" else "double"
        scale = f" * 0x1p-{ops[2].imm}" + ("f" if fmt == "s" else "") if scaled else ""
        code = f"{reg}[0] = box_{fmt}(({fp})({ty}{bits}_t)({raw}){scale}); {reg}[1] = 0;"
    elif m == "fcsel":
        names = [ins.reg_name(op.reg) for op in ops if op.type == ARM64_OP_REG]
        if len(names) != 3 or names[0][0] not in "sd" or any(n[0] != names[0][0] for n in names):
            raise Unsupported("expected scalar floating-point selection")
        dst, yes, no = (f"cpu->simd[{n[1:]}]" for n in names)
        pred = condition(ins.op_str.rsplit(",", 1)[1].strip())
        code = f"{dst}[0] = ({pred}) ? {yes}[0] : {no}[0]; {dst}[1] = 0;"
    elif re.fullmatch(r"fcvt[zpnma][su]", m):
        _, bits = register(ins, ops[0])
        src = ins.reg_name(ops[1].reg)
        scaled = len(ops) == 3 and m[4] == "z" and ops[2].type == ARM64_OP_IMM
        if (len(ops) != 2 and not scaled) or src[0] not in "sd" or not src[1:].isdigit():
            raise Unsupported("unsupported float-to-integer conversion")
        signed = m.endswith("s")
        ty = ("int" if signed else "uint") + f"{bits}_t"
        upper = f"0x1p{bits - int(signed)}"
        lower = f"-{upper}" if signed else "0.0"
        lo = f"INT{bits}_MIN" if signed else "0u"
        hi = ("INT" if signed else "UINT") + f"{bits}_MAX"
        code = f"double src = unbox_{src[0]}(cpu->simd[{src[1:]}][0]); "
        if scaled:
            code += f"src *= 0x1p{ops[2].imm}; "
        rounding = {"p": "__builtin_ceil", "m": "__builtin_floor", "n": "__builtin_nearbyint"}.get(m[4])
        if m[4] == "a":
            code += "double whole = __builtin_trunc(src); double rem = src - whole; src = whole + (rem >= 0.5) - (rem <= -0.5); "
        if rounding:
            code += f"src = {rounding}(src); "
        code += write(0, f"(src != src ? 0 : src <= {lower} ? {lo} : src >= {upper} ? {hi} : ({ty})src)")
    elif m in ("fcmp", "fcmpe", "fccmp", "fccmpe"):
        lhs = ins.reg_name(ops[0].reg)
        fmt = lhs[0]
        if fmt not in "sd":
            raise Unsupported("unsupported floating-point comparison width")
        a = f"unbox_{fmt}(cpu->simd[{lhs[1:]}][0])"
        if ops[1].type == ARM64_OP_REG:
            rhs = ins.reg_name(ops[1].reg)
            b = f"unbox_{fmt}(cpu->simd[{rhs[1:]}][0])"
        else:
            b = "0.0"
        code = (f"double a = {a}, b = {b}; "
                "cpu->n = a < b; cpu->z = a == b; cpu->c = !(a < b); cpu->v = a != a || b != b;")
        if m.startswith("fcc"):
            pred = condition(ins.op_str.rsplit(",", 1)[1].strip())
            fallback = " ".join(f"cpu->{flag} = {(ops[2].imm >> bit) & 1};"
                                for bit, flag in enumerate("vczn"))
            code = f"if ({pred}) {{ {code} }} else {{ {fallback} }}"
    elif m in ("fadd", "fsub", "fmul", "fdiv", "fnmul", "facgt", "facge"):
        op = {"fadd": "+", "fsub": "-", "fmul": "*", "fnmul": "*", "fdiv": "/",
              "facgt": ">", "facge": ">="}[m]
        if ins.op_str.startswith("v"):
            vec = [re.fullmatch(r"v(\d+)\.(2s|4s|2d)", x.strip()) for x in ins.op_str.split(",")]
            if len(vec) != 3 or not all(vec) or len({x[2] for x in vec}) != 1:
                raise Unsupported("SIMD arithmetic arrangement")
            lanes, fmt = int(vec[0][2][0]), vec[0][2][1]
            dst, lhs, rhs = (f"cpu->simd[{x[1]}]" for x in vec)
        else:
            names = [ins.reg_name(o.reg) for o in ops if o.type == ARM64_OP_REG]
            if len(names) != 3 or names[0][0] not in "sd" or any(n[0] != names[0][0] for n in names):
                raise Unsupported("scalar floating-point arrangement")
            lanes, fmt = 1, names[0][0]
            dst, lhs, rhs = (f"cpu->simd[{n[1:]}]" for n in names)
        per_word = 2 if fmt == "s" else 1
        words = []
        for base in range(0, lanes, per_word):
            word = base // per_word
            values = []
            for lane in range(min(per_word, lanes - base)):
                shift = lane * 32
                a = f"unbox_{fmt}({lhs}[{word}] >> {shift})"
                b = f"unbox_{fmt}({rhs}[{word}] >> {shift})"
                if m in ("facgt", "facge"):
                    fabs = "__builtin_fabsf" if fmt == "s" else "__builtin_fabs"
                    mask = "UINT32_MAX" if fmt == "s" else "UINT64_MAX"
                    values.append(f"((uint64_t)({fabs}({a}) {op} {fabs}({b}) ? {mask} : 0u) << {shift})")
                    continue
                result = f"{a} {op} {b}"
                if m == "fnmul":
                    result = f"-({result})"
                values.append(f"((uint64_t)box_{fmt}({result}) << {shift})")
            words.append(" | ".join(values))
        words += ["0u"] * (2 - len(words))
        code = " ".join(f"{dst}[{i}] = {word};" for i, word in enumerate(words))
        if m == "fdiv" and lanes == 1:
            # A finite numerator over zero sets DZC (IOC for 0/0), even
            # when the floating-point result is discarded by the guest.
            check = (f"double a = unbox_{fmt}({lhs}[0]), b = unbox_{fmt}({rhs}[0]); "
                     "if (b == 0.0) { if (a == 0.0) cpu->fpsr |= 1u; "
                     "else if (__builtin_isfinite(a)) cpu->fpsr |= 2u; } ")
            code = check + code
    elif m in ("dmb", "dsb", "isb"):
        code = "guest_fence();"
    elif m in ("nop", "bti", "yield", "prfm", "prfum"):
        code = ""
    else:
        raise Unsupported("unsupported instruction")
    return code + " " + jump(next_pc)


_RUNTIME = r'''#include <stdint.h>
#if HOST_DISPATCH
__attribute__((import_module("arm64"), import_name("fault")))
void guest_fault(uint64_t address, unsigned size, unsigned reason, uint64_t pc);
#if GUEST_UNIT
extern uint64_t guest_pc;
#else
uint64_t guest_pc;
#endif
__attribute__((import_module("arm64"), import_name("trap")))
void guest_trap(unsigned kind, uint64_t pc, uint64_t a, uint64_t b);
#define TRAP(k,a,b) do { guest_trap(k, guest_pc, a, b); __builtin_trap(); } while (0)
#define FAULT(a,n,r) do { guest_fault(a,n,r,guest_pc); __builtin_trap(); } while (0)
#else
#define FAULT(a,n,r) __builtin_trap()
#define TRAP(k,a,b) __builtin_trap()
#endif
#if !GUEST_UNIT
#if UNRESOLVED_COUNT
static const uint64_t unresolved[] = { UNRESOLVED_SLOTS };
#if HOST_DISPATCH
static unsigned char resolved[UNRESOLVED_COUNT];
#else
#define resolved(i) 0
#endif
static void require_resolved(uint64_t a, unsigned n) {
    unsigned lo = 0, hi = UNRESOLVED_COUNT;
    while (lo < hi) {
        unsigned m = lo + (hi - lo) / 2;
        if (unresolved[m] + 8 <= a) lo = m + 1;
        else hi = m;
    }
    for (; lo < UNRESOLVED_COUNT && unresolved[lo] < a + n; ++lo) {
#if HOST_DISPATCH
        if (resolved[lo]) continue;
#endif
        FAULT(a,n,1);
    }
}
#endif
#endif
#ifndef GUEST_SHARED
#define GUEST_SHARED 0
#endif
static uint64_t umax(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint8_t lookup_byte(const uint64_t table[2], uint8_t index) {
    return index < 16 ? (uint8_t)(table[index >> 3] >> ((index & 7u) * 8u)) : 0;
}
static double nearest_even(double x) {
    if (!(x > -0x1p52 && x < 0x1p52) || x == 0.) return x;
    double lower = __builtin_floor(x), d = x - lower;
    double y = lower + (d > 0.5 || (d == 0.5 && ((int64_t)lower & 1u)));
    return y == 0. ? __builtin_copysign(0., x) : y;
}
static uint16_t f32_to_half(uint32_t bits) {
    unsigned sign = (bits >> 16) & 0x8000u;
    unsigned mantissa = bits & 0x7fffffu;
    int exponent = (int)((bits >> 23) & 0xffu) - 112;
    if (exponent >= 31) {
        unsigned nan = (bits & 0x7fffffffu) > 0x7f800000u ? (mantissa >> 13) | 0x200u : 0;
        return sign | 0x7c00u | nan;
    }
    if (exponent < -10) return sign;
    unsigned shift = 13;
    if (exponent <= 0) {
        mantissa |= 0x800000u;
        shift += 1 - exponent;
        exponent = 0;
    }
    unsigned halfway = 1u << (shift - 1u);
    return sign | ((exponent << 10) + ((mantissa + halfway - 1u + ((mantissa >> shift) & 1u)) >> shift));
}
static uint32_t crc32_step(uint32_t state, uint64_t data, unsigned bytes, uint32_t polynomial) {
    while (bytes--) {
        state ^= (uint8_t)data;
        data >>= 8;
        for (unsigned bit = 0; bit < 8; ++bit)
            state = (state >> 1) ^ (polynomial & (0u - (state & 1u)));
    }
    return state;
}
typedef struct {
    uint64_t x[31], sp, simd[32][2], exclusive, exclusive_value, exclusive_second, unwind;
    uint64_t tls_base, stack_low, stack_top;
    unsigned n,z,c,v,exclusive_size,poll;
    unsigned char *stack_data;
    uint32_t fpcr, fpsr;
} Cpu;
#define MAIN_THREAD .tls_base = TLS_BASE, .stack_low = STACK_BASE, .stack_top = STACK_BASE + STACK_SIZE, .sp = STACK_BASE + STACK_SIZE, .stack_data = stack
#if !GUEST_UNIT
// Freestanding wasm-ld has no libc; LLVM can lower aggregate initialization here.
void *memset(void *p, int byte, uintptr_t n) {
    volatile unsigned char *out = p;
    for (uintptr_t i = 0; i < n; ++i) out[i] = (unsigned char)byte;
    return p;
}
static unsigned char image[IMAGE_SIZE];
static unsigned char stack[STACK_SIZE];
// Bionic reserves slots -1..7 on AArch64. Slot 5 holds the stack guard.
_Alignas(16) static uint64_t tls[9] = { [6] = UINT64_C(0x9b4fd062ad871e00) };
#if HOST_DISPATCH
static unsigned char bridge[65536];
#endif
#if HOST_DISPATCH
extern unsigned char __heap_base;
// mmap VAs use a separate sparse range. Entries store aligned Wasm page offsets.
#define MAP_BASE UINT64_C(0x10000000000)
#define MAP_PAGES (1u << 23)
static volatile uint32_t mapped_pages[MAP_PAGES];
static uintptr_t heap_start(void) { return ((uintptr_t)&__heap_base + 4095u) & ~(uintptr_t)4095u; }
#endif
#if !SPLIT_BUILD
static
#endif
unsigned char *address(uint64_t a, unsigned n) {
    if (n <= IMAGE_SIZE && a - IMAGE_BASE <= IMAGE_SIZE - n) {
#if UNRESOLVED_COUNT
        require_resolved(a, n);
#endif
        return image + (a - IMAGE_BASE);
    }
    if (n <= sizeof stack && a - STACK_BASE <= sizeof stack - n) return stack + (a - STACK_BASE);
    if (n <= sizeof tls && a - (TLS_BASE - 8u) <= sizeof tls - n)
        return (unsigned char *)tls + (a - (TLS_BASE - 8u));
#if HOST_DISPATCH
    if (n <= sizeof bridge && a - BRIDGE_BASE <= sizeof bridge - n)
        return bridge + (a - BRIDGE_BASE);
    if (a >= MAP_BASE && a - MAP_BASE < (uint64_t)MAP_PAGES * 4096u) {
        uint64_t offset = a - MAP_BASE;
        uint32_t first = offset >> 12, last = (offset + (n ? n - 1u : 0u)) >> 12;
        if (last >= MAP_PAGES || !mapped_pages[first] || (mapped_pages[first] & 1u)) FAULT(a,n,2);
        uint32_t physical = mapped_pages[first];
        for (uint32_t p = first + 1; p <= last; ++p)
            if (mapped_pages[p] != physical + 4096u * (p - first)) FAULT(a,n,2);
        return (unsigned char *)(uintptr_t)(physical + (offset & 4095u));
    }
    uint64_t limit = (uint64_t)__builtin_wasm_memory_size(0) << 16;
    if (a >= HEAP_BASE && a - HEAP_BASE <= UINT32_MAX) {
        uint64_t offset = a - HEAP_BASE;
        uint64_t physical = heap_start() + offset;
        if (physical < limit && n <= limit - physical) {
            // Ordinary guest mallocs are backed directly in the lower guest heap.
            return (unsigned char *)(uintptr_t)physical;
        }
    }
#endif
    FAULT(a,n,3);
}
#else
extern unsigned char *address(uint64_t a, unsigned n);
#endif
static inline unsigned char *stack_address(const Cpu *cpu, uint64_t a, unsigned n) {
#if GUEST_COMPACT_STACK
    // Fold away the duplicated fast stack access in size-focused builds.
    return 0;
#else
    uint64_t offset = a - cpu->stack_low, size = cpu->stack_top - cpu->stack_low;
    if (!cpu->stack_data || n > size || offset > size - n) return 0;
    return cpu->stack_data + (uint32_t)offset;
#endif
}
#define RAW_ACCESS(n, type) \
static inline type raw_load##n(const unsigned char *p) { type v; __builtin_memcpy(&v, p, n); return v; } \
static inline void raw_store##n(unsigned char *p, type v) { __builtin_memcpy(p, &v, n); }
RAW_ACCESS(1,uint8_t) RAW_ACCESS(2,uint16_t) RAW_ACCESS(4,uint32_t) RAW_ACCESS(8,uint64_t)
#if HOST_DISPATCH && !GUEST_UNIT
static unsigned char *thread_stack_data(uint64_t low, uint64_t top) {
    if (top <= low || top - low > UINT32_MAX) TRAP(14, low, top);
    unsigned char *data = address(low, (unsigned)(top - low));
    // mmap backing and permissions can change while the guest executes.
    return top - 1u - HEAP_BASE <= UINT32_MAX && low >= HEAP_BASE ? data : 0;
}
#endif
// Adjacent guest mmap pages may have unrelated physical backing.
static unsigned page_span(uint64_t a, unsigned n) {
#if HOST_DISPATCH
    unsigned left = 4096u - (unsigned)(a & 4095u);
    if (a - UINT64_C(0x10000000000) < (UINT64_C(1) << 35) && n > left) return left;
#endif
    return n;
}
#define ACCESS(n, type) \
static type load##n(uint64_t a) { \
    type v; \
    unsigned first = page_span(a,n); \
    if (first == n) __builtin_memcpy(&v, address(a,n), n); \
    else { \
        const unsigned char *lo = address(a,first), *hi = address(a + first,n - first); \
        unsigned char *out = (unsigned char *)&v; \
        for (unsigned i = 0; i < first; ++i) out[i] = lo[i]; \
        for (unsigned i = first; i < n; ++i) out[i] = hi[i - first]; \
    } \
    return v; \
} \
static void store##n(uint64_t a, type v) { \
    unsigned first = page_span(a,n); \
    if (first == n) __builtin_memcpy(address(a,n), &v, n); \
    else { \
        unsigned char *lo = address(a,first), *hi = address(a + first,n - first); \
        const unsigned char *in = (const unsigned char *)&v; \
        for (unsigned i = 0; i < first; ++i) lo[i] = in[i]; \
        for (unsigned i = first; i < n; ++i) hi[i - first] = in[i]; \
    } \
}
ACCESS(1,uint8_t) ACCESS(2,uint16_t) ACCESS(4,uint32_t) ACCESS(8,uint64_t)
#if !GUEST_UNIT
static void save_jump(Cpu *cpu, uint64_t key) {
    // Private LP64 jmp_buf payload; Android exposes the storage as opaque.
    const uint64_t magic = UINT64_C(0x5741534d4a4d5031);
    store8(key, magic);
    store8(key + 8, cpu->sp);
    store8(key + 16, cpu->x[30]);
    for (unsigned i = 0; i < 11; ++i) store8(key + 24 + i * 8, cpu->x[19 + i]);
    for (unsigned i = 0; i < 8; ++i) store8(key + 112 + i * 8, cpu->simd[8 + i][0]);
    cpu->x[0] = 0;
}
static void restore_jump(Cpu *cpu, uint64_t key, uint32_t value) {
    const uint64_t magic = UINT64_C(0x5741534d4a4d5031);
    if (load8(key) != magic) TRAP(15, key, load8(key));
    uint64_t sp = load8(key + 8), pc = load8(key + 16);
    if (!pc || (sp & 15) || sp < cpu->sp || sp < cpu->stack_low || sp > cpu->stack_top) TRAP(16, pc, sp);
    for (unsigned i = 0; i < 11; ++i) cpu->x[19 + i] = load8(key + 24 + i * 8);
    for (unsigned i = 0; i < 8; ++i) cpu->simd[8 + i][0] = load8(key + 112 + i * 8);
    cpu->sp = sp;
    cpu->x[30] = pc;
    cpu->x[0] = value ? value : 1;
    cpu->exclusive_size = 0;
    cpu->unwind = pc;
}
#endif
#define SLOT(n, type) \
static volatile type *atomic_slot##n(uint64_t a) { \
    if (a & (n - 1)) TRAP(17, a, n); \
    return (volatile type *)address(a, n); \
}
SLOT(1,uint8_t) SLOT(2,uint16_t) SLOT(4,uint32_t) SLOT(8,uint64_t)
#if GUEST_SHARED
#define ATOMIC_READ(p) __atomic_load_n(p, __ATOMIC_SEQ_CST)
#define ATOMIC_WRITE(p, v) __atomic_store_n(p, v, __ATOMIC_SEQ_CST)
#define ATOMIC_REPLACE(p, old, v) __atomic_compare_exchange_n(p, &old, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)
static void guest_fence(void) { __atomic_thread_fence(__ATOMIC_SEQ_CST); }
#else
#define ATOMIC_READ(p) (*(p))
#define ATOMIC_WRITE(p, v) (*(p) = (v))
#define ATOMIC_REPLACE(p, old, v) (*(p) == (old) ? (*(p) = (v), 1) : 0)
static void guest_fence(void) { __atomic_signal_fence(__ATOMIC_SEQ_CST); }
#endif
#define ATOMIC_ACCESS(n, type) \
static type atomic_read##n(uint64_t a) { return ATOMIC_READ(atomic_slot##n(a)); } \
static void atomic_write##n(uint64_t a, type v) { ATOMIC_WRITE(atomic_slot##n(a), v); } \
static unsigned atomic_replace##n(uint64_t a, type old, type v) { \
    volatile type *p = atomic_slot##n(a); \
    return ATOMIC_REPLACE(p, old, v); \
}
ATOMIC_ACCESS(1,uint8_t) ATOMIC_ACCESS(2,uint16_t) ATOMIC_ACCESS(4,uint32_t) ATOMIC_ACCESS(8,uint64_t)
#if GUEST_SHARED
#if GUEST_UNIT
extern uint32_t pair_locks[256];
#else
uint32_t pair_locks[256];
#endif
// Wasm has no i128 compare-exchange. Serialize each pair snapshot and update.
static uint32_t *lock_pair(uint64_t a) {
    uint32_t *p = &pair_locks[(a >> 4) & 255u];
    while (__atomic_exchange_n(p, 1, __ATOMIC_ACQUIRE)) {
        while (__atomic_load_n(p, __ATOMIC_RELAXED)) {}
    }
    return p;
}
#endif
static void load_pair(Cpu *cpu, uint64_t a, unsigned width) {
    cpu->exclusive = a;
    cpu->exclusive_size = width * 2;
    if (width == 4) {
        uint64_t value = atomic_read8(a);
        cpu->exclusive_value = (uint32_t)value;
        cpu->exclusive_second = value >> 32;
        return;
    }
#if GUEST_SHARED
    uint32_t *lock = lock_pair(a);
#endif
    cpu->exclusive_value = atomic_read8(a);
    cpu->exclusive_second = atomic_read8(a + 8);
#if GUEST_SHARED
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
#endif
}
static unsigned store_pair(Cpu *cpu, uint64_t a, unsigned width, uint64_t lo, uint64_t hi) {
    unsigned size = cpu->exclusive_size;
    cpu->exclusive_size = 0;
    if (size != width * 2 || cpu->exclusive != a) return 0;
    if (width == 4)
        return atomic_replace8(a, cpu->exclusive_value | (cpu->exclusive_second << 32),
                               (uint32_t)lo | ((uint64_t)(uint32_t)hi << 32));
#if GUEST_SHARED
    uint32_t *lock = lock_pair(a);
#endif
    unsigned matches = atomic_read8(a) == cpu->exclusive_value && atomic_read8(a + 8) == cpu->exclusive_second;
    if (matches) {
        atomic_write8(a, lo);
        atomic_write8(a + 8, hi);
    }
#if GUEST_SHARED
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
#endif
    return matches;
}
#define FP_BITS(tag, raw, fp) \
static raw box_##tag(fp value) { raw bits; __builtin_memcpy(&bits, &value, sizeof bits); return bits; } \
static fp unbox_##tag(raw bits) { fp value; __builtin_memcpy(&value, &bits, sizeof value); return value; }
FP_BITS(s, uint32_t, float) FP_BITS(d, uint64_t, double)
static float fp_fmaf(float a, float b, float c) {
    // A float product is exact in double. Correct double rounding only when
    // the rounded double sum lands on a binary32 midpoint.
    double p = (double)a * b, s = p + c;
    uint64_t raw = box_d(s), fraction = raw & UINT64_C(0xfffffffffffff);
    int exponent = (int)((raw >> 52) & 2047u) - 1023;
    if (exponent >= -150 && exponent <= 127) {
        unsigned shift = 28u + (exponent < -126 ? -126 - exponent : 0);
        uint64_t half = UINT64_C(1) << shift;
        uint64_t significand = fraction | (UINT64_C(1) << 52);
        if ((significand & (2 * half - 1)) == half) {
            double v = s - p;
            double error = (p - (s - v)) + ((double)c - v);
            if (error != 0) {
                raw += ((error < 0) == (raw >> 63)) ? 1 : UINT64_MAX;
                s = unbox_d(raw);
            }
        }
    }
    return (float)s;
}
static float recpsqrt_estimate(float x) {
    uint32_t raw = box_s(x), magnitude = raw & 0x7fffffff;
    unsigned exponent = magnitude >> 23;
    if (magnitude > 0x7f800000) return x + x;
    if (!magnitude) return unbox_s((raw & 0x80000000u) | 0x7f800000u);
    if (raw >> 31) return unbox_s(0x7fc00000);
    if (exponent == 255) return 0.0f;
    int e;
    if (!exponent) {
        raw = box_s(x * 0x1p24f);
        e = (int)(raw >> 23) - 150;
    } else e = (int)exponent - 126;
    double a = unbox_s((raw & 0x7fffff) | 0x3f000000);
    if (e % 2) { a *= 0.5; ++e; }
    int scale = a < 0.5 ? 512 : 256;
    double midpoint = ((int)(a * scale) + 0.5) / scale;
    int q = (int)(256.0 / __builtin_sqrt(midpoint) + 0.5);
    return q * (1.0f / 256.0f) * unbox_s((uint32_t)(127 - e / 2) << 23);
}
static float recpsqrt_step(float a, float b) {
    uint32_t x = box_s(a) & 0x7fffffff, y = box_s(b) & 0x7fffffff;
    if ((!x && y == 0x7f800000) || (!y && x == 0x7f800000)) return 1.5f;
    return (float)((3.0 - (double)a * b) * 0.5);
}
static double fp_max(double a, double b) {
    if (a != a || b != b) return a + b;
    if (a == 0 && b == 0) return box_d(a) & box_d(b) ? -0.0 : 0.0;
    return a > b ? a : b;
}
static double fp_min(double a, double b) {
    if (a != a || b != b) return a + b;
    if (a == 0 && b == 0) return box_d(a) | box_d(b) ? -0.0 : 0.0;
    return a < b ? a : b;
}
#define FLAGS(bits, type) \
static type flags##bits(Cpu *cpu, type a, type b, unsigned sub) { \
    type r = sub ? a-b : a+b; \
    cpu->z = r == 0; cpu->n = r >> (bits-1); cpu->c = sub ? a >= b : r < a; \
    cpu->v = (type)((sub ? a^b : ~(a^b)) & (a^r)) >> (bits-1); return r; }
FLAGS(32,uint32_t) FLAGS(64,uint64_t)
#define CARRY(bits, type) \
static type carry##bits(Cpu *cpu, type a, type b, unsigned update) { \
    type sum = a + b, result = sum + cpu->c; \
    if (update) { \
        cpu->n = result >> (bits - 1); cpu->z = result == 0; \
        cpu->v = (type)(~(a ^ b) & (a ^ result)) >> (bits - 1); \
        cpu->c = sum < a || result < sum; \
    } \
    return result; \
}
CARRY(32,uint32_t) CARRY(64,uint64_t)
static uint64_t unsigned_narrow(uint64_t a, uint64_t max) { return a > max ? max : a; }
static int64_t signed_narrow(int64_t a, int64_t min, int64_t max) {
    return a < min ? min : a > max ? max : a;
}
static uint64_t reverse_bits(uint64_t value, unsigned bits) {
    uint64_t result = 0;
    for (unsigned i = 0; i < bits; ++i) { result = (result << 1) | (value & 1); value >>= 1; }
    return result;
}
static uint64_t multiply_high(uint64_t a, uint64_t b, int sign) {
    uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
    uint64_t ab = al * bl, middle = ah * bl + (ab >> 32);
    uint64_t high = ah * bh + (middle >> 32) + (((uint32_t)middle + al * bh) >> 32);
    if (sign) {
        if (a >> 63) high -= b;
        if (b >> 63) high -= a;
    }
    return high;
}
static int64_t smax(int64_t a, int64_t b) { return a > b ? a : b; }
static uint32_t half_to_f32(uint16_t bits) {
    uint32_t sign = (uint32_t)(bits & 0x8000u) << 16, mantissa = bits & 0x3ffu;
    unsigned exponent = (bits >> 10) & 31u;
    if (!exponent) {
        if (!mantissa) return sign;
        unsigned shift = __builtin_clz(mantissa) - 21u;
        return sign | ((113u - shift) << 23) | (((mantissa << shift) & 0x3ffu) << 13);
    }
    if (exponent == 31) return sign | 0x7f800000u | (mantissa ? (mantissa << 13) | 0x400000u : 0);
    return sign | ((exponent + 112u) << 23) | (mantissa << 13);
}
static double nearest_away(double x) {
    double magnitude = __builtin_fabs(x);
    if (!(magnitude < 0x1p52)) return x;
    double floor = __builtin_floor(magnitude);
    return __builtin_copysign(floor + (magnitude - floor >= 0.5), x);
}
static uint64_t signed_vector_shift(int64_t a, int n, unsigned width) {
    if (n >= (int)width) return 0;
    if (n <= -(int)width) return a < 0 ? UINT64_MAX : 0;
    return n < 0 ? (uint64_t)(a >> -n) : (uint64_t)a << n;
}
static uint32_t recip_estimate_s(uint32_t bits) {
    uint32_t sign = bits & 0x80000000u, m = bits & 0x7fffffu;
    int e = (bits >> 23) & 255;
    if (e == 255) return m ? bits | 0x400000u : sign;
    if (e == 0) {
        if (m < 0x200000u) return sign | 0x7f800000u;
        unsigned shift = __builtin_clz(m) - 8u;
        m = (m << shift) & 0x7fffffu;
        e = 1 - (int)shift;
    }
    unsigned a = 256u + (m >> 15);
    unsigned frac = (((524288u / (2u * a + 1u)) + 1u) >> 1) - 256u;
    e = 253 - e;
    if (e <= 0) return sign | ((0x800000u | (frac << 15)) >> (1 - e));
    if (e >= 255) return sign | 0x7f800000u;
    return sign | ((unsigned)e << 23) | (frac << 15);
}
static float recip_step_s(float a, float b) {
    uint32_t x = box_s(a) & 0x7fffffffu, y = box_s(b) & 0x7fffffffu;
    if ((x == 0 && y == 0x7f800000u) || (y == 0 && x == 0x7f800000u)) return 2.0f;
    return fp_fmaf(-a, b, 2.0f);
}
static uint64_t vector_shift(uint64_t a, int n, unsigned width) {
    if (n >= (int)width || n <= -(int)width) return 0;
    return n < 0 ? a >> -n : a << n;
}
void dispatch(Cpu *cpu, uint64_t target, uint64_t return_pc);
#if HOST_DISPATCH
void signal_checkpoint(Cpu *cpu, uint64_t resume_pc);
#if defined(GUEST_SHARED)
#define SIGNAL_POLL 1
#else
#define SIGNAL_POLL 0
#endif
#endif
#if !GUEST_UNIT
__attribute__((export_name("image_address"))) uintptr_t image_address(void) { return (uintptr_t)image; }
#if HOST_DISPATCH
__attribute__((import_module("arm64"), import_name("call")))
uint64_t host_call(uint64_t target, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                   uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint64_t sp, uintptr_t context);
__attribute__((import_module("arm64"), import_name("wait")))
uint64_t host_wait(uint64_t target, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                   uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint64_t sp, uintptr_t context);
void signal_checkpoint(Cpu *cpu, uint64_t resume_pc) {
    cpu->poll = 0;
    guest_pc = resume_pc;
    if (host_call(UINT64_C(0x7ffb000000000000), resume_pc, 0, 0, 0, 0, 0, 0, 0,
                  cpu->sp, (uintptr_t)cpu))
        cpu->exclusive_size = 0;
}
__attribute__((export_name("bridge_base"))) uint64_t bridge_base(void) { return BRIDGE_BASE; }
__attribute__((export_name("heap_origin"))) uintptr_t heap_origin(void) { return heap_start(); }
__attribute__((export_name("guest_stack_base"))) uint64_t guest_stack_base(void) { return STACK_BASE; }
__attribute__((export_name("mmap_page_table"))) uintptr_t mmap_page_table(void) {
    return (uintptr_t)mapped_pages;
}
__attribute__((export_name("bind_data"))) unsigned bind_data(uint64_t slot, uint64_t value) {
#if UNRESOLVED_COUNT
    for (unsigned i = 0; i < UNRESOLVED_COUNT; ++i) {
        if (unresolved[i] != slot) continue;
        __builtin_memcpy(image + (slot - IMAGE_BASE), &value, sizeof value);
        resolved[i] = 1;
        return 1;
    }
#endif
    return 0;
}
__attribute__((export_name("guest_address"))) uintptr_t guest_address(uint64_t a, unsigned n) {
    // Translate guest VAs through the same checked mapping as lifted loads and stores.
    return (uintptr_t)address(a, n);
}
#endif
#endif
'''


def switch_index_count(cs, image, entry, end, load, index_reg):
    """Prove a small switch index from all paths, including shared switch tails."""
    if not entry <= load < end or end - entry > 1024:
        return 0
    pending = [(entry, (), None)]
    seen = set()
    count = 0
    insns = {}

    def register_key(reg):
        return reg[1:] if re.fullmatch(r"[wx]\d+", reg) else None

    index = register_key(index_reg)
    while pending:
        state = pc, known, compared = pending.pop()
        if state in seen:
            continue
        seen.add(state)
        if len(seen) > 1024 or not entry <= pc < end:
            return 0
        facts = dict(known)
        if pc == load:
            values = facts.get(index)
            if not values or max(values) >= 256:
                return 0
            count = max(count, max(values) + 1)
            continue
        ins = insns.get(pc)
        if ins is None:
            try:
                ins = next(cs.disasm(image.instruction(pc), pc, 1), None)
            except Unsupported:
                return 0
            if ins is None:
                return 0
            insns[pc] = ins
        m, ops = ins.mnemonic, ins.operands
        if m == "ret":
            continue
        if m == "b":
            pending.append((ops[0].imm, known, compared))
            continue
        if m.startswith(("b.", "cb", "tb")):
            for taken, dest in ((True, ops[-1].imm), (False, pc + 4)):
                branch_facts = known
                if compared and m in ("b.eq", "b.ne"):
                    key, mask, imm = compared
                    remaining = tuple(v for v in facts[key] if ((v & mask) == imm) == (taken == (m == "b.eq")))
                    if not remaining:
                        continue
                    branch_facts = tuple((k, remaining if k == key else v) for k, v in known)
                pending.append((dest, branch_facts, compared))
            continue
        if ins.group(1) or ins.group(2) or ins.group(3) or m in ("brk", "udf", "hlt"):
            return 0

        def read_values(op):
            if op.type == ARM64_OP_IMM:
                return (op.imm,)
            if op.type != ARM64_OP_REG:
                return ()
            reg = ins.reg_name(op.reg)
            if reg in ("wzr", "xzr"):
                return (0,)
            mask = (1 << (32 if reg.startswith("w") else 64)) - 1
            return tuple(v & mask for v in facts.get(register_key(reg), ()))

        values = ()
        if m == "mov":
            values = read_values(ops[1])
        elif m in ("csel", "csinc"):
            lhs, rhs = map(read_values, ops[1:3])
            if lhs and rhs:
                values = (*lhs, *(v + (m == "csinc") for v in rhs))
        # Capstone lists CMP's first operand as written (SUBS alias), but
        # CMP changes flags without changing the compared register.
        if m != "cmp":
            for reg in ins.regs_access()[1]:
                name = ins.reg_name(reg)
                key = register_key(name)
                facts.pop(key, None)
                if compared and (compared[0] == key or name == "nzcv"):
                    compared = None
        if ins.update_flags:
            compared = None
            if m == "cmp" and ops[1].type == ARM64_OP_IMM:
                reg = ins.reg_name(ops[0].reg)
                key = register_key(reg)
                if key in facts:
                    compared = (key, (1 << (32 if reg.startswith("w") else 64)) - 1, ops[1].imm)
        if values:
            reg = ins.reg_name(ops[0].reg)
            key = register_key(reg)
            if key is not None:
                mask = (1 << (32 if reg.startswith("w") else 64)) - 1
                facts[key] = tuple(sorted({v & mask for v in values}))
        pending.append((pc + 4, tuple(sorted(facts.items())), compared))
    return count


def jump_table(cs, image, branch, incoming_bounds, entry, function):
    """Recognize bounded byte, halfword, and signed-word offset tables."""
    pc = branch.address
    window_start = pc - 160
    preceding = []
    for address in range(window_start, pc, 4):
        try:
            preceding.append(next(cs.disasm(image.instruction(address), address, 1), None))
        except Unsupported:
            preceding.append(None)
    reg = branch.op_str
    add = next((i for i in reversed(preceding[-16:]) if i and i.mnemonic == "add" and (
                re.fullmatch(rf"{reg}, {reg}, x\d+, lsl #2", i.op_str)
                or re.fullmatch(rf"{reg}, x\d+, w\d+, sxt[bh] #2", i.op_str)
                or re.fullmatch(rf"{reg}, x\d+, x\d+", i.op_str))), None)
    if not add:
        return ()
    after = preceding[(add.address - window_start) // 4 + 1:]
    aliases = (reg, "w" + reg[1:])
    if any(i is None or i.group(1) or i.group(2) or i.group(3) or
           any(i.reg_name(r) in aliases for r in i.regs_access()[1]) for i in after):
        return ()
    _, lhs, rhs, *shift = add.op_str.split(", ")
    wide = not shift
    idx = rhs[1:]
    tail = [i for i in preceding if i and i.address < add.address]
    if wide:
        match = None
        destination_base = None
        alias = None
        for load in reversed(tail[-12:]):
            if load.mnemonic != "ldrsw":
                continue
            match = re.fullmatch(r"(x\d+), \[(x\d+), (x\d+), lsl #2\]", load.op_str)
            if not match or match[1] not in (lhs, rhs) or lhs == rhs:
                match = None
                continue
            other = rhs if lhs == match[1] else lhs
            if match[2] == other:
                alias = None
                break
            # Some signed-word tables store offsets from a separate ADR label.
            if match[1] != other:
                anchor = next((i for i in reversed(tail) if i.address < load.address and
                               any(i.reg_name(r) in (other, "w" + other[1:]) for r in i.regs_access()[1])), None)
                if (anchor and anchor.mnemonic == "adr" and
                        not any(i.group(1) or i.group(2) or i.group(3)
                                for i in tail if anchor.address < i.address < load.address)):
                    destination_base = anchor.operands[1].imm
                    alias = None
                    break
            # The compiler may copy the base on either side of LDRSW.
            # Copying after it is valid only if the load did not replace the base.
            alias = next((i for i in reversed(tail) if
                          any(i.reg_name(r) in (other, "w" + other[1:]) for r in i.regs_access()[1])), None)
            if (alias and alias.mnemonic == "mov" and alias.op_str == f"{other}, {match[2]}" and
                    (alias.address < load.address or match[1] != match[2]) and
                    not any(min(alias.address, load.address) < i.address < max(alias.address, load.address) and
                            (i.group(1) or i.group(2) or i.group(3) or
                             any(i.reg_name(r) in (match[2], "w" + match[2][1:]) for r in i.regs_access()[1]))
                            for i in tail)):
                break
            match = None
        if not match:
            return ()
        sources = {lhs, rhs, "w" + lhs[1:], "w" + rhs[1:]}
        if any(i.mnemonic.startswith(("b.", "cb", "tb")) or
               i.mnemonic in ("b", "bl", "blr", "br", "ret") or
               any(i.reg_name(reg) in sources for reg in i.regs_access()[1])
               for i in tail if i.address > load.address and i is not alias):
            return ()
        table_reg, index_reg = match[2], match[3]
    else:
        load = next((i for i in reversed(tail[-3:]) if
                     (i.mnemonic == "ldrb" and re.fullmatch(rf"w{idx}, \[x\d+, (?:x\d+|w\d+, uxtw)\]", i.op_str)) or
                     (i.mnemonic == "ldrh" and re.fullmatch(rf"w{idx}, \[x\d+, (?:x\d+, lsl|w\d+, uxtw) #1\]", i.op_str))), None)
        anchor = next((i for i in reversed(tail[-4:]) if i.mnemonic == "adr"
                       and i.op_str.split(", ")[0] == lhs), None)
        if not load or not anchor:
            return ()
        destination_base = anchor.operands[1].imm
        # Narrow entries are relative to the first case block, which can be
        # far from this dispatch when multiple switches share case code.
        table_reg = load.op_str.split("[", 1)[1].split(",", 1)[0]
        index_reg = "x" + load.op_str.split(", ")[2].removesuffix("]")[1:]
    spill = next((i for i in reversed(tail) if i.address < load.address and
                  any(i.reg_name(r) in (table_reg, "w" + table_reg[1:]) for r in i.regs_access()[1])), None)
    if spill and spill.mnemonic == "ldr" and (stack_slot := re.fullmatch(
            rf"{table_reg}, (\[(?:x29|fp), #0x[0-9a-f]+\])", spill.op_str)):
        stores = [(i, m[1]) for i in tail if i.address < spill.address and i.mnemonic == "str"
                  and (m := re.fullmatch(rf"(x\d+), {re.escape(stack_slot[1])}", i.op_str))]
        if len(stores) != 1:
            return ()
        store, table_reg = stores[0]
        base_limit = store.address
    else:
        base_limit = load.address
    if spill and spill.mnemonic == "mov" and (base_copy := re.fullmatch(
            rf"{table_reg}, (x\d+)", spill.op_str)):
        # An indexed load can overwrite the original table register while
        # retaining a local copy for both the load and the displacement add.
        if any(i.group(1) or i.group(2) or i.group(3)
               for i in tail if spill.address < i.address < load.address):
            return ()
        table_reg = base_copy[1]
        base_limit = spill.address
    base = next((i for i in reversed(tail) if i.address < base_limit and i.mnemonic == "adrp"
                 and i.op_str.split(", ")[0] == table_reg), None)
    offset = next((i for i in reversed(tail) if i.address < base_limit and i.mnemonic == "add"
                   and i.op_str.startswith(f"{table_reg}, {table_reg}, #")), None)
    region = ()
    if base and offset and base.address < offset.address:
        table = base.operands[1].imm + offset.operands[2].imm
    else:
        # LLVM may materialize a table in a loop preheader, including in a
        # caller-saved register when the loop does not make calls.
        callee_saved = table_reg in {f"x{i}" for i in range(19, 30)}
        # A callee-saved table base may be hoisted to the entry of a large
        # function (including loops with several independent switch tables).
        start = max(entry, load.address - (8192 if callee_saved else 1024))
        if start >= load.address:
            return ()
        try:
            for pc in range(start, load.address, 4):
                image.instruction(pc)
        except Unsupported:
            return ()
        off = start - image.base
        region = list(cs.disasm(image.data[off:off + load.address - start], start))
        if len(region) * 4 != load.address - start:
            return ()
        aliases = (table_reg, "w" + table_reg[1:])
        if table_reg == "x29":
            aliases += ("fp",)
        definitions = [i for i in region if any(i.reg_name(r) in aliases for r in i.regs_access()[1])]
        if len(definitions) < 2 or definitions[-2].mnemonic != "adrp" or definitions[-1].mnemonic != "add":
            return ()
        page, low = definitions[-2:]
        if not callee_saved and any(i.address > page.address and i.mnemonic in ("bl", "blr") for i in region):
            return ()
        if not low.op_str.startswith(f"{table_reg}, {table_reg}, #"):
            return ()
        # Do not cross a forward local branch which could skip initialization.
        for i in region:
            if i.address >= low.address:
                break
            if i.mnemonic == "b" or i.mnemonic.startswith(("b.", "cb", "tb")):
                if low.address < i.operands[-1].imm <= load.address:
                    return ()
        table = page.operands[1].imm + low.operands[2].imm
    if wide and destination_base is None:
        destination_base = table
    index_aliases = (index_reg, "w" + index_reg[1:])
    guard = next((i for i in reversed(tail) if i.address < load.address and i.mnemonic == "b.hi"), None)
    bound = None
    if guard:
        for ins in reversed(tail):
            if not guard.address - 48 <= ins.address < guard.address:
                continue
            if ins.mnemonic == "cmp":
                compared = ins.op_str.split(", ", 1)[0]
                writes = lambda i, regs: any(i.reg_name(r) in regs for r in i.regs_access()[1])
                copy = next((i for i in reversed(tail) if i.address < ins.address and writes(i, index_aliases)), None)
                copy_valid = (
                    copy is not None and copy.mnemonic == "mov"
                    and copy.op_str.split(", ") == [index_aliases[1], compared]
                    and compared.startswith("w") and compared[1:].isdigit()
                    and not any(copy.address < i.address < ins.address and
                                writes(i, (compared, "x" + compared[1:])) for i in tail)
                    and all(i.mnemonic == "mov" and i.op_str == f"{index_aliases[1]}, {index_aliases[1]}"
                            for i in tail if ins.address < i.address < load.address and writes(i, index_aliases)))
                if re.fullmatch(r"w\d+", compared) and compared not in index_aliases and not copy_valid:
                    # The compiler can copy the checked index on either side
                    # of B.HI, including a MOV between CMP and B.HI.
                    copies = [i for i in tail if ins.address < i.address < load.address and writes(i, index_aliases)]
                    final = copies[-1] if copies else None
                    copy_valid = (final is not None and
                                  ((final.mnemonic == "mov" and
                                    final.op_str == f"{index_aliases[1]}, {compared}") or
                                   (final.mnemonic == "and" and
                                    final.op_str == f"{index_reg}, x{compared[1:]}, #0xffffffff")) and
                                  not any(ins.address < i.address < final.address and
                                          writes(i, (compared, "x" + compared[1:])) for i in tail) and
                                  not any(final.address < i.address < load.address and
                                          (i.group(1) or i.group(2) or i.group(3)) for i in tail))
                    if not copy_valid and len(copies) == 1 and copies[0].mnemonic == "mov":
                        dst, src = copies[0].op_str.split(", ")
                        if dst == index_aliases[1] and re.fullmatch(r"w\d+", src):
                            aliases = (src, "x" + src[1:])
                            saved = next((i for i in reversed(tail) if i.address < copies[0].address and
                                          writes(i, aliases)), None)
                            copy_valid = bool(saved and saved.address < ins.address and saved.mnemonic == "mov"
                                              and saved.op_str == f"{src}, {compared}" and not any(
                                                  saved.address < i.address < ins.address and
                                                  (i.group(1) or i.group(2) or i.group(3) or
                                                   writes(i, (compared, "x" + compared[1:]))) for i in tail))
                if (not copy_valid and re.fullmatch(r"w(?:19|2[0-8])", compared)
                        and re.fullmatch(r"x(?:19|2[0-8])", index_reg) and compared not in index_aliases):
                    # A preheader may keep the zero-extended index in a
                    # second callee-saved register across switch backedges.
                    saved = next((i for i in reversed(region) if i.address < ins.address and
                                  writes(i, index_aliases)), None)
                    if saved and saved.mnemonic == "mov" and saved.op_str == f"{index_aliases[1]}, {compared}":
                        sources = (*index_aliases, compared, "x" + compared[1:])
                        copy_valid = not any(
                            (saved.address < i.address < load.address and i.mnemonic != "cmp" and writes(i, sources)) or
                            (i.mnemonic == "b" or i.mnemonic.startswith(("b.", "cb", "tb"))) and
                            ((i.address < saved.address < i.operands[-1].imm <= load.address) or
                             (i.address > saved.address and i.operands[-1].imm <= saved.address))
                            for i in region)
                same_index = compared in index_aliases and not any(
                    ins.address < i.address < load.address and writes(i, index_aliases) and
                    not (i.mnemonic == "mov" and i.op_str == f"{index_aliases[1]}, {index_aliases[1]}") for i in tail)
                if re.fullmatch(r"w\d+", compared) and not (same_index or copy_valid):
                    # LLVM can repeat an identical mask as a 64-bit AND
                    # after checking its 32-bit result, to form GEP's index.
                    compared_aliases = (compared, "x" + compared[1:])
                    before = next((i for i in reversed(tail) if i.address < ins.address and
                                   writes(i, compared_aliases)), None)
                    after = [i for i in tail if ins.address < i.address < load.address and writes(i, index_aliases)]
                    if before and before.mnemonic == "and" and len(after) == 1 and after[0].mnemonic == "and":
                        mask = re.fullmatch(rf"{compared}, w(\d+), #(0x[0-9a-f]+|\d+)", before.op_str)
                        if mask and int(mask[2], 0) <= 0xffffffff:
                            source = (f"x{mask[1]}", f"w{mask[1]}")
                            same_index = after[0].op_str == f"{index_reg}, {source[0]}, #{mask[2]}" and not any(
                                before.address <= i.address < after[0].address and writes(i, source) for i in tail)
                if (ins.operands[1].type == ARM64_OP_IMM and
                        (same_index or copy_valid or (not wide and ins.address + 4 == guard.address))):
                    bound = ins
                break
            if (ins.mnemonic in ("b", "br", "blr", "bl", "ret") or ins.update_flags or
                    any(ins.reg_name(reg) == "nzcv" for reg in ins.regs_access()[1])):
                break
    if guard and not bound:
        # A CBZ/TBZ can split a switch into two dispatches without changing
        # NZCV; both successors may start with their own B.HI.
        by_address = {i.address: i for i in tail}
        for fork in tail:
            if not fork.mnemonic.startswith(("cb", "tb")) or fork.operands[-1].imm != guard.address:
                continue
            compare = by_address.get(fork.address - 4)
            if not compare or compare.mnemonic != "cmp" or compare.operands[1].type != ARM64_OP_IMM:
                continue
            compared = compare.op_str.split(", ", 1)[0]
            if compared in index_aliases:
                bound = compare
                break
            copies = [i for i in tail if guard.address < i.address < load.address and
                      any(i.reg_name(r) in index_aliases for r in i.regs_access()[1])]
            if len(copies) != 1 or copies[0].mnemonic != "mov":
                continue
            dst, saved = copies[0].op_str.split(", ")
            if dst != index_aliases[1] or not re.fullmatch(r"w\d+", saved):
                continue
            move = next((i for i in reversed(tail) if i.address < compare.address and
                         any(i.reg_name(r) in (saved, "x" + saved[1:]) for r in i.regs_access()[1])), None)
            if move and move.mnemonic == "mov" and move.op_str == f"{saved}, {compared}" and not any(
                    move.address < i.address < compare.address and (i.group(1) or i.group(2) or i.group(3) or
                        any(i.reg_name(r) in (compared, "x" + compared[1:]) for r in i.regs_access()[1])) for i in tail):
                bound = compare
                break
    producer = next((i for i in reversed(tail) if i.address < load.address and
                     any(i.reg_name(reg) in index_aliases for reg in i.regs_access()[1])), None)
    if bound:
        count = bound.operands[1].imm + 1
    elif (producer and producer.mnemonic == "and" and producer.operands[2].type == ARM64_OP_IMM
            and 0 <= producer.operands[2].imm < 256):
        count = producer.operands[2].imm + 1
    elif producer and producer.mnemonic == "ubfx" and 1 <= producer.operands[3].imm <= 8:
        count = 1 << producer.operands[3].imm
    elif (bound := next((count for start, register, count in incoming_bounds
                         if load.address - 24 <= start <= load.address and register in index_aliases and
                         not any(start <= ins.address < load.address and
                                 any(ins.reg_name(r) in index_aliases for r in ins.regs_access()[1]) for ins in tail)), None)):
        count = bound
    else:
        end = image.unwind_ranges.get(function, 0)
        count = switch_index_count(cs, image, function, end, load.address, index_reg)
    stride = 4 if wide else 1 if load.mnemonic == "ldrb" else 2
    if not 1 <= count <= 4096 or not any(
        lo <= table <= hi - count * stride for lo, hi in image.readonly_ranges
    ):
        return ()
    start = table - image.base
    signed_offsets = wide or shift[0].startswith("sxt")
    fmt = {1: "<b" if signed_offsets else "<B", 2: "<h" if signed_offsets else "<H", 4: "<i"}[stride]
    targets = sorted({destination_base + offset * (1 if wide else 4)
                      for offset, in struct.iter_unpack(fmt, image.data[start:start + count * stride])})
    try:
        for target in targets:
            image.instruction(target)
    except Unsupported:
        return ()
    return targets


def prelinked_plt_target(cs, image, branch, include_imports=False):
    if branch.op_str != "x17" or not any(lo + 12 <= branch.address < hi for lo, hi in image.plt_ranges):
        return None
    pc = branch.address - 12
    head = [next(cs.disasm(image.instruction(a), a), None) for a in range(pc, branch.address, 4)]
    if any(ins is None for ins in head) or [ins.mnemonic for ins in head] != ["adrp", "ldr", "add"]:
        return None
    page, read_slot, offset = head
    if not (page.op_str.startswith("x16, ") and read_slot.op_str.startswith("x17, [x16") and
            offset.op_str.startswith("x16, x16, #") and
            offset.operands[2].imm == read_slot.operands[1].mem.disp):
        return None
    target = image.plt_slots.get(page.operands[1].imm + offset.operands[2].imm)
    return target if target is not None and (include_imports or target < 0x7ffe000000000000) else None


_CALLBACK_IMPORTS = {"x1": "pthread_once", "x2": "pthread_create", "x3": "qsort", "x4": "bsearch"}


def stored_leaf_pointer(cs, image, ins, target):
    """Recognize callback addresses without unwind metadata."""
    if target is None:
        return False
    try:
        prev = next(cs.disasm(image.instruction(target - 4), target - 4, 1), None)
        def instructions_at(pc):
            return list(cs.disasm(b"".join(image.instruction(pc + off) for off in range(0, 40, 4)), pc))
        entry = instructions_at(target)
        if entry and entry[0].mnemonic == "b":
            entry = instructions_at(entry[0].operands[0].imm)
    except Unsupported:
        return False
    if prev is None or prev.mnemonic not in ("ret", "b", "br"):
        return False
    # Frame setup also identifies callbacks passed to wrappers in argument registers.
    # Shrink-wrapped functions may branch around their prologue on a fast path.
    framed = (any(re.search(r"\[sp, #-0x[0-9a-f]+\]!$", i.op_str) for i in entry) and any(
        i.mnemonic == "stp" and i.op_str.startswith("x29, x30, [sp") for i in entry))
    # Omit-frame-pointer builds save only LR before calling a helper.
    if not framed and len(entry) > 1:
        framed = (entry[0].mnemonic == "str"
                  and bool(re.fullmatch(r"x30, \[sp, #-0x[0-9a-f]+\]!", entry[0].op_str))
                  and any(i.mnemonic in ("bl", "blr") for i in entry[1:]))
    nearby = abs(target - ins.address) <= 4096
    reg = ins.reg_name(ins.operands[0].reg)
    vector_lanes = set()
    for pc in range(ins.address + 4, ins.address + 132, 4):
        try:
            use = next(cs.disasm(image.instruction(pc), pc, 1), None)
        except Unsupported:
            return False
        callback_import = _CALLBACK_IMPORTS.get(reg)
        if use and use.mnemonic in ("b", "bl") and callback_import in image.imports:
            pc = use.operands[0].imm + 12
            try:
                stub = next(cs.disasm(image.instruction(pc), pc, 1), None)
            except Unsupported:
                return False
            if (stub is not None and stub.mnemonic == "br" and
                    prelinked_plt_target(cs, image, stub, include_imports=True) == image.imports[callback_import]):
                return True
        if use and use.mnemonic == "bl" and framed and reg in ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"):
            return True
        if use is None or use.mnemonic.startswith(("b.", "cb", "tb")) or use.mnemonic in ("b", "bl", "blr", "br", "ret"):
            return False
        if (nearby or framed) and use.mnemonic in ("str", "stur", "stp") and any(
                op.type == ARM64_OP_REG and (
                    (reg is not None and use.reg_name(op.reg) == reg) or
                    any(use.reg_name(op.reg) == f"q{num}" or
                        (lane == 0 and use.reg_name(op.reg) == f"d{num}")
                        for num, lane in vector_lanes))
                for op in use.operands[:-1]):
            return True
        # Clang packs multiple callback pointers into one SIMD store.
        transfer = re.fullmatch(r"(?:d(\d+)|v(\d+)\.d\[(0|1)\]), (x\d+)", use.op_str)
        if transfer and use.mnemonic in ("mov", "fmov", "ins"):
            scalar, vector, lane, source = transfer.groups()
            dest = (scalar or vector, int(lane or 0))
            if scalar:
                vector_lanes.discard((scalar, 1))
            vector_lanes.discard(dest)
            if source == reg:
                vector_lanes.add(dest)
        else:
            written = {use.reg_name(r) for r in use.regs_access()[1]}
            vector_lanes = {(num, lane) for num, lane in vector_lanes if
                            not any(f"{prefix}{num}" in written for prefix in "vbhsdq")}
        if reg is not None and any(use.reg_name(r) in (reg, "w" + reg[1:]) for r in use.regs_access()[1]):
            reg = None
        if reg is None and not vector_lanes:
            return False
    return False


def materialized_code_pointer(cs, image, ins):
    """Recognize entry addresses from ADR or a short ADRP/ADD producer chain."""
    if ins.mnemonic == "adr":
        return ins.operands[1].imm
    if ins.mnemonic != "add" or len(ins.operands) != 3:
        return None
    dst, src, offset = ins.operands
    if (offset.type != ARM64_OP_IMM or offset.shift.value or dst.type != ARM64_OP_REG
            or src.type != ARM64_OP_REG or not ins.reg_name(dst.reg).startswith("x")):
        return None
    register = ins.reg_name(src.reg)
    if not register.startswith("x"):
        return None
    # Most ADD immediates are arithmetic. Check raw ADRP words before
    # asking Capstone for detailed register effects.
    window = (ins.address - image.base) // 4
    # Global initializer batches can interleave several page/offset pairs.
    start = max(0, window - 24)
    opcode = 0x90000000 | int(register[1:])
    if not any(word & 0x9f00001f == opcode for word, in
               struct.iter_unpack("<I", memoryview(image.data)[start * 4:window * 4])):
        return None
    # No intervening control-flow instruction or write to the page register.
    aliases = (register, "w" + register[1:])
    for word in range(window - 1, start - 1, -1):
        pc = image.base + 4 * word
        try:
            prev = next(cs.disasm(image.instruction(pc), pc, 1), None)
        except Unsupported:
            return None
        if prev is None or prev.mnemonic.startswith(("b.", "cb", "tb")) or prev.mnemonic in (
                "b", "bl", "br", "blr", "ret", "brk"):
            return None
        if any(prev.reg_name(reg) in aliases for reg in prev.regs_access()[1]):
            if prev.mnemonic == "adrp":
                return prev.operands[1].imm + offset.imm
            return None
    return None


def translate(image, entry, indirect=(), host=False, constructors=False, split=False, lz4_entry=None,
              fault_pc_only=False, skin_entry=None, compact_dispatch=False, hooks=None):
    hooks = hooks or {}
    # The host reads guest_pc only for fault reporting. Keep it at memory
    # operations and calls, which can fault without setting another guest PC.
    may_fault = re.compile(r"\b(?:address|(?:load|store)(?:[1248]|_pair)|atomic_\w+|dispatch|F_[0-9a-f]+|FAULT)\(")
    function_starts = sorted(image.callback_entries)
    branches = {}
    code_pointers = {}
    stubs = {}
    cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cs.detail = True
    done = {}
    missing = {}
    uses_crypto = False
    uses_lse = uses_double_fma = False
    init = image.initializers if constructors else ()
    noreturn_names = {"_Unwind_Resume", "abort", "__cxa_throw", "__cxa_rethrow", "__stack_chk_fail"}
    noreturn_entries = {addr for name, addr in image.symbols.items() if name.rsplit("!", 1)[-1] in noreturn_names}
    code_ends = {hi for _, hi in image.code_ranges}
    queued = {entry, *indirect, *init}
    todo = list(queued)
    heapify(todo)
    while todo:
        fn = heappop(todo)
        pending = deque([fn])
        blocks = {}
        callees = set()
        incoming_bounds = []
        exception_pads = set()
        while pending:
            pc = pending.popleft()
            if pc in blocks:
                continue
            if pads := image.exception_pads.get(pc):
                pending.extend(pads - exception_pads)
                exception_pads.update(pads)
            try:
                ins = next(cs.disasm(image.instruction(pc), pc, 1), None)
                if ins is None:
                    raise Unsupported("invalid AArch64 instruction")
            except Unsupported as exc:
                blocks[pc] = None
                missing.setdefault(str(exc), f"{pc:#x}: {exc}")
                continue
            try:
                if ins.mnemonic == "b.ls" and pc - 4 in blocks:
                    cmp = next(cs.disasm(image.instruction(pc - 4), pc - 4, 1), None)
                    if cmp and cmp.mnemonic == "cmp" and cmp.operands[1].type == ARM64_OP_IMM:
                        incoming_bounds.append((ins.operands[0].imm, cmp.op_str.split(", ", 1)[0],
                                                cmp.operands[1].imm + 1))
                if ins.mnemonic == "br" and (fn, pc) not in branches:
                    # A tail branch may be inlined into a caller whose entry is
                    # outside this function's address range.
                    index = bisect_right(function_starts, pc)
                    start = function_starts[index - 1] if index else fn
                    branches[fn, pc] = jump_table(cs, image, ins, incoming_bounds, min(fn, start), fn)
                if ins.mnemonic == "br":
                    if pc not in stubs:
                        stubs[pc] = prelinked_plt_target(cs, image, ins)
                    if stubs[pc] is not None:
                        callees.add(stubs[pc])
                if image.callback_entries and ins.mnemonic in ("adr", "add"):
                    if pc not in code_pointers:
                        code_pointers[pc] = materialized_code_pointer(cs, image, ins)
                    target = code_pointers[pc]
                    if target in image.callback_entries or stored_leaf_pointer(cs, image, ins, target):
                        callees.add(target)
                # A final call followed physically by another function entry is
                # a non-returning path, not a fallthrough into the next function.
                end = pc + ins.size
                no_fallthrough = (ins.mnemonic in ("bl", "blr") and end != fn and
                                  end in image.unwind_ends and end in image.callback_entries)
                if ins.mnemonic == "bl" and end in code_ends:
                    target = ins.operands[0].imm
                    if any(lo <= target < hi for lo, hi in image.plt_ranges):
                        branch = next(cs.disasm(image.instruction(target + 12), target + 12), None)
                        if branch:
                            target = prelinked_plt_target(cs, image, branch, include_imports=True) or target
                    no_fallthrough |= target in noreturn_entries or image.imports.get(target) in noreturn_names
                blocks[pc] = render(ins, pending.append, callees, branches.get((fn, pc), ()), no_fallthrough, host)
                uses_crypto = uses_crypto or ins.mnemonic in ("aese", "aesd", "aesmc", "aesimc", "pmull", "pmull2")
                uses_lse = uses_lse or "atomic_lse" in blocks[pc]
                uses_double_fma = uses_double_fma or "fp_fma(" in blocks[pc]
                if ins.mnemonic == "ret" and not ins.op_str and pc - 12 in blocks:
                    restore = image.data[pc - 12 - image.base:pc - image.base]
                    epilogue = tuple((i.mnemonic, i.op_str) for i in cs.disasm(restore, pc - 12))
                    llvm = epilogue == (("ldr", "x16, [x0, #0xf8]"), ("ldp", "x0, x1, [x0]"), ("mov", "sp, x16"))
                    # GCC eh_return adjusts SP by the unwind delta before
                    # returning to the address restored from the frame.
                    gcc = (len(epilogue) == 3 and epilogue[:2] == (("mov", "x16, sp"), ("add", "sp, sp, x4"))
                           and epilogue[2][0] == "add" and epilogue[2][1].startswith("sp, sp, #"))
                    if llvm or gcc:
                        unwind = ("if (!cpu->x[30] || (cpu->sp & 15) || cpu->sp < cpu->stack_low || "
                                  "cpu->sp > cpu->stack_top) TRAP(3, cpu->x[30], cpu->sp); "
                                  "cpu->exclusive_size = 0; cpu->unwind = cpu->x[30];")
                        blocks[pc] = (f"if (cpu->x[30] != return_pc) {{ {unwind} }} return;" if gcc else unwind + " return;")
            except Unsupported as exc:
                blocks[pc] = None
                operands = ins.op_str.split(", ")
                sysreg = operands[-1] if ins.mnemonic == "mrs" else operands[0] if ins.mnemonic == "msr" else ""
                missing.setdefault((ins.mnemonic, sysreg, str(exc)), f"{pc:#x}: {ins.mnemonic} {ins.op_str}: {exc}")
                # Diagnose later instructions too, without building a partial Wasm.
                if not ins.group(1) and not ins.group(2) and not ins.group(3):
                    pending.append(pc + ins.size)
        done[fn] = blocks
        for target in callees - queued:
            queued.add(target)
            heappush(todo, target)
    if lz4_entry is not None and lz4_entry not in done:
        raise Unsupported("the verified LZ4 entry was not reached")
    if skin_entry is not None and skin_entry not in done:
        raise Unsupported("the verified skinning entry was not reached")
    if missing:
        sample = "\n".join(missing.values())
        raise Unsupported(f"{len(missing)} unsupported instruction forms in direct reachability:\n{sample}")
    guest_base = image.base
    stack_base = (guest_base + len(image.data) + 4095) & ~4095
    if host:
        stack_base += 4096  # Leave an unmapped guard between the image and the stack.
    stack_size = 1024 * 1024 if host else 65536
    stack_top = stack_base + stack_size
    if stack_top + 65616 >= 1 << 64:
        raise Unsupported("guest stack address overflow")
    yield f"#define IMAGE_SIZE {len(image.data)}u\n#define IMAGE_BASE {constant(guest_base)}"
    yield f"#define STACK_BASE {constant(stack_base)}\n#define STACK_SIZE {stack_size}u"
    yield f"#define HOST_DISPATCH {int(host)}\n#define TLS_BASE {constant(stack_top + 8)}"
    yield f"#define BRIDGE_BASE {constant(stack_top + 80)}"
    yield "#define HEAP_BASE UINT64_C(0x100000000)"
    yield f"#define UNRESOLVED_COUNT {len(image.unresolved)}"
    if image.unresolved:
        yield "#define UNRESOLVED_SLOTS " + ", ".join(map(constant, sorted(image.unresolved)))
    yield f"#define SPLIT_BUILD {int(split)}"
    if uses_crypto:
        yield Path(__file__).with_name("crypto_aarch64.c").read_text(encoding="utf-8")
    yield _RUNTIME
    if uses_lse:
        yield Path(__file__).with_name("lse_aarch64.c").read_text(encoding="utf-8")
    if uses_double_fma:
        yield Path(__file__).with_name("fp_fma_aarch64.c").read_text(encoding="utf-8")
    linkage = "" if split else "static "
    for fn in done:
        yield f"{linkage}__attribute__((noinline)) void F_{fn:x}(Cpu *cpu, uint64_t return_pc);"
    if split:
        partitions = {}
        for fn in sorted(done):
            partitions.setdefault(fn >> 18, []).append(fn)
        for unit in partitions:
            yield f"int D_{unit:x}(Cpu *cpu, uint64_t target, uint64_t return_pc);"
    for fn, blocks in sorted(done.items()):
        if split:
            yield f"/* unit {fn >> 18:x} */"
        hook = hooks.get(fn)
        body_linkage = linkage
        body_name = f"F_{fn:x}"
        if hook and hook[0]:
            body_linkage = "static "
            body_name = f"Original_{fn:x}"
        if hook and not hook[0]:
            blocks = {}
        if fn == lz4_entry:
            yield Path(__file__).with_name("lz4_block.c").read_text(encoding="utf-8")
            yield "unsigned char *guest_contiguous_span(uint64_t address, uint32_t size);"
            yield f"{linkage}void F_{fn:x}(Cpu *cpu, uint64_t return_pc) {{ uint64_t t;"
            yield """    uint32_t src_len = cpu->x[2], capacity = cpu->x[3];
    if (src_len && src_len <= INT32_MAX && capacity && capacity <= INT32_MAX) {
        const unsigned char *src = guest_contiguous_span(cpu->x[0], src_len);
        unsigned char *dst = guest_contiguous_span(cpu->x[1], capacity);
        if (src && dst && ((uintptr_t)src + src_len <= (uintptr_t)dst ||
                           (uintptr_t)dst + capacity <= (uintptr_t)src)) {
            int size = lz4_block(src, dst, src_len, capacity, 0);
            if (size >= 0) {
                cpu->x[0] = (uint32_t)lz4_block(src, dst, src_len, capacity, 1);
                return;
            }
        }
    }"""
            yield f"goto L_{fn:x};"
        elif fn == skin_entry:
            yield "unsigned char *guest_contiguous_span(uint64_t address, uint32_t size);"
            if skin_entry + 0x20 not in blocks:
                raise Unsupported("the verified skinning loop header was not reached")
            yield Path(__file__).with_name("skin4_position_normal.c").read_text(encoding="utf-8")
            yield f"{linkage}void F_{fn:x}(Cpu *cpu, uint64_t return_pc) {{ uint64_t t;"
            yield """const uint64_t first_vertex = cpu->x[1], first_weights = cpu->x[3];
    int skin_prefix = skin4_position_normal(cpu, first_weights);
    if (skin_prefix == 1) { if (cpu->x[30] != return_pc) TRAP(18, return_pc, cpu->x[30]); return; }
    skin_prefix = skin_prefix == 2;"""
            yield f"goto L_{fn:x};"
        else:
            body_start = f"uint64_t t; goto L_{fn:x};" if blocks else hook[1]
            yield f"{body_linkage}void {body_name}(Cpu *cpu, uint64_t return_pc) {{ {body_start}"
        for pc, code in sorted(blocks.items()):
            if fn == skin_entry and pc == skin_entry + 0x20:
                code = f"""if (skin_prefix) {{ cpu->x[13] = first_weights; skin_prefix = 0; }}
    else if (SIGNAL_POLL && cpu->poll == 0 && cpu->x[1] != first_vertex && cpu->x[3] >= 24) {{
        // The loop header already fetched the four weights and first two indices.
        int more = skin4_position_normal(cpu, cpu->x[3] - 24);
        if (more == 1) {{ if (cpu->x[30] != return_pc) TRAP(19, return_pc, cpu->x[30]); return; }}
        if (more == 2) {{ skin_prefix = 1; goto L_{fn:x}; }}
    }} """ + code
            trace = f"guest_pc = {constant(pc)}; " if host and (not fault_pc_only or may_fault.search(code)) else ""
            yield f"L_{pc:x}: {{ {trace}{code} }}"
        continuations = [pc + 4 for pc, body in blocks.items() if "goto ResumeJump;" in body]
        if continuations:
            continuations = set(continuations) | {pad for pc in blocks for pad in image.exception_pads.get(pc, ())}
        if continuations:
            yield "ResumeJump: switch (cpu->unwind) {"
            for pc in sorted(continuations):
                yield f"case {constant(pc)}: cpu->unwind = 0; goto L_{pc:x};"
            yield "default: TRAP(4, cpu->unwind, return_pc); return; }"
        yield "}"
        if hook and hook[0]:
            yield f"{linkage}void F_{fn:x}(Cpu *cpu, uint64_t return_pc) {{ {hook[1]} }}"
        if split and fn == partitions[fn >> 18][-1]:
            unit = fn >> 18
            addresses = partitions[unit]
            if compact_dispatch and len(addresses) > 256:
                subgroups = {}
                # An ARM64 instruction is four bytes. A 1 KiB address range
                # bounds each switch at 256 cases even for dense leaf stubs.
                for address in addresses:
                    subgroups.setdefault(address >> 10, []).append(address)
                for part, entries in subgroups.items():
                    yield (f"static __attribute__((noinline)) int P_{part:x}"
                           "(Cpu *cpu, uint64_t target, uint64_t return_pc) { switch (target) {")
                    for address in entries:
                        yield f"case {constant(address)}: F_{address:x}(cpu, return_pc); return 1;"
                    yield "default: return 0; } }"
                yield f"int D_{unit:x}(Cpu *cpu, uint64_t target, uint64_t return_pc) {{ switch (target >> 10) {{"
                for part in subgroups:
                    yield f"case {part}: return P_{part:x}(cpu, target, return_pc);"
            else:
                yield f"int D_{unit:x}(Cpu *cpu, uint64_t target, uint64_t return_pc) {{ switch (target) {{"
                for address in addresses:
                    yield f"case {constant(address)}: F_{address:x}(cpu, return_pc); return 1;"
            yield "default: return 0; } }"
    if split:
        yield "/* runtime */"
    if lz4_entry is not None or skin_entry is not None:
        yield """unsigned char *guest_contiguous_span(uint64_t a, uint32_t n) {
    if (!n) return 0;
    uint64_t p;
    if (a - HEAP_BASE <= UINT32_MAX) p = heap_start() + (a - HEAP_BASE);
    else if (a - MAP_BASE < (uint64_t)MAP_PAGES * 4096u) {
        uint64_t off = a - MAP_BASE;
        uint32_t first = off >> 12, last = (off + n - 1u) >> 12;
        p = mapped_pages[first];
        if (!p || (p & 1u) || last >= MAP_PAGES) return 0;
        for (uint32_t i = first + 1; i <= last; ++i)
            if (mapped_pages[i] != p + (uint64_t)(i - first) * 4096u) return 0;
        p += off & 4095u;
    } else return 0;
    uint64_t end = p + n;
    if (end > ((uint64_t)__builtin_wasm_memory_size(0) << 16) || end > UINT32_MAX) return 0;
    return (unsigned char *)(uintptr_t)p;
}"""
    yield "static uint64_t guardCpu, guardTarget, depthCpu, depthSp; static unsigned guardCount, hostDepth;"
    yield "void dispatch(Cpu *cpu, uint64_t target, uint64_t return_pc) {"
    yield "    if (guardCpu == (uint64_t)cpu && guardTarget == target) { if (++guardCount > 100000) TRAP(28, target, return_pc); }"
    yield "    else { guardCpu = (uint64_t)cpu; guardTarget = target; guardCount = 0; }"
    if split:
        yield "switch (target >> 18) {"
        for unit in partitions:
            yield f"case {unit}: if (D_{unit:x}(cpu, target, return_pc)) return; break;"
        yield "default: break; }"
    yield "switch (target) {"
    if not split:
        for fn in sorted(done):
            yield f"case {constant(fn)}: F_{fn:x}(cpu, return_pc); return;"
    for name, operation in (("setjmp", "save_jump"), ("_setjmp", "save_jump"),
                            ("longjmp", "restore_jump"), ("_longjmp", "restore_jump")):
        if name in image.imports:
            args = "cpu, cpu->x[0]" + (", (uint32_t)cpu->x[1]" if operation == "restore_jump" else "")
            yield f"case {constant(image.imports[name])}: {operation}({args}); return;"
    yield "default: break; }"
    if host:
        wait_targets = {image.imports[name] for name in (
            "pthread_cond_wait", "pthread_cond_timedwait", "pthread_cond_timedwait_monotonic_np",
            "pthread_cond_clockwait", "sem_wait", "sem_timedwait", "sem_timedwait_monotonic_np",
            "sem_clockwait") if name in image.imports}
        if wait_targets:
            yield "if (" + " || ".join(f"target == {constant(address)}" for address in sorted(wait_targets)) + ")"
            yield "cpu->x[0] = host_wait(target, cpu->x[0], cpu->x[1], cpu->x[2], cpu->x[3], cpu->x[4], cpu->x[5], cpu->x[6], cpu->x[7], cpu->sp, (uintptr_t)cpu);"
            yield "else"
        yield "if (depthCpu == (uint64_t)cpu && cpu->sp < depthSp) { if (++hostDepth > 4096) TRAP(29, (uint64_t)hostDepth, cpu->sp); }"
        yield "else { depthCpu = (uint64_t)cpu; hostDepth = 0; }"
        yield "depthSp = cpu->sp;"
        yield "cpu->x[0] = host_call(target, cpu->x[0], cpu->x[1], cpu->x[2], cpu->x[3], cpu->x[4], cpu->x[5], cpu->x[6], cpu->x[7], cpu->sp, (uintptr_t)cpu);"
    else:
        yield "__builtin_trap();"
    yield "}"
    if host:
        yield '''__attribute__((export_name("invoke_callback")))
uint64_t invoke_callback(uint64_t target, uint64_t a0, uint64_t a1, uint64_t sp,
                         uint64_t low, uint64_t top, uint64_t tls, uint64_t a2) {
    Cpu cpu = {.x = {a0,a1,a2}, MAIN_THREAD};
    if (tls) {
        cpu.stack_low = low;
        cpu.stack_top = top;
        cpu.tls_base = tls;
        cpu.stack_data = thread_stack_data(low, top);
    }
    if ((sp & 15) || sp < cpu.stack_low || sp > cpu.stack_top) TRAP(20, sp, cpu.stack_low);
    cpu.sp = sp;
    dispatch(&cpu, target, 0);
    if (cpu.unwind || cpu.sp != sp) TRAP(5, cpu.unwind, cpu.sp);
    return cpu.x[0];
}'''
        yield '''__attribute__((export_name("invoke_signal")))
void invoke_signal(Cpu *interrupted, uint64_t target, uint64_t sig, uint64_t mask, unsigned siginfo) {
    // LP64 Linux: siginfo_t (128 B), then ucontext_t with mcontext at 176.
    const unsigned reserved = 128 + 176 + 288;
    const unsigned frame = reserved + 4096;
    uint64_t sp = interrupted->sp - frame, uc = sp + 128u, mc = uc + 176u;
    if (sp < interrupted->stack_low || sp >= interrupted->sp) TRAP(21, sp, interrupted->sp);
    __builtin_memset(address(sp, frame), 0, frame);
    store4(sp, sig);
    store4(sp + 8u, (uint32_t)-6); // SI_TKILL
    store4(sp + 16u, 1);
    store4(sp + 20u, 10000);
    store8(uc + 40u, mask);
    for (unsigned i = 0; i < 31; ++i) store8(mc + 8u + i * 8u, interrupted->x[i]);
    store8(mc + 256u, interrupted->sp);
    store8(mc + 264u, interrupted->x[30]);
    store8(mc + 272u, (interrupted->n << 31) | (interrupted->z << 30) |
                        (interrupted->c << 29) | (interrupted->v << 28));
    uint64_t fp = sp + reserved;
    store4(fp, 0x46508001u); // FPSIMD_MAGIC
    store4(fp + 4u, 528u);
    for (unsigned i = 0; i < 32; ++i) {
        store8(fp + 16u + i * 16u, interrupted->simd[i][0]);
        store8(fp + 24u + i * 16u, interrupted->simd[i][1]);
    }
    Cpu handler = {.x = {sig, siginfo ? sp : 0, siginfo ? uc : 0}, .sp = sp, .tls_base = interrupted->tls_base,
                   .stack_low = interrupted->stack_low, .stack_top = interrupted->stack_top,
                   .stack_data = interrupted->stack_data};
    handler.x[29] = interrupted->x[29];
    dispatch(&handler, target, 0);
    if (handler.unwind || handler.sp != sp) TRAP(6, handler.unwind, handler.sp);
}'''
        yield '''__attribute__((export_name("invoke_native")))
uint64_t invoke_native(uint64_t target, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                       uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7) {
    Cpu cpu = {.x = {a0,a1,a2,a3,a4,a5,a6,a7}, MAIN_THREAD};
    dispatch(&cpu, target, 0);
    if (cpu.unwind) FAULT(cpu.unwind, 0, 4);
    return cpu.x[0];
}'''
        yield '''__attribute__((export_name("invoke_jni_thread")))
uint64_t invoke_jni_thread(uint64_t target, uint64_t low, uint64_t top, uint64_t tls,
                           uint64_t a0,uint64_t a1,uint64_t a2,uint64_t a3,
                           uint64_t a4,uint64_t a5,uint64_t a6,uint64_t a7) {
    unsigned char *stack_data = thread_stack_data(low, top);
    (void)address(tls - 8u, 72);
    Cpu cpu = {.x = {a0,a1,a2,a3,a4,a5,a6,a7}, .sp = top, .stack_low = low,
               .stack_top = top, .tls_base = tls, .stack_data = stack_data};
    dispatch(&cpu, target, 0);
    if (cpu.unwind || cpu.sp != top) TRAP(22, cpu.unwind, cpu.sp);
    return cpu.x[0];
}'''
        yield '''__attribute__((export_name("invoke_thread")))
uint64_t invoke_thread(uint64_t target, uint64_t arg, uint64_t low, uint64_t top, uint64_t tls) {
    if ((low & 15) || (top & 15) || (tls & 7) || top <= low || top - low > UINT32_MAX ||
        low < HEAP_BASE || tls < HEAP_BASE + 8u || tls > UINT64_MAX - 64u ||
        (low < tls + 64u && tls - 8u < top)) TRAP(23, low, top);
    unsigned char *stack_data = thread_stack_data(low, top);
    (void)address(tls - 8u, 72);
    Cpu cpu = {.x = {arg}, .sp = top, .stack_low = low, .stack_top = top, .tls_base = tls, .stack_data = stack_data};
    dispatch(&cpu, target, 0);
    if (cpu.unwind || cpu.sp != top) TRAP(22, cpu.unwind, cpu.sp);
    return cpu.x[0];
}'''
    if init:
        yield "static int init_state;"
        yield 'static void initialize(void) {'
        yield "if (init_state == 2) return; if (init_state) TRAP(25, init_state, 0); init_state = 1;"
        for fn in init:
            yield f"{{ Cpu cpu = {{MAIN_THREAD}}; F_{fn:x}(&cpu, 0); if (cpu.unwind) TRAP(26, cpu.unwind, 0); }}"
        yield "init_state = 2; }"
    yield f'''__attribute__((export_name("run"))) uint64_t run(uint64_t a0,uint64_t a1,uint64_t a2,uint64_t a3,
        uint64_t a4,uint64_t a5,uint64_t a6,uint64_t a7) {{
    {"initialize();" if init else ""}
    Cpu cpu = {{ .x = {{a0,a1,a2,a3,a4,a5,a6,a7}}, MAIN_THREAD }};
    F_{entry:x}(&cpu, 0);
    if (cpu.unwind) TRAP(27, cpu.unwind, 0);
    return cpu.x[0];
}}'''


def compile_split(lines, cc, link, output, jobs, cache, tmp):
    header = []
    declarations = {}
    groups = []
    group = header
    last = None
    for line in lines:
        if line.startswith("/* unit "):
            if line != last:
                group = []
                groups.append(group)
                last = line
        elif line == "/* runtime */":
            group = []
            runtime = group
        elif group is header and (match := re.search(r"\b([FD]_[0-9a-f]+)\(Cpu", line)):
            declarations[match[1]] = line
        else:
            group.append(line)
    print(f"Compiling {len(groups)} AArch64 Wasm partitions with {jobs} workers", file=sys.stderr, flush=True)
    text = "\n".join(header)
    (tmp / "guest.h").write_text(text, encoding="utf-8")
    cache.mkdir(parents=True, exist_ok=True)
    common = hashlib.sha256(text.encode())
    common.update(str(cc[0].resolve()).encode())
    common.update(str(cc[0].stat().st_mtime_ns).encode())
    common.update(repr(cc[1:]).encode())

    def compile_group(item):
        index, body = item
        unit = index < len(groups)
        body = "\n".join(body)
        refs = sorted(set(re.findall(r"\b[FD]_[0-9a-f]+(?=\()", body)))
        prototypes = "\n".join(declarations[ref] for ref in refs)
        source_text = f'#define GUEST_UNIT {int(unit)}\n#include "guest.h"\n{prototypes}\n{body}'
        key = common.copy()
        key.update(source_text.encode())
        target = cache / (key.hexdigest() + ".o")
        if not target.exists():
            source = tmp / f"guest-{index}.c"
            obj = source.with_suffix(".o")
            source.write_text(source_text, encoding="utf-8")
            subprocess.run([*cc, "-c", source, "-o", obj], check=True)
            try:
                obj.replace(target)
            except PermissionError:
                if not target.is_file():
                    raise
        return target

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        objs = list(pool.map(compile_group, enumerate([*groups, runtime])))
    print("Linking AArch64 Wasm partitions", file=sys.stderr, flush=True)
    rsp = tmp / "objects.rsp"
    rsp.write_text("\n".join(f'"{p.as_posix()}"' for p in objs), encoding="utf-8")
    subprocess.run([*cc, *link, f"@{rsp}", "-o", output], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("symbol")
    parser.add_argument("output", type=Path)
    parser.add_argument("--clang", type=Path, required=True, help="LLVM clang with a wasm32 backend and wasm-ld")
    parser.add_argument("--opt-level", choices=("0", "1", "2", "3", "s", "z"), default="2",
                        help="LLVM optimization level; s and z prioritize output size")
    parser.add_argument("--jobs", type=int, default=1, help="compile address partitions in parallel when greater than one")
    parser.add_argument("--split", action="store_true", help="keep address partitions even with one worker")
    parser.add_argument("--fault-pc-only", action="store_true", help="record diagnostic guest PCs only at potential faults")
    parser.add_argument("--compact-stack", action="store_true",
                        help="use the checked guest-memory path for stack accesses to reduce code size")
    parser.add_argument("--compact-dispatch", action="store_true",
                        help="bound dispatch switch size to reduce Asyncify intermediate state")
    parser.add_argument("--library", dest="libraries", action="append", default=[], type=Path, metavar="DSO",
                        help="prelink another AArch64 DSO with shared guest memory")
    parser.add_argument("--indirect", action="append", default=[], metavar="SYMBOL",
                        help="include an additional guest function reachable through a pointer")
    parser.add_argument("--indirect-address", action="append", default=[], type=lambda x: int(x, 0),
                        metavar="VA", help="include an anonymous callback at a relocated guest address")
    parser.add_argument("--indirect-list", type=Path,
                        help="read additional whitespace-separated relocated callback addresses")
    parser.add_argument("--relocated-callbacks", action="append", default=[], metavar="DSO",
                        help="compile code pointers found in data relocations of this prelinked DSO (repeatable)")
    parser.add_argument("--dynamic-export", action="append", default=[], metavar="DSO!SYMBOL",
                        help="include a prelinked symbol and expose it to the host dynamic loader")
    parser.add_argument("--host-dispatch", action="store_true", help="route indirect host calls to an explicit Wasm import")
    parser.add_argument("--shared-memory", action="store_true",
                        help="import shared Wasm memory and export each instance's native stack pointer")
    parser.add_argument("--constructors", action="store_true", help="run prelinked DSO constructors before entering the export")
    parser.add_argument("--unjam-native-lz4", action="store_true",
                        help="use the native LZ4 fast path for the fingerprinted Unjam player")
    parser.add_argument("--sahur-native-skinning", action="store_true",
                        help="use the verified four-influence skinning kernel for Sahur Master")
    parser.add_argument("--oil-fk-startup", action="store_true",
                        help="port the existing libfk launch behavior for the verified Oil Mining build")
    args = parser.parse_args()
    try:
        image = Image(args.library, args.libraries, frozenset(args.relocated_callbacks))
        lz4_entry = skin_entry = None
        if args.unjam_native_lz4:
            with args.library.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if not args.host_dispatch or digest != "d332099196ec37cb8e9c4d1a014bfb865f49dafb823aef0406017ee34d84c4f0":
                parser.error("--unjam-native-lz4 requires the verified Unjam libunity.so and host dispatch")
            lz4_entry = image.base + 0x816558
        if args.sahur_native_skinning:
            with args.library.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if not args.host_dispatch or digest != "1cbd7f579fe3f4e28b7a3cba0859a3dea9e0e2fbab3a94d464f661c72d37ac3d":
                parser.error("--sahur-native-skinning requires the verified Sahur libunity.so and host dispatch")
            skin_entry = image.base + 0xb095c0
        for name in args.relocated_callbacks:
            if name not in image.modules:
                parser.error(f"--relocated-callbacks names an unlinked DSO: {name}")
        for name in (args.symbol, *args.indirect, *args.dynamic_export):
            if name not in image.symbols:
                raise Unsupported(f"no defined function named {name}")
        if args.jobs < 1:
            parser.error("--jobs must be positive")
        if args.shared_memory and not args.host_dispatch:
            parser.error("--shared-memory requires --host-dispatch")
        cc = [args.clang, "--target=wasm32", f"-O{args.opt_level}", "-ffreestanding", "-nostdlib"]
        if args.compact_stack:
            cc.append("-DGUEST_COMPACT_STACK=1")
        link = ["-Wl,--no-entry"]
        if args.shared_memory:
            cc.extend(("-matomics", "-mbulk-memory", "-mmutable-globals", "-DGUEST_SHARED=1"))
            link.append("-Wl,--shared-memory,--import-memory,--export=__stack_pointer,"
                        "--initial-memory=134217728,--max-memory=4294967296")
        with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
            scratch = Path(tmp)
            split = args.split or args.jobs > 1 or args.compact_dispatch
            indirect = [*(image.symbols[name] for name in (*args.indirect, *args.dynamic_export)),
                        *args.indirect_address]
            hooks = None
            if args.oil_fk_startup:
                from oil_fk_hooks import HTTP_IMPORTS, hooks_for
                hooks, dependencies = hooks_for(image, args.libraries)
                indirect.extend(hooks)
                indirect.extend(dependencies)
            if args.indirect_list:
                indirect.extend(int(item, 0) for item in args.indirect_list.read_text(encoding="utf-8").split())
            for name in dict.fromkeys(args.relocated_callbacks):
                roots = image.function_pointer_roots.get(name, ())
                print(f"{name}: {len(roots)} relocated code pointers", file=sys.stderr)
                indirect.extend(roots)
            lines = translate(image, image.symbols[args.symbol],
                              indirect, args.host_dispatch, args.constructors, split, lz4_entry,
                              args.fault_pc_only, skin_entry, args.compact_dispatch, hooks)
            if split:
                compile_split(lines, cc, link, args.output, args.jobs,
                              args.output.parent / ".arm64-objects", scratch)
            else:
                source = scratch / "lift.c"
                source.write_text("\n".join(lines), encoding="utf-8")
                subprocess.run([*cc, *link, source, "-o", args.output], check=True)
        args.output.with_suffix(".img").write_bytes(image.data)
        if args.host_dispatch:
            imports = {f"{address:x}": name for name, address in image.imports.items()}
            if args.oil_fk_startup:
                imports.update(HTTP_IMPORTS)
            imports.update({f"@{address:x}": [name, str(addend)]
                            for address, (name, addend) in image.unresolved.items()})
            if args.dynamic_export:
                imports["$exports"] = {name: f"{image.symbols[name]:x}" for name in args.dynamic_export}
                imports["$modules"] = {name: [f"{base:x}", f"{end:x}"]
                                       for name, (base, end) in image.modules.items()}
            args.output.with_suffix(".imports.json").write_text(json.dumps(imports), encoding="utf-8")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
