"""AArch64 Large System Extensions atomics for the C emitter."""
import re

_OPS = "add|clr|eor|set|smin|smax|umin|umax"
_SINGLE = re.compile(rf"(cas|swp|ld(?:{_OPS}))(?:al|a|l)?([bh]?)")
_STORE = re.compile(rf"st({_OPS})l?([bh]?)")
_PAIR = frozenset(("casp", "caspa", "caspl", "caspal"))
_GPR = re.compile(r"([wx])([0-9]|[12][0-9]|30|zr)")
_BASE = re.compile(r"\[\s*([^\s,\]]+)\s*\]")
_ALIAS = {"fp": "x29", "lr": "x30"}


def _register(name):
    match = _GPR.fullmatch(_ALIAS.get(name, name))
    if match:
        kind, index = match.groups()
        return (32 if kind == "w" else 64), (31 if index == "zr" else int(index))
    return None


def _read(index):
    return "0u" if index == 31 else f"cpu->x[{index}]"


def _pair(bits, regs, base):
    lo, hi, src_lo, src_hi = regs
    if lo % 2 or src_lo % 2 or hi != lo + 1 or src_hi != src_lo + 1:
        return None
    args = ", ".join([base, *map(_read, regs)])
    if bits == 64:
        out_hi = "0" if hi == 31 else f"&{_read(hi)}"
        return f"atomic_lse_casp8({args}, &{_read(lo)}, {out_hi});"
    code = f"uint64_t lse_old = atomic_lse_casp4({args}); {_read(lo)} = (uint32_t)lse_old;"
    if hi != 31:
        code += f" {_read(hi)} = (uint32_t)(lse_old >> 32);"
    return code


def lse_atomic(m: str, text: str) -> str | None:
    pair = m in _PAIR
    if not pair:
        if match := _SINGLE.fullmatch(m):
            op, size = match.groups()
        elif match := _STORE.fullmatch(m):
            op, size = match.groups()
            op = "ld" + op
        else:
            return None
        store = m.startswith("st")

    operands, _, memory = text.rpartition(",")
    if not (match := _BASE.fullmatch(memory.strip())):
        return None
    base = match[1]
    if base == "sp":
        address = "cpu->sp"
    elif (reg := _register(base)) and reg[0] == 64 and reg[1] != 31:
        address = _read(reg[1])
    else:
        return None

    regs = [_register(name.strip()) for name in operands.split(",")]
    if len(regs) != (4 if pair else 1 if store else 2) or any(reg is None for reg in regs):
        return None
    bits = regs[0][0]
    if any(width != bits for width, _ in regs):
        return None
    indices = [index for _, index in regs]
    if pair:
        return _pair(bits, indices, address)
    if size and bits != 32:
        return None

    width = {"b": 1, "h": 2}.get(size, bits // 8)
    args = ", ".join([address, *map(_read, indices if op == "cas" else indices[:1])])
    result = f"atomic_lse_{op}{width}({args})"
    dst = 31 if store else indices[0 if op == "cas" else 1]
    return f"{result};" if dst == 31 else f"{_read(dst)} = {result};"
