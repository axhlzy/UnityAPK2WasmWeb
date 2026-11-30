"""ELF32 ARM (armeabi-v7a) loader: image layout, relocations, imports, functions and ARM/Thumb mode.

Functions come from the symbol tables (Android libraries usually keep .symtab; .dynsym always has the
exported ones) and from .ARM.exidx unwind entries. Mapping symbols ($a/$t/$d) say which bytes are ARM
code, Thumb code or data (literal pools, jump tables), so the lifter never decodes data as code.
"""
import bisect, struct
from dataclasses import dataclass, field
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

R_ARM_ABS32, R_ARM_REL32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_RELATIVE = 2, 3, 21, 22, 23


@dataclass
class Image:
    path: str
    size: int = 0
    segments: list = field(default_factory=list)   # (vaddr, file bytes, memsz)
    relocs: list = field(default_factory=list)     # (type, offset, symname|None, symvalue)
    weak_relocs: set = field(default_factory=set)
    imports: list = field(default_factory=list)
    exports: dict = field(default_factory=dict)    # name -> value (functions keep the Thumb bit)
    funcs: dict = field(default_factory=dict)      # start -> (end or 0, thumb)
    maps: list = field(default_factory=list)       # sorted (addr, 'a'|'t'|'d')
    init_array: list = field(default_factory=list)
    text: tuple = (0, 0)
    plt: dict = field(default_factory=dict)        # PLT stub address -> (symbol name, defined value or 0)
    plt_range: tuple = (0, 0)
    elf: object = None
    symtab: object = None
    text_ranges: list = field(default_factory=list)
    modules: list = field(default_factory=list)
    exidx: list = field(default_factory=list)     # (module base, limit, table address, entry count)

    def code_end(self, addr):
        for lo, hi in self.text_ranges or (self.text,):
            if lo <= addr < hi:
                return hi
        return 0

    def read(self, addr, n):
        for va, data, mem in self.segments:
            if va <= addr < va + len(data):
                return data[addr - va: addr - va + n]
        return b"\0" * n

    def u32(self, addr):
        return struct.unpack("<I", self.read(addr, 4).ljust(4, b"\0"))[0]

    def kind_at(self, addr):
        """Mapping-symbol kind covering addr ('a', 't', 'd') or None."""
        i = bisect.bisect_right(self._map_addrs, addr) - 1
        return self.maps[i][1] if i >= 0 else None

    def regions(self, start, end, thumb):
        """Code regions [(lo, hi, thumb)] inside [start, end), skipping data islands."""
        out = []
        i = bisect.bisect_right(self._map_addrs, start) - 1
        cur = self.maps[i][1] if i >= 0 else ("t" if thumb else "a")
        if cur not in ("a", "t", "d"):
            cur = "t" if thumb else "a"
        pos = start
        j = bisect.bisect_right(self._map_addrs, start)
        while pos < end:
            nxt = self.maps[j][0] if j < len(self.maps) and self.maps[j][0] < end else end
            if cur in ("a", "t") and nxt > pos:
                out.append((pos, nxt, cur == "t"))
            if nxt >= end:
                break
            pos, cur = nxt, self.maps[j][1]
            j += 1
        return out


def _build_id(elf):
    note = elf.get_section_by_name(".note.gnu.build-id")
    return next((n["n_desc"] for n in note.iter_notes() if n["n_type"] == "NT_GNU_BUILD_ID"), None) if note else None


def _matching_symtab(elf, symbols_path):
    stream = open(symbols_path, "rb")
    try:
        symbols = ELFFile(stream)
        build_id = _build_id(elf)
        if not build_id or _build_id(symbols) != build_id or symbols["e_machine"] != elf["e_machine"]:
            raise ValueError(f"symbol ELF does not match native library: {symbols_path}")
        symtab = symbols.get_section_by_name(".symtab")
        if symtab is None:
            raise ValueError(f"symbol ELF has no .symtab: {symbols_path}")
        return symtab
    except Exception:
        stream.close()
        raise


def load(path, *, symbols_path=None) -> Image:
    f = ELFFile(open(path, "rb"))
    assert f["e_machine"] == "EM_ARM", "only 32-bit ARM ELF supported here"
    img = Image(path=path, elf=f)
    img.symtab = _matching_symtab(f, symbols_path) if symbols_path else f.get_section_by_name(".symtab")
    top = 0
    for seg in f.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            img.segments.append((seg["p_vaddr"], seg.data(), seg["p_memsz"]))
            top = max(top, seg["p_vaddr"] + seg["p_memsz"])
    img.size = (top + 0xFFFF) & ~0xFFFF
    exidx = f.get_section_by_name(".ARM.exidx")
    if exidx is not None:
        img.exidx.append((0, img.size, exidx["sh_addr"], exidx["sh_size"] // 8))

    dynsym = f.get_section_by_name(".dynsym")
    imports = set()
    for s in dynsym.iter_symbols():
        if not s.name:
            continue
        if s["st_shndx"] == "SHN_UNDEF":
            imports.add(s.name)
        elif s["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC"):
            img.exports[s.name] = s["st_value"]
    img.imports = sorted(imports)

    relplt_off = set()
    for sec in f.iter_sections():
        if isinstance(sec, RelocationSection):
            for r in sec.iter_relocations():
                name, val = None, 0
                if r["r_info_sym"]:
                    sym = dynsym.get_symbol(r["r_info_sym"])
                    name = sym.name
                    val = 0 if sym["st_shndx"] == "SHN_UNDEF" else sym["st_value"]
                    if sym["st_shndx"] == "SHN_UNDEF" and sym["st_info"]["bind"] == "STB_WEAK":
                        img.weak_relocs.add(r["r_offset"])
                img.relocs.append((r["r_info_type"], r["r_offset"], name, val))

    # Functions and mapping symbols.
    maps = []
    for tab in (img.symtab, dynsym):
        if not tab:
            continue
        for s in tab.iter_symbols():
            if s["st_shndx"] in ("SHN_UNDEF", "SHN_ABS"):
                continue
            n = s.name
            if n.startswith("$a") or n.startswith("$t") or n.startswith("$d"):
                if n[:2] in ("$a", "$t", "$d") and (len(n) == 2 or n[2] == "."):
                    maps.append((s["st_value"], n[1]))
                continue
            if s["st_info"]["type"] in ("STT_FUNC", "STT_GNU_IFUNC") and s["st_value"]:
                v = s["st_value"]
                start, thumb = v & ~1, bool(v & 1)
                end = start + s["st_size"] if s["st_size"] else 0
                old = img.funcs.get(start)
                if not old or (end and (not old[0] or end > old[0])):
                    img.funcs[start] = (end, thumb)
    modes = dict(sorted(maps))
    if img.symtab:
        # Do not let a previous function's sparse mapping override a
        # function symbol's own ARM/Thumb mode.
        for start, (_, thumb) in img.funcs.items():
            modes.setdefault(start, "t" if thumb else "a")
    img.maps = sorted(modes.items())
    img._map_addrs = [a for a, _ in img.maps]

    # .ARM.exidx: one entry per function (prel31 start address), covers stripped libraries too.
    ex = f.get_section_by_name(".ARM.exidx")
    if ex:
        raw, base = ex.data(), ex["sh_addr"]
        for k in range(0, len(raw) - 7, 8):
            w = struct.unpack_from("<I", raw, k)[0]
            off = (w & 0x7FFFFFFF) | (0x80000000 if w & 0x40000000 else 0)
            start = (base + k + off) & 0xFFFFFFFF
            if start & 1:
                start &= ~1
            if start not in img.funcs:
                kd = img.kind_at(start)
                img.funcs[start] = (0, kd == "t")

    t = f.get_section_by_name(".text")
    img.text = (t["sh_addr"], t["sh_addr"] + t["sh_size"])
    managed = f.get_section_by_name("il2cpp")
    if managed and managed["sh_flags"] & 4 and managed["sh_addr"] == img.text[1]:
        img.text = (img.text[0], managed["sh_addr"] + managed["sh_size"])

    # ARM PLT: lld uses a 32-byte header and 16-byte entries, including padding.
    plt = f.get_section_by_name(".plt")
    relplt = f.get_section_by_name(".rel.plt")
    if plt and relplt:
        a = plt["sh_addr"]
        img.plt_range = (a, a + plt["sh_size"])
        n_rel = relplt.num_relocations()
        size = plt["sh_size"]
        if size == 32 + 16 * n_rel:
            header, stride = 32, 16
        else:
            header, stride = 20, 16 if size == 20 + 16 * n_rel else 12
        for n, r in enumerate(relplt.iter_relocations()):
            sym = dynsym.get_symbol(r["r_info_sym"])
            val = 0 if sym["st_shndx"] == "SHN_UNDEF" else sym["st_value"]
            img.plt[a + header + stride * n] = (sym.name, val, r["r_offset"])
        img.plt_stride = stride

    ia = f.get_section_by_name(".init_array")
    if ia:
        raw = ia.data()
        img.init_array = [v for v in struct.unpack(f"<{len(raw)//4}I", raw) if v not in (0, 0xFFFFFFFF)]
    return img


def combine(images):
    """Prelink guests into disjoint ranges in the same 32-bit address space."""
    import os

    names = [os.path.basename(i.path) for i in images]
    if len(names) > 32 or len(set(names)) != len(names):
        raise ValueError("expected at most 32 distinct guest library names")
    result = Image(path=images[0].path)
    biases = []
    symbols = {}
    for image, name in zip(images, names):
        bias = result.size
        biases.append(bias)
        result.size += image.size
        for symbol, offset in image.exports.items():
            symbols.setdefault(symbol, bias + offset)
            result.exports[f"{name}:{symbol}"] = bias + offset
    result.exports.update(symbols)
    for image, name, bias in zip(images, names, biases):
        lo, hi = image.text
        result.text_ranges.append((lo + bias, hi + bias))
        result.segments.extend((a + bias, data, mem) for a, data, mem in image.segments)
        result.exidx.extend((bias + start, bias + end, bias + addr, count)
                            for start, end, addr, count in image.exidx)
        result.funcs.update((a + bias, (end + bias if end else 0, thumb))
                            for a, (end, thumb) in image.funcs.items())
        result.maps.extend((a + bias, kind) for a, kind in image.maps)
        # Reset mode inheritance between DSOs, including libraries without a .symtab.
        result.maps.append((bias, "a"))
        start = len(result.init_array)
        result.init_array.extend(a + bias for a in image.init_array)
        dyn = image.elf.get_section_by_name(".dynamic")
        deps = sum(1 << names.index(t.needed) for t in dyn.iter_tags("DT_NEEDED") if t.needed in names)
        result.modules.append((name, start, len(image.init_array), deps))
        for typ, off, symbol, value in image.relocs:
            value = (bias if typ == R_ARM_RELATIVE else
                     bias + value if value else symbols.get(symbol, 0))
            result.relocs.append((typ, off + bias, symbol, value))
            if not value and off in image.weak_relocs:
                result.weak_relocs.add(off + bias)
        for off, (symbol, value, got) in image.plt.items():
            result.plt[off + bias] = (symbol, bias + value if value else symbols.get(symbol, 0), got + bias)
    result.imports = sorted({s for i in images for s in i.imports if s not in symbols})
    result.maps.sort()
    result._map_addrs = [a for a, _ in result.maps]
    result.text = (result.text_ranges[0][0], result.text_ranges[-1][1])
    return result
