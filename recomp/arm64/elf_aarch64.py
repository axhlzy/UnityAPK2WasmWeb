#!/usr/bin/env python3
"""Inspect an Android AArch64 shared object's inputs to the Wasm loader."""
import argparse
import json
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

# Bionic accepts both generic ELF and Android-specific packed relocations.
_RELOCATIONS = {
    "DT_REL": "REL", "DT_RELA": "RELA", "DT_JMPREL": "PLT",
    "DT_RELR": "RELR", "DT_ANDROID_REL": "APS2-REL", "DT_ANDROID_RELA": "APS2-RELA",
    "DT_ANDROID_RELR": "RELR", 0x6000000F: "APS2-REL", 0x60000011: "APS2-RELA",
    0x6FFFE000: "RELR",
}


def inspect(path: Path) -> dict:
    with path.open("rb") as stream:
        size = stream.seek(0, 2)
        elf = ELFFile(stream)
        if not (elf.elfclass == 64 and elf.little_endian and elf["e_machine"] == "EM_AARCH64"
                and elf["e_type"] == "ET_DYN"):
            raise ValueError("expected a little-endian AArch64 ELF64 shared object")

        loads = []
        dynamic = None
        for segment in elf.iter_segments():
            kind = segment["p_type"]
            if kind == "PT_DYNAMIC":
                dynamic = segment
            if kind != "PT_LOAD":
                continue
            addr, offset, filesz, memsz, alignment = (
                segment[key] for key in ("p_vaddr", "p_offset", "p_filesz", "p_memsz", "p_align")
            )
            if filesz > memsz or offset + filesz > size or addr + memsz > 1 << 64:
                raise ValueError(f"invalid PT_LOAD extent at {addr:#x}")
            if alignment > 1 and (alignment & (alignment - 1) or (addr - offset) % alignment):
                raise ValueError(f"invalid PT_LOAD alignment at {addr:#x}")
            loads.append({"address": addr, "offset": offset, "file_size": filesz,
                          "memory_size": memsz, "alignment": alignment, "flags": segment["p_flags"]})
        if dynamic is None or not loads or not any(load["flags"] & 1 for load in loads):
            raise ValueError("missing dynamic segment or executable load segment")

        needed = []
        relocations = set()
        for tag in dynamic.iter_tags():
            kind = tag.entry.d_tag
            if kind == "DT_NEEDED":
                needed.append(tag.needed)
            elif kind in _RELOCATIONS and tag.entry.d_val:
                relocations.add(_RELOCATIONS[kind])
        return {"file": str(path), "abi": "arm64-v8a", "loads": loads,
                "needed": needed, "relocations": sorted(relocations)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, nargs="+")
    args = parser.parse_args()
    reports = []
    for path in args.library:
        try:
            reports.append(inspect(path))
        except (OSError, ELFError, ValueError) as exc:
            parser.error(f"{path}: {exc}")
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()
