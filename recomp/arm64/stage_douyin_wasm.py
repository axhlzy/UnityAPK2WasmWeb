"""Pack lifted Wasm for TTWebAssembly, expanding Binaryen's compact imports."""
import sys
from pathlib import Path

import brotli


def read_uleb(stream):
    value = 0
    for shift in range(0, 35, 7):
        raw = stream.read(1)
        if not raw:
            raise EOFError("truncated Wasm LEB128")
        byte = raw[0]
        value |= (byte & 127) << shift
        if byte < 128:
            return value
    raise ValueError("oversized Wasm LEB128")


def uleb(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def expanded_imports(data):
    from io import BytesIO

    def name(stream):
        raw = stream.read(read_uleb(stream))
        return raw

    def encode(raw):
        return uleb(len(raw)) + raw

    def descriptor(stream):
        kind = stream.read(1)
        if kind == b"\x00":
            return kind + uleb(read_uleb(stream))
        if kind == b"\x02":
            flags = read_uleb(stream)
            if flags not in (0, 1, 3):
                raise ValueError(f"unsupported imported memory flags {flags}")
            result = kind + uleb(flags) + uleb(read_uleb(stream))
            return result + uleb(read_uleb(stream)) if flags & 1 else result
        raise ValueError(f"unsupported lifted Wasm import kind {kind.hex()}")

    stream = BytesIO(data)
    entries = []
    for _ in range(read_uleb(stream)):
        module = encode(name(stream))
        field = name(stream)
        if not field and stream.getbuffer()[stream.tell()] == 0x7F:
            stream.read(1)
            for _ in range(read_uleb(stream)):
                entries.append(module + encode(name(stream)) + descriptor(stream))
        else:
            entries.append(module + encode(field) + descriptor(stream))
    if stream.read(1):
        raise ValueError("unconsumed Wasm imports")
    return uleb(len(entries)) + b"".join(entries)


def wasm_blocks(stream):
    header = stream.read(8)
    if header != b"\0asm\1\0\0\0":
        raise ValueError("not a Wasm module")
    yield header
    while section := stream.read(1):
        length = read_uleb(stream)
        if section == b"\x02":
            imports = expanded_imports(stream.read(length))
            yield section + uleb(len(imports)) + imports
            break
        yield section + uleb(length)
        while length:
            block = stream.read(min(length, 1 << 20))
            if not block:
                raise EOFError("truncated Wasm section")
            yield block
            length -= len(block)
    while block := stream.read(1 << 20):
        yield block


def stage(source, destination):
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    try:
        codec = brotli.Compressor(quality=5) if destination.suffix == ".br" else None
        with source.open("rb") as inp, temporary.open("wb") as out:
            for block in wasm_blocks(inp):
                out.write(codec.process(block) if codec else block)
            if codec:
                out.write(codec.finish())
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    source, destination = map(Path, sys.argv[1:])
    stage(source, destination)
