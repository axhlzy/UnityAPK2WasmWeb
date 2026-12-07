"""Make verified Brotli-5 sidecars for a threaded ARM64 web build."""
import argparse
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

import brotli


ARTIFACTS = ('libunity-player-threaded.wasm', 'libunity-player-threaded.img')


def compress(source):
    destination = source.with_name(source.name + '.br')
    compressor = brotli.Compressor(quality=5)
    expected = sha256()
    with NamedTemporaryFile(dir=source.parent, prefix=source.name + '.', suffix='.tmp', delete=False) as out:
        temporary = Path(out.name)
        try:
            with source.open('rb') as stream:
                while chunk := stream.read(1 << 20):
                    expected.update(chunk)
                    out.write(compressor.process(chunk))
            out.write(compressor.finish())
        except BaseException:
            out.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        actual = sha256()
        decoder = brotli.Decompressor()
        with temporary.open('rb') as stream:
            while chunk := stream.read(1 << 16):
                actual.update(decoder.process(chunk))
        if not decoder.is_finished() or actual.digest() != expected.digest():
            raise ValueError(f'Brotli verification failed: {source}')
        packed = temporary.stat().st_size
        temporary.replace(destination)
        print(f'{destination}: {source.stat().st_size:,} -> {packed:,} bytes (verified)')
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build_dir', type=Path)
    args = parser.parse_args()
    sources = [args.build_dir / name for name in ARTIFACTS]
    for source in sources:
        if not source.is_file():
            parser.error(f'build artifact not found: {source}')
    for source in sources:
        compress(source)


if __name__ == '__main__':
    main()
