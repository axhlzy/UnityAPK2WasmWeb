"""Serve this Unity ARM64 web release on loopback using Python 3."""
import argparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent
ASSETS = '/assets/'
GAME_DATA = ASSETS + 'game-data.zip'
ASSET_PREFIX = ASSETS + 'files/'
PLAYER = ASSETS + 'libunity-player-threaded'
COMPRESSED = {PLAYER + '.wasm': 'application/wasm', PLAYER + '.img': 'application/octet-stream'}
STATIC_FILES = {
    '/index.html': 'text/html; charset=utf-8',
    ASSETS + 'preview-config.json': 'application/json',
    ASSETS + 'classes.json': 'application/json',
    ASSETS + 'boot.config': 'application/octet-stream',
    GAME_DATA: 'application/zip',
    PLAYER + '.imports.json': 'application/json',
}


class ReleaseHandler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cross-Origin-Embedder-Policy', 'require-corp')
        self.send_header('Cache-Control', 'no-store')
        super().end_headers()

    def asset_headers(self, content_type, size, *, compressed=False):
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(size))
        if compressed:
            self.send_header('Content-Encoding', 'br')
        self.end_headers()

    def send_head(self):
        path = unquote(urlsplit(self.path).path)
        if path == '/':
            path = '/index.html'
        if path == ASSETS + 'files.json':
            body = self.server.asset_manifest
            self.asset_headers('application/json', len(body))
            return BytesIO(body)
        if path.startswith(ASSET_PREFIX):
            entry = self.server.game_files.get(path[len(ASSET_PREFIX):])
            if entry is not None:
                stream = self.server.game_data.open(entry)
                self.asset_headers('application/octet-stream', entry.file_size)
                return stream
        compressed = path in COMPRESSED
        content_type = COMPRESSED.get(path) or STATIC_FILES.get(path)
        if path in self.server.module_paths:
            content_type = 'text/javascript'
        if content_type:
            file = ROOT / (path.lstrip('/') + ('.br' if compressed else ''))
            if file.is_file():
                stream = file.open('rb')
                self.asset_headers(content_type, file.stat().st_size, compressed=compressed)
                return stream
        self.send_error(404, 'File not found')
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8780)
    args = parser.parse_args()
    with ZipFile(ROOT / GAME_DATA.lstrip('/')) as archive, \
            ThreadingHTTPServer(('127.0.0.1', args.port), ReleaseHandler) as server:
        server.game_data = archive
        server.game_files = {
            entry.filename.removeprefix('assets/'): entry for entry in archive.infolist()
            if entry.filename != 'assets/bin/Data/boot.config'
        }
        server.asset_manifest = json.dumps(sorted(server.game_files)).encode('utf-8')
        server.module_paths = {'/runtime/' + path.name for path in (ROOT / 'runtime').glob('*.mjs')}
        print(f'Open http://127.0.0.1:{server.server_port}/ in your browser.', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
