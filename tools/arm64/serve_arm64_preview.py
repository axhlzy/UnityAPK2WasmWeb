"""Serve the threaded Unity Android ARM64 preview on loopback."""
import argparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
PREVIEW = '/tools/arm64/arm64_preview.html'
WORKER = '/tools/arm64/arm64_preview_worker.mjs'
BUILD = '/build/arm64/'
JNI_HOST = PurePosixPath('/recomp/arm64')
APK = ROOT / 'build/UnityWasmDemo-arm64.apk'
BOOT_CONFIG = 'bin/Data/boot.config'
ASSET_MANIFEST = BUILD + 'apk-assets.json'
ASSET_PREFIX = BUILD + 'apk-assets/'
STATIC_FILES = {PREVIEW, WORKER, BUILD + 'boot.config', BUILD + 'classes.json', *(
    BUILD + 'libunity-player-threaded' + suffix for suffix in ('.wasm', '.img', '.imports.json')
)}


class PreviewHandler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        '.mjs': 'text/javascript',
        '.wasm': 'application/wasm',
        '.img': 'application/octet-stream',
        '.json': 'application/json',
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self):
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cross-Origin-Embedder-Policy', 'require-corp')
        self.send_header('Cache-Control', 'no-store')
        super().end_headers()

    def asset_headers(self, content_type, size):
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(size))
        self.end_headers()

    def send_head(self):
        path = unquote(urlsplit(self.path).path)
        if path == '/':
            self.send_response(302)
            self.send_header('Location', PREVIEW)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return None
        if path == '/preview-config.json':
            body = self.server.preview_config
            self.asset_headers('application/json', len(body))
            return BytesIO(body)
        if path == BUILD + 'base.apk':
            stream = self.server.apk_path.open('rb')
            self.asset_headers('application/vnd.android.package-archive', self.server.apk_path.stat().st_size)
            return stream
        if path == ASSET_MANIFEST:
            body = self.server.asset_manifest
            self.asset_headers('application/json', len(body))
            return BytesIO(body)
        if path.startswith(ASSET_PREFIX):
            entry = self.server.apk_assets.get(path[len(ASSET_PREFIX):])
            if entry is not None:
                stream = self.server.apk.open(entry)
                self.asset_headers('application/octet-stream', entry.file_size)
                return stream
        if path in STATIC_FILES and path.startswith(BUILD):
            file = self.server.build_dir / path.removeprefix(BUILD)
            try:
                stream = file.open('rb')
            except FileNotFoundError:
                self.send_error(404, 'Build artifact not found')
                return None
            self.asset_headers(self.guess_type(str(file)), file.stat().st_size)
            return stream
        module = PurePosixPath(path)
        if path in STATIC_FILES or (module.parent == JNI_HOST and module.suffix == '.mjs'):
            return super().send_head()
        self.send_error(404, 'File not found')
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8000)
    parser.add_argument('--apk', type=Path, default=APK)
    parser.add_argument('--build-dir', type=Path, default=ROOT / BUILD.lstrip('/'))
    parser.add_argument('--portrait', action='store_true', help='use a portrait surface for the APK')
    args = parser.parse_args()
    with ZipFile(args.apk) as apk, ThreadingHTTPServer(('127.0.0.1', args.port), PreviewHandler) as server:
        server.apk_path = args.apk
        server.build_dir = args.build_dir
        server.apk = apk
        server.preview_config = json.dumps({'portrait': args.portrait}).encode('utf-8')
        server.apk_assets = {
            entry.filename.removeprefix('assets/'): entry for entry in apk.infolist()
            if not entry.is_dir() and entry.filename.startswith('assets/')
            and entry.filename != 'assets/' + BOOT_CONFIG
        }
        server.asset_manifest = json.dumps(sorted(server.apk_assets)).encode('utf-8')
        print(f'Unity ARM64 preview: http://127.0.0.1:{server.server_port}/', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return


if __name__ == '__main__':
    main()
