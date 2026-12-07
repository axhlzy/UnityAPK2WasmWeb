"""Package standalone ARM64 web releases from completed Brotli builds."""
import argparse
from filecmp import cmp
import json
from pathlib import Path
from shutil import copyfile, copyfileobj, rmtree
from struct import pack, unpack
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[2]
PREVIEW = Path('tools/arm64')
RUNTIME = Path('recomp/arm64')
PROJECT_ROOT = ROOT / 'example'
ASSETS = Path('assets')
GAME_DATA = ASSETS / 'game-data.zip'
UNITY_DATA_PREFIX = 'assets/bin/Data/'
COPY_CHUNK = 256 * 1024
ZIP_METHOD_NAMES = {ZIP_STORED: 'STORED', ZIP_DEFLATED: 'DEFLATED'}

# UnityPlayerActivity uses portrait (1) or userPortrait (12) in these APKs.
DEFAULT_PROJECTS = (
    '4_com.secomp.speedescape',
    '5_com.shooter.rush',
    '6_com.cfmcomp.cutefruitmerge',
    '7_com.skyartsgames.runcolormaster',
    '8_com.kindmoba.princess_coloring_book',
)

START_CMD = r'''@echo off
setlocal
where py >nul 2>&1
if not errorlevel 1 (
    py -3 "%~dp0serve.py" %*
) else (
    python "%~dp0serve.py" %*
)
if errorlevel 1 pause
'''.replace('\n', '\r\n').encode('ascii')


def portable_script(name, replacements):
    source = ROOT / PREVIEW / name
    text = source.read_text(encoding='utf-8')
    for old, new in replacements:
        if text.count(old) != 1:
            raise ValueError(f'{source}: expected exactly one occurrence of {old!r}')
        text = text.replace(old, new)
    return text.encode('utf-8')


def generated_files(portrait, background_jobs=None):
    config = {'portrait': portrait}
    if background_jobs is not None:
        if type(background_jobs) is not int or not 1 <= background_jobs <= 16:
            raise ValueError('backgroundJobs must be an integer from 1 to 16')
        config['backgroundJobs'] = background_jobs
    return {
        Path('Start.cmd'): START_CMD,
        ASSETS / 'preview-config.json': (json.dumps(config) + '\n').encode('ascii'),
        Path('index.html'): portable_script('arm64_preview.html', (
            (f"'../../{RUNTIME.as_posix()}/thread_browser.mjs'", "'./runtime/thread_browser.mjs'"),
            ("'./arm64_preview_worker.mjs'", "'./runtime/game_worker.mjs'"),
            ("'/preview-config.json'", "'./assets/preview-config.json'"),
            ('serve_arm64_preview.py', 'serve.py'),
        )),
        Path('runtime/game_worker.mjs'): portable_script('arm64_preview_worker.mjs', (
            (f"'../../{RUNTIME.as_posix()}/jni_host.mjs'", "'./jni_host.mjs'"),
            ("'../../build/arm64/'", "'../assets/'"),
            ("'apk-assets.json'", "'files.json'"),
            ("'apk-assets/'", "'files/'"),
            ('`apk-assets/${path}`', '`files/${path}`'),
            ("download('base.apk')", "download('game-data.zip')"),
        )),
    }


def release_files(project):
    apks = sorted((project / 'original').glob('*.apk'))
    if len(apks) != 1:
        raise ValueError(f'{project.name}: expected one original APK, found {len(apks)}')
    files = {
        Path('runtime') / module.name: module
        for module in sorted((ROOT / RUNTIME).glob('*.mjs'))
        if not module.name.startswith('test_')
    }
    for name in ('jni_host.mjs', 'thread_browser.mjs', 'thread_worker.mjs'):
        if Path('runtime') / name not in files:
            raise ValueError(f'Missing runtime module: {ROOT / RUNTIME / name}')
    files[Path('serve.py')] = ROOT / PREVIEW / 'arm64_release_server.py'
    for name in ('boot.config', 'classes.json', 'libunity-player-threaded.imports.json',
                 'libunity-player-threaded.wasm.br', 'libunity-player-threaded.img.br'):
        files[ASSETS / name] = project / 'arm64' / name
    for source in files.values():
        if not source.is_file() or not source.stat().st_size:
            raise ValueError(f'Missing or empty input: {source}')
    return files, apks[0]


def selected_entries(apk):
    # Unity loads bin/Data natively. The APK's code, resources, signatures,
    # dexopt profiles and Android ad-viewer assets are not part of that filesystem.
    entries = sorted(
        (entry for entry in apk.infolist() if not entry.is_dir()
         and entry.filename.startswith(UNITY_DATA_PREFIX)),
        key=lambda entry: entry.filename,
    )
    if not entries or len(entries) != len({entry.filename for entry in entries}):
        raise ValueError(f'{apk.filename}: missing or duplicate Unity game data')
    for entry in entries:
        if entry.compress_type not in ZIP_METHOD_NAMES:
            raise ValueError(f'{apk.filename}: unsupported ZIP method for {entry.filename}')
    return entries


def write_game_data(path, apk, entries):
    with path.open('wb') as output, ZipFile(output, 'w', allowZip64=False) as archive:
        for entry in entries:
            info = ZipInfo(entry.filename)
            info.compress_type = entry.compress_type
            info.file_size = entry.file_size
            if info.compress_type == ZIP_STORED:
                # Match Android zipalign's four-byte alignment for mmap-backed data.
                # A local header is 30 bytes before the name and optional alignment extra.
                offset = output.tell() + 30 + len(info.filename.encode('utf-8'))
                if offset % 4:
                    padding = -(offset + 6) % 4
                    info.extra = pack('<HHH', 0xd935, 2 + padding, 4) + bytes(padding)
            with apk.open(entry) as source, archive.open(info, 'w') as target:
                copyfileobj(source, target, COPY_CHUNK)


def package(release, files, generated, apk, entries):
    if release.is_symlink():
        raise ValueError(f'Refusing to replace a symlink: {release}')
    if release.exists():
        rmtree(release)
    release.mkdir()
    for target, source in files.items():
        destination = release / target
        destination.parent.mkdir(parents=True, exist_ok=True)
        copyfile(source, destination)
    for target, content in generated.items():
        destination = release / target
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
    write_game_data(release / GAME_DATA, apk, entries)


def check(release, files, generated, entries):
    expected = files.keys() | generated.keys() | {GAME_DATA}
    # Include parent directories so even an empty cache directory fails the check.
    expected |= {parent for path in expected for parent in path.parents if parent != Path('.')}
    paths = list(release.rglob('*'))
    if release.is_symlink() or any(entry.is_symlink() for entry in paths):
        raise ValueError(f'{release}: release must not contain symlinks')
    actual = {entry.relative_to(release) for entry in paths}
    if actual != expected:
        raise ValueError(f'{release}: missing {sorted(map(str, expected - actual))}; '
                         f'unexpected {sorted(map(str, actual - expected))}')
    for target, source in files.items():
        if not cmp(source, release / target, shallow=False):
            raise ValueError(f'{release / target}: differs from {source}')
    for target, content in generated.items():
        if (release / target).read_bytes() != content:
            raise ValueError(f'{release / target}: differs from generated content')
    with (release / GAME_DATA).open('rb') as raw, ZipFile(raw) as archive:
        def inventory(items):
            return [(entry.filename, entry.compress_type, entry.file_size, entry.CRC) for entry in items]

        if inventory(archive.infolist()) != inventory(entries) or archive.testzip() is not None:
            raise ValueError(f'{release / GAME_DATA}: unexpected or corrupt game data')
        for entry in archive.infolist():
            if entry.compress_type == ZIP_STORED:
                raw.seek(entry.header_offset + 26)
                offset = entry.header_offset + 30 + sum(unpack('<HH', raw.read(4)))
                if offset % 4:
                    raise ValueError(f'{release / GAME_DATA}: misaligned entry {entry.filename}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='check each release instead of replacing it')
    orientation = parser.add_mutually_exclusive_group()
    orientation.add_argument('--portrait', dest='portrait', action='store_true',
                             help='use a portrait canvas for the selected projects')
    orientation.add_argument('--landscape', dest='portrait', action='store_false',
                             help='use a landscape canvas for the selected projects')
    parser.set_defaults(portrait=None)
    parser.add_argument('projects', metavar='PROJECT', nargs='*',
                        help='folder name under apk-web-projects (default: games 4–8); '
                             'other projects require --portrait or --landscape')
    args = parser.parse_intermixed_args()
    names = args.projects or DEFAULT_PROJECTS
    if len({name.casefold() for name in names}) != len(names):
        parser.error('project folder names must be unique')
    projects = []
    for name in names:
        if name in ('.', '..') or Path(name).name != name or '\\' in name or ':' in name:
            parser.error(f'expected a folder name under apk-web-projects, got {name!r}')
        project = PROJECT_ROOT / name
        if not project.is_dir() or project.resolve() != PROJECT_ROOT.resolve() / name:
            parser.error(f'project folder not found in apk-web-projects: {name!r}')
        if args.portrait is None and project.name not in DEFAULT_PROJECTS:
            parser.error(f'{name}: specify --portrait or --landscape')
        projects.append(project)
    try:
        inputs = [release_files(project) for project in projects]
        for project, (files, apk_path) in zip(projects, inputs):
            config_path = project / 'web-config.json'
            options = json.loads(config_path.read_text(encoding='utf-8')) if config_path.is_file() else {}
            generated = generated_files(True if args.portrait is None else args.portrait,
                                        options.get('backgroundJobs'))
            release = project / 'release'
            with ZipFile(apk_path) as apk:
                entries = selected_entries(apk)
                if args.check:
                    check(release, files, generated, entries)
                else:
                    package(release, files, generated, apk, entries)
            action = 'Checked' if args.check else 'Packaged'
            print(f'{action} {release.relative_to(ROOT)}', flush=True)
            if args.check:
                for entry in entries:
                    print(f'  {ZIP_METHOD_NAMES[entry.compress_type]:8} {entry.file_size:>9}  {entry.filename}')
    except (OSError, ValueError, BadZipFile) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
