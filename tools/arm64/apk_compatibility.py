"""Inventory Java SDK references without a Unity project or external symbols."""
import re
import struct

SDK = {
    'com/android/billingclient/': ('Google Play Billing', 'offline failure callbacks; no transactions'),
    'com/google/android/ump/': ('Google UMP', 'unavailable callback; no consent or ads'),
    'com/google/android/gms/games/': ('Google Play Games', 'unavailable sign-in; no account'),
    'com/google/android/gms/ads/': ('Google Mobile Ads', 'Android ad execution not supported'),
    'com/google/unity/ads/': ('Google Mobile Ads', 'Android ad execution not supported'),
    'com/google/firebase/': ('Firebase', 'no general Java execution'),
    'com/android/installreferrer/': ('Play Install Referrer', 'no general Java execution'),
    'com/google/android/play/': ('Google Play Core', 'standalone assets only; no Play services'),
}


def dex_references(data):
    def u32(offset):
        return struct.unpack_from('<I', data, offset)[0]

    strings, types, protos, methods = (u32(o) for o in (60, 68, 76, 92))
    cache = {}

    def text(index):
        if index not in cache:
            start = u32(strings + 4 * index)
            while data[start] & 128:
                start += 1
            cache[index] = data[start + 1:data.index(0, start + 1)].decode('utf-8', errors='replace')
        return cache[index]

    descriptors = [text(u32(types + i * 4)) for i in range(u32(64))]
    for i in range(u32(88)):
        clazz, proto, member = struct.unpack_from('<HHI', data, methods + i * 8)
        owner = descriptors[clazz]
        if not any(owner.startswith('L' + prefix) for prefix in SDK):
            continue
        _, result, args = struct.unpack_from('<III', data, protos + proto * 12)
        params = struct.unpack_from(f'<{u32(args)}H', data, args + 4) if args else ()
        yield owner[1:-1], text(member), '(' + ''.join(descriptors[p] for p in params) + ')' + descriptors[result]


def metadata_literals(data):
    if len(data) < 24 or data[:4] != b'\xaf\x1b\xb1\xfa':
        return
    offset, size, literals, length = struct.unpack_from('<4I', data, 8)
    if offset + size > len(data) or literals + length > len(data) or size % 8:
        return
    for count, index in struct.iter_unpack('<2I', memoryview(data)[offset:offset + size]):
        if 0 < count <= 240 and index + count <= length:
            yield data[literals + index:literals + index + count].decode('ascii', errors='replace')


def report(apk):
    dex = set()
    managed = set()
    meta = next((n for n in apk.namelist() if n.endswith('/global-metadata.dat')), None)
    if meta:
        for literal in metadata_literals(apk.read(meta)):
            normalized = literal.replace('.', '/')
            if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$]*(?:/[A-Za-z0-9_$]+)+', normalized):
                managed.add(normalized)
    for name in apk.namelist():
        if re.fullmatch(r'classes\d*\.dex', name):
            dex.update(dex_references(apk.read(name)))
    groups = {}
    for prefix, (name, policy) in SDK.items():
        classes = {x for x in managed if x.startswith(prefix)}
        methods = {f'{owner}.{member}{signature}' for owner, member, signature in dex if owner.startswith(prefix)}
        if classes or methods:
            group = groups.setdefault(name, {'hostPolicy': policy, 'il2cppClassLiterals': set(), 'dexMethodIds': set()})
            group['il2cppClassLiterals'].update(classes)
            group['dexMethodIds'].update(methods)
    return {
        'scope': 'SDK inventory, not proof of reachability or method support. DEX method IDs can include definitions. IL2CPP string literals are hints; dynamic calls need runtime logs.',
        'runtimeGapLogPrefix': '[jni unavailable]',
        'il2cppMetadata': meta,
        'sdk': {name: {**group, 'il2cppClassLiterals': sorted(group['il2cppClassLiterals']),
                       'dexMethodIds': sorted(group['dexMethodIds'])} for name, group in sorted(groups.items())},
    }
