"""Build the ARM64 demo boot artifact from the Unity Android APK."""
import argparse
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

# Relocated callbacks identified in the Unity 2022.3.62f3 demo libraries.
UNITY_CALLBACKS = """
2b4584 2aca2c 2b0160 81a960 2b03a0 2b02f4 2b0448 2b04d8 2b0564
38b3fc 38b3bc 38b3cc 2ae7cc 4d7f10 4d8144 4d81ac 4d8204 4d8010
4d80f0 4d8264 4b6310 83b180 4b168c 4b16f8 4cd568 8cc614 4b4e28
b9fbe8 b9b8f8 b9c43c b9c450 b9c460 b9c46c b9c478 b9c48c
4b5490 4b5544 4b555c 4b5648 4b573c 4b57f8 4b585c b844ac b844b8
4b5a14 b84594 4b5c60 b845e8 4b5cc0 78f708 79893c 798940 798944 798b50
4e6e80 4e6f8c 4e6f90 4e6f94 4e6fbc 4e6fd4 4e6fd8 4e6fdc
2adbac 2adbd4 2adbe4 2adbf4 2adc04 2adc14 2aa7cc 2aa824 2aacac 2aacb4
2aa1b8 2aa73c 2aa808 2abb60 2abc10 2abc28 2abee0 2ad0bc 2ad724
2ad87c 2ac01c 2aacbc 2aa0e0 2ac04c 2b5908 2aacc8 2b5718 2ac8d8
2ac958 2ac970 2acf48 2ad5a0 2ad5ac 2ad820 2ad8a4 2ad8e4 2ad974
2aac8c 2ad92c 2ad9bc 2aac9c 2aaca4 2aaca8 2ada04 2ada48 2adad4
3e9a8c 7b88c0 2c3fb0 4b62e0
4c6a30 48d820 487b70 49ff90 4a0160 38ab38 593090 42c214 42dee0 42e0b8
430038 4302a0 430ad8 3e359c 3e5594 2a04a0 2c4610 2d0a74 2ffa1c 304af8
3d0088 3e8654 448cc8 58cdf4 58ce94 58de1c 58e124 58f0dc 59a37c 5b382c
5b38cc 5b396c 5cb6ac 6603f8 660498 660538 2a3794 2a5f60 2ab2a4 2b6530
2b66d0 2b88e8 2b9d4c 2c4ce8
4c6a88 5930d0
42e76c 2ffaac 304b50
59a064 59a2b0 59a41c 59a4a4 59a52c 59a8f8 59c004 59c434 59c96c
59d5d0 59e0d8 5ea274 60a9b4 61187c 611960 6119c8 643364
2a5fc4 2b66b8 2b67a0 2b8960 2c4d40 2ca134
2ca0dc 2c9f94 2cc118 2d5db4 2d89f8 2e73d8 2f7564 3009a4 304554 315230
3152e8 324f88 320cc0 327498 33dea0 346434 34d488 3569dc 356ab0 35e3f0
3609c4 361a98 365874 36a7a8 371224 36f6c4 3715b4 371718 374058 374dbc
379bc4 377f10 37e90c 37e980
2d598c 2d59e8 2d5b84 2d5ce0 2d5a00 2d5c50 2d5e18 2d5e1c
2d59e4 2d5e84 2d5e88 2d5e9c 2d5eac 2d5eb4 2d5eb8 2d5ecc 2d5edc 2d5ee4
304594 315270 315328 325000 33df1c 34d6a0 356aa0 356b98 360a54 361b10
36a880 3713d4 371644 371800 379c1c 37e964 37ea64
4002b4 366128 368f50
2d3b90 2d3bc0 2d3b38 2d332c 2d3644 2d3b64 2d3b58 2d38bc 2d2d9c 2d30b4
2a9ea4 2a9e50 2aa2a0 2aa58c 2aa3f0 2a9f9c 2aa6d0 2aa638 2a9e04 2a9b7c
2a9dec 2a9c7c 2aa3b0 2aad84 2ab130 2aaccc 2ab0cc 2ab028 2aa024 2aa050
2aa150 2aa080 2aa0e8 2a9fd4 2aac94
2b2c4c 2b2c90 2b2ca8 2b2d70 2b2e90 2b2e48 2b3054 2b3084 2b3098 2b3510
2aa148 2aacc4 2b30f0 2b33f4 2b56cc 2b56d0 2aa1b0 2b5974 2b598c 2b5994
2b599c 2b59a0 2b59a8 2b5b8c 2b5b9c 2b5bc0 2b5d98 2b5ff4 2b59c4
2addb4 2ae0f4 2ad1a0 2ad7d8 2ad144 2ad52c
38bd20 38bd60 3b16f4 3c871c 3d1b28 3e7330 3e34dc 3eb17c 3ec73c 3ecca8
3edaec 3fa6cc 401dc4 40811c 40821c 42f9f8 42faa4 42fb5c 42fc08 42ffc0
436d58 43e794 43e860 43e95c 43e9ec 43f8f8 445afc 44682c 44944c 454778
457f70 489388 48a638 4aad00 4aa7dc 4b19f4 4b1b74 4bd5ec 4bd878 4bd9e4
4bdc0c 4bfb58
3b1704 3b1840 3d1b98 3e73c8 3eb1d4 3ec804 401ed4 4025ac 408194 408264
42fa88 42fb34 42fbec 42fc6c 436db0 43e84c 43e944 43e9d4 43ea64 43f958
4468bc 449528 489430 4aadec 4afb6c 4aff8c 4b1b14 4b1bd4 4bd700 4bd93c
4bda48 4bdc84 4bfc1c
28e800 2a04d0 327228 3712e0 42de6c 42df24 42df58 42df74 42dfe4 42e040
42ff5c 42ff88 430024 430080 430088 430090 430098 4300dc 4301b4 4301c8
455454 487994 48d5d0 49fdac 4a0050 607384
4c67a8 4c6940 4cac68 4cb03c 4cb0b4 4cb1a8 4cb2c4 4d78b0 4e5778 4e5970
4e7438 4e74cc 4e7614 4e76a8 4e773c 4e77d0 4e7864 4e78f8 4e798c 4e7a20
4e7ab4 4e7b48 4e7bdc 4e7c70 4e7d04 4e7d98 4e7e2c 4e7ec0 4e8098 4e812c
4e81c0 4e8254 4e82e8 4e837c 4e8410 4e84a4 4e8538 5895ac 58c564 58b82c
58c11c 4373b4 39556c 371d28 33e9a0 28f580
297d58 4875f4 49ff88 4c5458 4caccc 4cb0a0 4cb118 4cb20c 4cb324 4d5df0
4e5810 4e59e8 4e73cc 4e7424 4e7460 4e74b8 4e74f4 4e75c0 4e763c 4e7694
4e76d0 4e7728 4e7764 4e77bc 4e77f8 4e7850 4e788c 4e78e4 4e7920 4e7978
4e79b4 4e7a0c 4e7a48 4e7aa0 4e7adc 4e7b34 4e7b70 4e7bc8 4e7c04 4e7c5c
4e7c98 4e7cf0 4e7d2c 4e7d84 4e7dc0 4e7e18 4e7e54 4e7eac 4e802c 4e8084
4e80c0 4e8118 4e8154 4e81ac 4e81e8 4e8240 4e827c 4e82d4 4e8310 4e8368
4e83a4 4e83fc 4e8438 4e8490 4e84cc 4e8524
4cb3f0 4cb884 4d0034 4d08c8 4d59c0 4d5e60 4d6414 4e7114 52fe58 55347c
553be8 5546c4 55b60c 55bd90 55d838 56bc2c 57ef5c 57f73c 57f828 57fa8c
57fae8 580d1c 581780 5818e4 58199c 587cb4 587f88 5890fc 58b618 58f1bc
58fb40 5900a0 590678 591630 592828 593540 5935fc 593748 593888 599e2c
66a494 683830 68890c 69070c
56aba8
2b6000 2b60e0 2b624c 2b6274 2b62bc
3f6064 3fc174 3fc1a8 3f9628 3f9770 3f9864 3f99a0 3f9a8c 3f9908 3f9b94
3f9c18 3f88c0 3f85a4 3f7ee4 3f835c 3f80ec 3f7eec 3f7ef8 3fc0bc 3f8618
3f8890 3f84b4 3f84f0 3f852c 3f8534 3f8570 3f85d8 3f8f20 3fc0f8 3f8950
3f89bc 3f8a0c 3f8a54 3f8a9c 3fc110 3f8c94 3f8e18 3f8958 3f9384 3f91cc
3fc150 3f8144 3f815c 3f9c7c 3fa658 3fa678 3f8df8 3f5d34 3fc16c 3f5d4c
3f5d6c 3fa07c 3fa234 3fa298 3fa39c 3f823c 3fa0d8 3fa0cc 3fa4a0 3f8248
3f8110 3f813c 3fa5ec 3fbe60 3fbec4 3fc04c 3fc070 3f7d6c 3f7e04 3f7e0c
3f7e14 3f7e1c 3f7e24 3f7e2c 3f7e34 3f7edc
4ba368 4ba428 4ba440 4ba57c 4ba584 4ba58c 4ba594 4ba59c 4ba5a4 4ba9d4
4ba7d0 4ba7fc 4bac2c 4bd18c 4babfc 3fc0d0 4ba5ac 4ba5fc 3fc0d8 4bac0c
4bac1c 4ba904 4ba96c 4ba648 4ba668 4ba658 3f5cf4 4ba698 3fc130 4ba890
3f5d04 4ba678 4ba688 4bb050 4ba9dc 3fc15c 3f5d24 4baa60 4baae4 4bab34
3f81e4 3f8210 4bab64 4babb0 3f7efc 3f8274
4bd3e4 4bd410 4bd43c 4bd478 4bd49c 4bd4c0 4bd4c8 4bd4e0 4bd550 3f5d9c
4bd0fc 4b8874 4b89a8 4b8a64 4b8a9c 4b8aa4 4b8aac 4b8adc 4b8b18 4b8e68
4b8e78 4b8fa4 4b9080 4b905c 4b904c 4b9058 4bd100 3fc0c8
4b8b38 4b8b64 3fc0e8 3f5ce4 4b91d4 4b934c 3fc100 3fc108 4b8b9c 4b8b94
4b9344 3fc140 3f5d14 4bd10c 4b91f4 4b8ba4 4b8f80 3f5d44 4bd11c 4bd140
4b9748 4b9894 4b9998 4b9a88 4b9acc 4b9d14 4b9b1c 4b9af4 4b9dbc 4b9e00
4ba0ac 4ba184 4ba160 4ba150 4ba15c 4bd170
4da694
4afbb4 4afbcc 4afc10 4afc90 4afcb8 4afce8 4afdb0 4afddc 4afe20
83d5c0 83d4d8 83d584 83d5b0
4cb89c 4cb930 4cb934 4cb938 4cb950 4cb994 4cba18 4cba1c 4cba20
4cba24 4cba28 4cba2c 4cba30 4cba34 4cba38 4cba3c 4cba40
4cb4b8 4cb430 4cb4b4 4cb4b0 4cb598 4cb550 4cb510 4cba50 4cb50c 4cb508
4cb684 4cb628 4cb5d4 4cba48 4cba44 4cba4c 4cb39c 4cb3a0 4cb7dc 4cb7e0
4cb830 4cb834 4cad14 4cad0c 4cad10 4cad2c 4cad70 4cadd8 4caddc 4cade0
4cade4 4cade8 4cadec 4cadf0 4cadf4 4cadf8 4cadfc 4caf30
7b92f4
8ba46c 8ba534
4b477c 4b47e8 4b4aa4 4b4ae0 4b4b24 4b4c78 4b4cc4 4b4e0c 4b4e18
4b8d04
2c8e88 2c8eb4 2c8ecc 2c8ed8
438f7c 438f94 438fac 438fc0 43900c 439028
109afe0
1166268 1171f00 1171e84 117175c 1169c64 1172858 1170560
10d28b4 1166c4c 1169c6c 116d7fc 116d800 116f8e8 1170534 117087c 1170af4
1170c10 1170fe4 1171338 1171898 1171e88 1172854 11732ec 1173464 1173498 11736e4
10e0d00 10e0dbc 10e0ea4 10e0ea8
10e0bd4 10e0a98 10e1174 10e120c 10e12a0 10e2038
116f158 1172b94 1173d08 1173d44 1173d60 1173fec
10f9b90
1162890 1112a44 1127bcc 10e7090
10f9294
10ba284 135f4fc 1334060 1458b44 147b420 13fbecc
10e4de8 10e5adc 10e5644 10e5ac8 10f95d8 1124278 112815c
12a0274 12a22e0 12a534c 12a7444 12a98a8
360bc4 360be8 36105c 36106c 3612c8 3612e8 364480
365b34 2d69a8 4006b0 400788 400b3c 400840 400968 401080 40111c 401918 401564 40172c
2c456c
407464 53acb8 554490 55c110 5892a8 58a914
5901f4 59021c 590414 59046c 5904dc 59056c 5905fc 5932c4 5932f0 59324c 59325c 593344
2c1da0 2da494 2f2278 2fe350 300100 302440 31ed90 31eea4 33ab5c 359628
37d610 39f84c 3dae20 3dc330 3de118 4036f4 40e3cc 4120e0 418508 433a8c
43ba98 450054 4546b8 492fac 55df94 56a278 570b90 5711e0 57251c 5b7714
5d0ce0 5d6f28 5dbf34 5e08e0 5eaa50 600388 60858c 61a008 61a090 63ee98
643e84 650398 7aba78 7abac4 7ac8c8 7b33a0 7bf904 7bf9c0
40825c 4083cc 4083d0 4083f0
901f98 901f44 90300c 903068 903164 9031c4 903214 901ef0 903218 9020f8 903274 9032c4
901ca0 901fcc 901fd8 90231c 902364 9023a8 902fd8 902fe0 902fe8 902ff0 902ff8 903000
9294e4 92987c 929ac4 92a984 929f8c 92a97c 92a0b0 92a0c0 92a0d0 92a0e0
92a0f0 92a100 92a110 92a120 92a130 92a140 92a150 92a160 929b08 929d3c
929d6c 929ddc 929ec8 92a170 929e70 929ea8 929eb8 929f5c 929f6c 929f7c
929fa0 929fcc 929ffc 92a214 92a40c 92a560 92a690 9329b0
9c3ac8 9c3b74 9c3c1c 9c3cb0 9c3cb8
9cfaf0 9cfaf4 9cfaf8 9cfb38
9cd908 9cda94 9caaa4 9ca8f0 9cdaac 9ca9a0 9cdab0 9cab24 9caadc 9caf4c
9caf9c 9cb5e4 9cb5f0 9cb5f4 9cb5f8 9cb5fc 9cb5e8 9cdab4 9cdabc 9cb2bc
9cb5c4 9cb600 9cdac0 9cdac8 9cdacc 9cdad0 9cdad4 9cdadc 9cb044 9cb154
9cb5ec 9cb460 9cacd8 9ca574 9ca730
99a200 99a6f0 99a2b8 99a52c 99c9d0 99df5c 99c2c0 99a888 99bb60 9a9d10
9a9d20 9a9d48 99cf24 999f54 99a1d0 99d0fc 99c9a4 99c9c0 99d274 99db8c
947eac 947eb4 947ec4 947ecc 93af80 93b35c 93b38c 93b624 93b6a4 93b5a8
93b614 93f8ec 9408e8 93cf10 93d9ac 93b6c4 93befc 93c500 93cbd4 93c584
93def0 93e0d0 93e38c 93e51c 93e6d8 93e79c 93e854 93e85c 93e8a0 93e8a8
93e340 93e348 9404f0 9405b8 9408f8 940918 93ecb8 93ed04 93ed40 93ed48
93ed8c 93ed84 93edc8 93edd0 93ee0c 93eecc 93ef08 93ef10 93ef18 93ef20
93ef28 93f80c 93f8dc 93f8e4 93fb9c 93fbb0 93fc80 93fc94 93fdf8 93ff84
940064 9401fc 9403b4 9403d8 93b4cc 93b524 93b564 93b58c 93ee14 93ee50
940930 93ecf4 93ecfc 940710 9407c8 940834 940888 93e8ec 93ec80 940920
940928 9404c0 9413bc 940660 94066c 940674 940650 940658 94116c 941318
941324 9414dc 941b38 941850 9408f0 93ee58 93ee60 93ee68 93ee70 93ee78
93eec4 940940 9409b0 940a40 940ae8 9408d0 9408d8 9408e0 940938 940688
9406b0 9406cc 9406f4 940b78 940b80 941108 941110 941118 93e7f0 93e844
941120 9413b8 93fca0
4a0648 4a067c 4a06b8 493b80 4938a0 493bd4 493c0c
"""


def il2cpp_binding_callbacks(library, initialize, register):
    """Find Unity's generated binding registrars and both registered code pointers."""
    from capstone import CS_ARCH_ARM64, Cs
    from elftools.elf.elffile import ELFFile

    bias = 0x10000
    with library.open('rb') as stream:
        text = ELFFile(stream).get_section_by_name('.text')
        data = text.data()
        base = text['sh_addr'] + bias
    decoder = Cs(CS_ARCH_ARM64, 0)
    starts = set()
    for offset in range(4, len(data) - 40, 4):
        op, = struct.unpack_from('<I', data, offset)
        if op >> 26 != 37 or base + offset + ((op & 0x3ffffff) - ((op & 0x2000000) << 1)) * 4 != initialize:
            continue
        address = base + offset - 4
        ins = list(decoder.disasm(data[offset - 4:offset + 36], address))
        if ([i.mnemonic for i in ins] != ['str', 'bl', 'adrp', 'adrp', 'adrp', 'add', 'add', 'add', 'ldr', 'b']
                or int(ins[-1].op_str.removeprefix('#'), 0) != register):
            continue
        targets = [int(ins[i].op_str.split('#')[-1], 0) + int(ins[i + 3].op_str.split('#')[-1], 0)
                   for i in (3, 4)]
        if all(base <= target < base + len(data) and target % 4 == 0 for target in targets):
            starts.update((address, *targets))
    return sorted(starts)


def dex_classes(data):
    u32 = lambda offset: struct.unpack_from('<I', data, offset)[0]
    strings, types, classes = u32(60), u32(68), u32(100)
    for i in range(u32(96)):
        descriptor_index = u32(types + 4 * u32(classes + 32 * i))
        start = u32(strings + 4 * descriptor_index)
        while data[start] & 128:
            start += 1
        value = data[start + 1:data.index(0, start + 1)]
        if value.startswith(b'L') and value.endswith(b';'):
            yield value[1:-1].decode('utf-8')


def materialize(path, data):
    if not path.exists() or path.read_bytes() != data:
        path.write_bytes(data)


def player_symbol_roots(library, symbols):
    import re
    from elftools.elf.elffile import ELFFile

    def build_id(elf):
        notes = elf.get_section_by_name('.note.gnu.build-id')
        return next((note['n_desc'] for note in notes.iter_notes()
                     if note['n_type'] == 'NT_GNU_BUILD_ID'), None) if notes else None

    with library.open('rb') as image, symbols.open('rb') as debug:
        image_id = build_id(ELFFile(image))
        elf = ELFFile(debug)
        if not image_id or image_id != build_id(elf):
            raise ValueError(f'{symbols}: build ID does not match {library}')
        pattern = re.compile(r'StaticInitialize|StaticDestroy|^RegisterModule_|^_Z\d+Register_UnityEngine_')
        return {hex(0x10000 + sym['st_value'])
                for sym in elf.get_section_by_name('.symtab').iter_symbols()
                if sym['st_info']['type'] == 'STT_FUNC' and isinstance(sym['st_shndx'], int)
                and pattern.search(sym.name)}


def demo_profile(args, parser, builds, out, same_unity, same_managed):
    from rebase_arm64_roots import rebase_roots
    registrars = Path(__file__).with_name('arm64_demo_registrars.txt').read_text(encoding='utf-8').split()
    native = {int(x, 16) for x in UNITY_CALLBACKS.split() if int(x, 16) < 0xcf8000}
    anchors = {0x448d68, 0x448c5c, 0x8ba46c, 0x8ba534}
    native.update(int(x, 16) for x in registrars)
    native.update(anchors)
    mapped = ({address: address for address in native} if same_unity else
              rebase_roots(builds / 'arm64/libunity.so', out / 'libunity.so', native))
    if not anchors <= mapped.keys():
        parser.error(f'could not match required Unity profile anchors: {sorted(map(hex, anchors - mapped.keys()))}')
    print(f'Unity native roots: matched {len(mapped)}/{len(native)}', flush=True)
    callbacks = [*map(hex, mapped.values()),
                 *map(hex, il2cpp_binding_callbacks(out / 'libunity.so', mapped[0x448d68], mapped[0x448c5c])),
                 *args.indirect_address]
    if args.unity_symbols:
        try:
            callback_roots = player_symbol_roots(out / 'libunity.so', args.unity_symbols)
        except ValueError as exc:
            parser.error(str(exc))
        print(f'Unity symbol-backed registration roots: {len(callback_roots)}', flush=True)
        callbacks.extend(sorted(callback_roots))
    if same_managed:
        callbacks.extend(f'0x{x}' for x in UNITY_CALLBACKS.split() if int(x, 16) >= 0xcf8000)
        callbacks.extend(Path(__file__).with_name('arm64_demo_managed_roots.txt').read_text(encoding='utf-8').split())
    callbacks = list(dict.fromkeys(callbacks))
    return callbacks, {'info': hex(mapped[0x8ba46c]), 'mix': hex(mapped[0x8ba534])}


def main():
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('clang', type=Path, nargs='?')
    parser.add_argument('--jobs', type=int, default=5,
                        help='parallel compiler workers (default: 5; capped at 2 for -O3)')
    parser.add_argument('--opt-level', choices=('1', '2', '3', 's', 'z'), default='1',
                        help='LLVM optimization level; s and z prioritize output size')
    parser.add_argument('--apk', type=Path, help='ARM64 APK to transpile')
    parser.add_argument('--output-dir', type=Path, help='separate output directory for this APK')
    parser.add_argument('--unity-symbols', type=Path, help='matching libunity.sym.so for generated registrations')
    parser.add_argument('--apk-only', action='store_true', help='discover roots without Demo files or external symbols')
    parser.add_argument('--aapt', type=Path, help='Android aapt executable for reading APK identity in APK-only mode')
    parser.add_argument('--compatibility-only', action='store_true', help='write the APK inventory without translating')
    parser.add_argument('--android-clang', type=Path, default=Path(
        r'F:\Program Files\Unity\Hub\Editor\2022.3.62f3\Editor\Data\PlaybackEngines\AndroidPlayer'
        r'\NDK\toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe'))
    parser.add_argument('--shared-memory', action='store_true')
    parser.add_argument('--relocated-callbacks', action='append', default=[], metavar='DSO',
                        help='include all relocatable code pointers discovered in the named library')
    parser.add_argument('--indirect-address', action='append', default=[])
    parser.add_argument('--unjam-native-lz4', action='store_true', help='enable the fingerprinted Unjam LZ4 experiment')
    parser.add_argument('--sahur-native-skinning', action='store_true', help='enable the fingerprinted Sahur skinning kernel')
    parser.add_argument('--fault-pc-only', action='store_true', help='omit redundant diagnostic guest-PC writes')
    parser.add_argument('--compact-stack', action='store_true', help='omit duplicated fast stack accesses')
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    jobs = min(args.jobs, 2) if args.opt_level == '3' else args.jobs
    if jobs != args.jobs and not args.compatibility_only:
        print(f'-O3: limiting compiler workers from {args.jobs} to {jobs}', flush=True)
    if not args.clang and not args.compatibility_only:
        parser.error('clang is required to translate')
    if args.apk_only and not args.compatibility_only and (not args.apk or not args.aapt or args.unity_symbols or args.indirect_address):
        parser.error('--apk-only requires --apk and --aapt and excludes external symbols and explicit addresses')
    project = Path(__file__).resolve().parents[2]
    builds = project / 'build'
    baseline = builds / 'UnityWasmDemo-arm64.apk'
    apk_path = args.apk or baseline
    out = args.output_dir or builds / ('arm64' if not args.apk else f'arm64-{apk_path.stem}')
    out.mkdir(parents=True, exist_ok=True)
    with ZipFile(apk_path) as apk:
        from apk_compatibility import report
        path = out / 'apk-compatibility.json'
        materialize(path, (json.dumps(report(apk), indent=2) + '\n').encode())
        print(f'APK compatibility report: {path}', flush=True)
        if args.compatibility_only:
            return
        same_unity = same_managed = False
        if not args.apk_only:
            with ZipFile(baseline) as reference:
                same_unity = apk.read('lib/arm64-v8a/libunity.so') == reference.read('lib/arm64-v8a/libunity.so')
                same_managed = same_unity and apk.read('lib/arm64-v8a/libil2cpp.so') == reference.read('lib/arm64-v8a/libil2cpp.so')
        for name in ('libunity.so', 'libil2cpp.so'):
            materialize(out / name, apk.read(f'lib/arm64-v8a/{name}'))
        materialize(out / 'boot.config', apk.read('assets/bin/Data/boot.config'))
        classes = {cls for name in apk.namelist() if name.startswith('classes') and name.endswith('.dex')
                   for cls in dex_classes(apk.read(name))}
        materialize(out / 'classes.json', json.dumps(sorted(classes)).encode())
    lifter = project / 'recomp/arm64/lift_aarch64.py'
    callbacks = []
    fm = None
    identity = None
    if args.apk_only:
        import re
        badging = subprocess.check_output([args.aapt, 'dump', 'badging', apk_path], encoding='utf-8')
        match = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']*)'", badging, re.MULTILINE)
        if not match:
            parser.error(f'{apk_path}: could not read APK package identity')
        name, code, version = match.groups()
        sdk = (re.search(r"^targetSdkVersion:'(\d+)'", badging, re.MULTILINE) or
               re.search(r"^sdkVersion:'(\d+)'", badging, re.MULTILINE))
        identity = {'packageName': name, 'versionCode': int(code), 'versionName': version,
                    'targetSdkVersion': int(sdk.group(1)) if sdk else 1}
        args.relocated_callbacks = list(dict.fromkeys([*args.relocated_callbacks, 'libunity.so', 'libil2cpp.so']))
    else:
        callbacks, fm = demo_profile(args, parser, builds, out, same_unity, same_managed)
    opts = [arg for library in args.relocated_callbacks for arg in ('--relocated-callbacks', library)]
    zlib_entries = ('inflateInit2_', 'inflate', 'inflateEnd')
    for symbol in (*zlib_entries, 'zcalloc', 'zcfree', 'inflateReset', 'inflateReset2',
                   'inflateResetKeep', 'crc32', 'crc32_z', 'adler32', 'adler32_z',
                   'get_crc_table', 'cpu_check_features', 'inflate_table', 'inflate_fast'):
        opts += ['--indirect', 'libz.so!' + symbol]
    from elftools.elf.elffile import ELFFile
    with (out / 'libil2cpp.so').open('rb') as stream:
        symbols = list(ELFFile(stream).get_section_by_name('.dynsym').iter_symbols())
        defined = {sym.name for sym in symbols if isinstance(sym['st_shndx'], int)}
        for symbol in symbols:
            if ((symbol.name.startswith('il2cpp_') or symbol.name == 'JNI_OnLoad')
                    and symbol['st_info']['type'] == 'STT_FUNC'
                    and isinstance(symbol['st_shndx'], int)):
                opts += ['--dynamic-export', 'libil2cpp.so!' + symbol.name]
        for name in ('_Znwm', '_ZdlPv', '__cxa_guard_acquire', '__cxa_guard_release', '__cxa_guard_abort'):
            if name in defined:
                opts += ['--indirect', 'libil2cpp.so!' + name]
    artifact = 'libunity-player-threaded.wasm' if args.shared_memory else 'libunity-player-split.wasm'
    if args.shared_memory:
        opts.append('--shared-memory')
    with TemporaryDirectory(dir=out) as temp:
        addresses = Path(temp) / 'callbacks.txt'
        zlib = Path(temp) / 'libz.so'
        archive = args.android_clang.parent.parent / 'sysroot/usr/lib/aarch64-linux-android/libz.a'
        subprocess.run([args.android_clang, '--target=aarch64-linux-android22', '-nostdlib', '-shared',
                        '-Wl,--pack-dyn-relocs=none,-soname,libz.so',
                        *(f'-Wl,-u,{symbol}' for symbol in zlib_entries), archive, '-o', zlib], check=True)
        addresses.write_text('\n'.join(callbacks), encoding='utf-8')
        if args.unjam_native_lz4:
            opts.append('--unjam-native-lz4')
        if args.sahur_native_skinning:
            opts.append('--sahur-native-skinning')
        if args.fault_pc_only:
            opts.append('--fault-pc-only')
        if args.compact_stack:
            opts.append('--compact-stack')
        subprocess.run([sys.executable, lifter, out / 'libunity.so', 'JNI_OnLoad', out / artifact,
                        '--library', out / 'libil2cpp.so', '--library', zlib,
                        '--clang', args.clang, '--jobs', str(jobs),
                        '--opt-level', args.opt_level, '--split', '--host-dispatch', '--constructors',
                        '--indirect-list', addresses, *opts], check=True)
    metadata = (out / artifact).with_suffix('.imports.json')
    imports = json.loads(metadata.read_text(encoding='utf-8'))
    if fm:
        imports['$fmod'] = fm
    if identity:
        imports['$apk'] = identity
    materialize(metadata, json.dumps(imports).encode())


if __name__ == '__main__':
    main()
