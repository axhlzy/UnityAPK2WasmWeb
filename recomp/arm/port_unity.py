#!/usr/bin/env python3
"""Build a Unity ARMv7 APK against ANDWASM's Unity player host."""
import argparse
from pathlib import Path
import sys

from port_apk import ROOT, run, unpack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--symbols", nargs=3, required=True, metavar=("MAIN", "UNITY", "IL2CPP"), type=Path)
    parser.add_argument("--make", default="make")
    parser.add_argument("--make-var", action="append", default=[])
    parser.add_argument("--jobs", type=int, default=6)
    args = parser.parse_args()
    out = args.output.resolve()
    apk, assets, _, _ = unpack(args.apk.resolve(), out / "unpacked")
    if not args.apk.suffix.lower() == ".apk":
        parser.error("provide a single APK containing the three ARMv7 libraries")
    arm = Path(__file__).resolve().parent
    libs = out / "unpacked/base/lib/armeabi-v7a"
    main_lib, unity_lib, il2cpp_lib = (libs / f"lib{name}.so" for name in ("main", "unity", "il2cpp"))
    if not all(p.is_file() for p in (main_lib, unity_lib, il2cpp_lib)):
        parser.error("APK must contain ARMv7 libmain.so, libunity.so and libil2cpp.so")
    main_sym, unity_sym, il2cpp_sym = (p.resolve() for p in args.symbols)
    run([sys.executable, str(arm / "build_arm.py"), str(main_lib), str(out), "--name", "unity-player",
         "--symbols", str(main_sym), "--library", str(unity_lib), str(unity_sym),
         "--library", str(il2cpp_lib), str(il2cpp_sym)], cwd=ROOT)
    run([args.make, "-f", "recomp/arm/Makefile", f"-j{args.jobs}", "UNITY=1", "NAME=unity-player",
         f"OUT={out.as_posix()}", f"ASSETS={Path(assets).as_posix()}", f"APK={Path(apk).as_posix()}",
         f'PYTHON="{Path(sys.executable).as_posix()}"', *args.make_var], cwd=ROOT)
    print(out / "web/index.html")


if __name__ == "__main__":
    main()
