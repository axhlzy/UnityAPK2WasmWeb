# UnityAPK2WasmWeb

将 Unity Android APK 的 ARM 原生代码静态重编译为 WebAssembly，并用 JavaScript 兼容层桥接 JNI、文件、线程、图形和音频。输入是成品 APK，不需要还原 Unity 工程；这不是 APK 解包后直接运行，也不是 Unity 官方 WebGL 导出。

## ARM64：从 APK 构建到浏览器

以下命令在本仓库根目录执行。完整打包流程使用同级 `UnityWasmDemo/AndwasmBuild/` 的辅助脚本；**APK-only 模式不读取 Unity Demo 的 APK 或符号文件**。准备 Python 3.10+、Wasm Clang/wasm-ld、Android NDK Clang 和 Android SDK Build Tools 的 `aapt`。先用 `python -m pip install capstone pyelftools brotli` 安装 Python 依赖。

1. 将有权使用的 ARM64 APK 放到 `../apk-web-projects/01_example.game/original/app.apk`。该目录只放一个 APK。APK 需包含 `lib/arm64-v8a/libunity.so`、`libil2cpp.so` 和 `assets/bin/Data/boot.config`。
2. 将示例中的编译器路径替换为本机实际路径，再构建并压缩：

```bash
python ../UnityWasmDemo/AndwasmBuild/build_arm64_player.py "D:/toolchain/wasm/clang.exe" --android-clang "D:/toolchain/android/clang.exe" --aapt "D:/Android/build-tools/35.0.0/aapt.exe" --apk-only --shared-memory --apk ../apk-web-projects/01_example.game/original/app.apk --output-dir ../apk-web-projects/01_example.game/arm64
python ../UnityWasmDemo/AndwasmBuild/compress_arm64_build.py ../apk-web-projects/01_example.game/arm64
python ../UnityWasmDemo/AndwasmBuild/package_arm64_releases.py --portrait 01_example.game
```

横屏游戏将 `--portrait` 换为 `--landscape`。只想检查输入包时，可给构建脚本传 `--apk <APK路径> --output-dir <输出目录> --compatibility-only`，查看生成的 `apk-compatibility.json`。

3. 进入生成的 `release/`，运行 `python serve.py`，用浏览器打开终端打印的地址。不要用 `file://` 直接打开 HTML：共享内存运行时需要服务器提供跨源隔离响应头。发布目录包含 Wasm、运行时和从 APK 提取的游戏数据，不需要原 APK。

## 其他入口与限制

- `recomp/arm64/lift_aarch64.py` 是底层 ELF 转译入口。它生成 Wasm、内存镜像和导入表，不负责打包游戏网页。
- `recomp/arm/port_unity.py` 是 ARMv7 Unity 路线，需要单个 APK、匹配的 `libmain`、`libunity`、`libil2cpp` 符号文件，以及 Make 和 Emscripten。用 `--help` 查看参数。
- `tools/apk_to_web.py`、`tools/pack_dist.py` 属于历史 x86 `libg` 流程，不是 Unity ARM64 入口。
- Web 发布包不等于微信或抖音小游戏包。平台加载、线程和 SDK 需要分别适配。验收以目标环境进入可交互场景为准，不能只看 Unity 首帧。
- APK-only 支持不保证每款游戏都可运行。额外原生库、Android 专用 SDK、图形格式和运行时生成的间接调用目标都可能需要适配。

## 参考项目

| 项目 | 与本项目的关系 |
| --- | --- |
| [ANDWASM](https://github.com/ytsodacan/ANDWASM) | 本仓库的上游与代码基础。原项目将 Android 游戏的原生代码重编译为 Wasm；本项目在此基础上继续实现 Unity Player 和 ARM64 适配。 |
| [androidrecomp](https://github.com/sp00nznet/androidrecomp) | 技术参考：Android ARM64 ELF 重定位、静态重编译与运行时兼容层。其目标是桌面原生应用，不是本项目的 Wasm 构建依赖。 |
