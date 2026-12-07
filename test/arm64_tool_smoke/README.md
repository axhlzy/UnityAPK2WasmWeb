# ARM64 tool smoke test

This directory is reserved for no-compile checks of the repository-local ARM64 build tools.

The smoke check runs the tool entry points with `--help` and runs the APK compatibility-only path against a minimal fixture APK. It does not translate native code or produce a WebAssembly build.
