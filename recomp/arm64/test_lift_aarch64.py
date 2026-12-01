#!/usr/bin/env python3
"""Assemble an Android DSO, translate it, and assert its Wasm behavior in Node."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from elftools.elf.elffile import ELFFile

ASM = '''
.text
.global thread_case
.type thread_case,%function
thread_case:
    str x0, [sp, #-16]!
    mrs x9, tpidr_el0
    ldr x9, [x9, #40]
    ldr x0, [sp], #16
    add x0, x0, x9
    ret
.global increment_case
.type increment_case,%function
increment_case:
    mov w3, #20000
1:  ldaxr w1, [x0]
    add w1, w1, #1
    stlxr w2, w1, [x0]
    cbnz w2, 1b
    add x6, x0, #16
2:  ldaxp x4, x5, [x6]
    add x4, x4, #1
    add x5, x5, #3
    stlxp w2, x4, x5, [x6]
    cbnz w2, 2b
    subs w3, w3, #1
    b.ne 1b
    ldar w0, [x0]
    ret
.weak fixture_missing_weak
.globl run_case
.type run_case,%function
run_case:
    stp x29, x30, [sp, #-16]!
    str x0, [sp, #-16]!
    bl jump_case
    cmp w0, #91
    ldr x0, [sp], #16
    b.ne broken
    mov x29, sp
    sub sp, sp, #16
    adrp x10, fp_value
    ldr d0, [x10, :lo12:fp_value]
    fsub d1, d0, d0
    str q1, [sp]
    ldp x9, x10, [sp], #16
    orr x9, x9, x10
    cbnz x9, broken
    movi v0.4h, #0x3c, lsl #8
    fcvtl v1.4s, v0.4h
    frecpe v2.4s, v1.4s
    umov w9, v2.s[3]
    movz w10, #0x8000
    movk w10, #0x3f7f, lsl #16
    cmp w9, w10
    b.ne broken
    frecps v3.4s, v1.4s, v2.4s
    umov w9, v3.s[0]
    movz w10, #0x3f80, lsl #16
    add w10, w10, #4, lsl #12
    cmp w9, w10
    b.ne broken
    stp x0, xzr, [sp, #-16]!
    adrp x11, code_callback
    mov w0, #9
    add x11, x11, :lo12:code_callback
    blr x11
    cmp w0, #30
    ldr x0, [sp], #16
    b.ne broken
    stp x0, xzr, [sp, #-16]!
    adrp x11, no_unwind_callback
    add x11, x11, :lo12:no_unwind_callback
    fmov d4, x0
    mov v4.d[1], x11
    mov x11, xzr
    str q4, [sp]
    ldr x12, [sp, #8]
    mov w0, #5
    blr x12
    cmp w0, #42
    ldr x0, [sp], #16
    b.ne broken
    cmp wzr, wzr
    mov w9, #-1
    adcs w10, w9, wzr
    b.cc broken
    cbnz w10, broken
    sbcs w10, wzr, w9
    b.cs broken
    cmp w10, #1
    b.ne broken
    movi v4.4h, #2
    movi v5.4h, #3
    neg v4.4h, v4.4h
    smull v6.4s, v4.4h, v5.4h
    sqxtun v7.4h, v6.4s
    umov w9, v7.h[3]
    cbnz w9, broken
    abs v6.4s, v6.4s
    umov w9, v6.s[3]
    cmp w9, #6
    b.ne broken
    adrp x9, :got:fixture_missing_weak
    ldr x9, [x9, :got_lo12:fixture_missing_weak]
    cbnz x9, broken
    bl external_add
    tbnz w0, #31, direct
    adrp x9, fixture_object
    ldr x9, [x9, :lo12:fixture_object]
    ldr x9, [x9]
    blr x9
    b done
direct:
    bl compute
done:
    ldp x29, x30, [sp], #16
    ret
broken:
    ldp x29, x30, [sp], #16
    mov x0, #-1
    ret
.size run_case, .-run_case
.type code_callback,%function
code_callback:
    .cfi_startproc
    add w0, w0, #21
    ret
    .cfi_endproc
.size code_callback, .-code_callback
no_unwind_callback:
    add w0, w0, #37
    ret
.type jump_case,%function
jump_case:
    stp x19, x30, [sp, #-16]!
    mov x19, #90
    adrp x0, jump_storage
    add x0, x0, :lo12:jump_storage
    bl setjmp
    cbnz w0, resumed
    bl jump_inner
    brk #0
resumed:
    add x0, x19, x0
    ldp x19, x30, [sp], #16
    ret
.size jump_case, .-jump_case
.type jump_inner,%function
jump_inner:
    sub sp, sp, #32
    mov x19, #1
    adrp x0, jump_storage
    add x0, x0, :lo12:jump_storage
    mov w1, #0
    bl longjmp
    brk #0
.size jump_inner, .-jump_inner
.type dispatch_case,%function
dispatch_case:
    adrp x9, function
    ldr x9, [x9, :lo12:function]
    br x9
.size dispatch_case, .-dispatch_case
.type compute,%function
compute:
    adrp x9, pointer
    mov w10, #1
    add x9, x9, :lo12:counter
    ldr x9, [x9, w10, uxtw #3]
    mrs x11, tpidr_el0
    ldr x11, [x11, #40]
    cbz x11, fail_exclusive
    ldaxr x10, [x9]
    cmp w0, #0
    b.lt negative
    add x0, x10, x0
    clrex
    stxr w11, xzr, [x9]
    cbz w11, fail_exclusive
    ldxr x10, [x9]
    stlxr w11, x0, [x9]
    cbnz w11, fail_exclusive
    ret
fail_exclusive:
    mov x0, #-1
    ret
negative:
    clrex
    mov x0, x10
    ret
.size compute, .-compute
.data
.p2align 3
    .section .init_array,"aw",%init_array
    .quad init_counter
    .text
    .type init_counter,%function
init_counter:
    adrp x9, counter
    add x9, x9, :lo12:counter
    ldr x10, [x9]
    add x10, x10, #4
    str x10, [x9]
    ret
    .data
    .p2align 3
counter: .quad 0x100000000
pointer: .quad counter
function: .quad compute
    .section .data.rel.ro,"aw",%progbits
    .p2align 3
fixture_vtable:
    .quad 0, 0   // Itanium ABI offset-to-top, RTTI (disabled).
    .quad dispatch_case
fixture_object:
    .quad fixture_vtable + 16
    .data
fp_value: .double 2.5
.p2align 3
jump_storage: .skip 256
'''

JS = '''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {exports: e} = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])));
new Uint8Array(e.memory.buffer).set(fs.readFileSync(process.argv[2]), e.image_address());
const run = x => e.run(x, 0n, 0n, 0n, 0n, 0n, 0n, 0n);
assert.equal(run(7n), 0x10000000dn);
assert.equal(run(0xfffffffcn), 0x10000000dn);
assert.equal(run(0x200000003n), 0x300000012n);
console.log('AArch64 ELF → Wasm: stripped vtables, cross-DSO PLT, constructors, nonlocal jumps, and 64-bit execution passed');
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("android_clang", type=Path)
    p.add_argument("wasm_clang", type=Path)
    p.add_argument("node", type=Path)
    p.add_argument("--unity-apk", type=Path, help="also verify the APK's actual ARM64 libmain JNI registration")
    args = p.parse_args()
    lift = Path(__file__).with_name("lift_aarch64.py")
    with tempfile.TemporaryDirectory() as d:
        asm, lib, wasm = (Path(d) / name for name in ("fixture.s", "fixture.so", "fixture.wasm"))
        dep_asm = Path(d) / "dep.s"
        dep = Path(d) / "dep.so"
        dep_asm.write_text(".text\n.global external_add\n.type external_add,%function\n"
                           "external_add:\nadd x0, x0, #2\nret\n", encoding="utf-8")
        cc = [args.android_clang, "--target=aarch64-linux-android24", "-fuse-ld=lld", "-nostdlib",
              "-shared", "-Wl,--pack-dyn-relocs=none"]
        subprocess.run([*cc, "-Wl,-soname,dep.so", dep_asm, "-o", dep], check=True)
        asm.write_text(ASM, encoding="utf-8")
        subprocess.run([*cc, asm, dep, "-o", lib], check=True)
        stripped = Path(d) / "stripped.so"
        subprocess.run([*cc, "-Wl,--strip-all", asm, dep, "-o", stripped], check=True)
        subprocess.run([sys.executable, lift, stripped, "run_case", wasm, "--clang", args.wasm_clang,
                        "--jobs", "2", "--constructors", "--relocated-callbacks", stripped.name,
                        "--library", dep], check=True)
        subprocess.run([args.node, "-e", JS, wasm, wasm.with_suffix(".img")], check=True)
        subprocess.run([sys.executable, lift, lib, "thread_case", wasm, "--clang", args.wasm_clang,
                        "--host-dispatch", "--shared-memory", "--indirect", "increment_case",
                        "--jobs", "2", "--library", dep], check=True)
        with lib.open("rb") as stream:
            symtab = ELFFile(stream).get_section_by_name(".symtab")
            entry, increment = (0x10000 + symtab.get_symbol_by_name(name)[0]["st_value"]
                                for name in ("thread_case", "increment_case"))
        subprocess.run([args.node, "-e", """
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {Worker} = require('node:worker_threads');
const module_ = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const memory = new WebAssembly.Memory({initial: 2048, maximum: 65536, shared: true});
function instantiate(module_, memory) {
  return new WebAssembly.Instance(module_, {
    env: {memory},
    arm64: {call(target, resumePc, ...regs) {
      assert.equal(target, 0x7ffb000000000000n);
      assert.ok(resumePc >= 0x10000n && resumePc % 4n === 0n);
      assert.ok(regs.at(-1) > 0, 'checkpoint receives the live CPU context');
      return 0n;
    }, fault() { throw new Error('unexpected guest fault'); }},
  }).exports;
}
const e = instantiate(module_, memory);
new Uint8Array(memory.buffer).set(fs.readFileSync(process.argv[2]), e.image_address());
const origin = e.heap_origin() >>> 0;
const entry = BigInt(process.argv[3]);
const mainStack = e.__stack_pointer.value;
function run(e, memory, entry, t, guard) {
  const view = new DataView(memory.buffer);
  view.setBigUint64((e.heap_origin() >>> 0) + t + 48, guard, true);
  const top = 0x100000000n + BigInt(t);
  return e.invoke_thread(entry, 2n, top - 4096n, top, top + 8n);
}
assert.equal(run(e, memory, entry, 0x10000, 11n), 13n);
const increment = BigInt(process.argv[4]);
const counter = 0x100000000n + 0x40000n;
const sync = new Int32Array(memory.buffer, origin + 0x40000, 2);
const worker = new Worker(`
  const {parentPort, workerData: {module_, memory, entry, increment, counter}} = require('node:worker_threads');
  const assert = require('node:assert/strict');
  const instantiate = ${instantiate};
  const run = ${run};
  const e = instantiate(module_, memory);
  e.__stack_pointer.value = (e.heap_origin() >>> 0) + 0x80000;
  const sync = new Int32Array(memory.buffer, (e.heap_origin() >>> 0) + 0x40000, 2);
  const top = 0x100020000n;
  Atomics.store(sync, 1, 1);
  Atomics.notify(sync, 1);
  e.invoke_thread(increment, counter, top - 4096n, top, top + 8n);
  parentPort.postMessage(run(e, memory, entry, 0x20000, 20n));
`, {eval: true, workerData: {module_, memory, entry, increment, counter}});
assert.notEqual(Atomics.wait(sync, 1, 0, 3000), 'timed-out');
const top = 0x100010000n;
e.invoke_thread(increment, counter, top - 4096n, top, top + 8n);
worker.once('message', result => {
  assert.equal(result, 22n);
  assert.equal(Atomics.load(sync, 0), 40000);
  assert.equal(e.__stack_pointer.value, mainStack);
  const view = new DataView(memory.buffer);
  assert.equal(view.getBigUint64(origin + 0x40010, true), 40000n);
  assert.equal(view.getBigUint64(origin + 0x40018, true), 120000n);
  assert.equal(view.getBigUint64(origin + 0x20000 + 48, true), 20n);
  assert.equal(view.getBigUint64(origin + 0x10000 + 48, true), 11n);
  console.log('AArch64 Worker shares memory and atomic updates with independent stacks and TLS');
});
""", wasm, wasm.with_suffix(".img"), hex(entry), hex(increment)], check=True)
        if args.unity_apk:
            libmain = Path(d) / "libmain.so"
            with ZipFile(args.unity_apk) as apk:
                libmain.write_bytes(apk.read("lib/arm64-v8a/libmain.so"))
            subprocess.run([sys.executable, lift, libmain, "JNI_OnLoad", wasm,
                            "--clang", args.wasm_clang, "--host-dispatch"], check=True)
            subprocess.run([args.node, "--input-type=module", "-e", """
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
const [host, wasm, image] = process.argv.slice(1);
const {loadJni} = await import(pathToFileURL(host));
const name = 'com/unity3d/player/NativeLoader';
const bytes = Uint8Array.from(fs.readFileSync(image));
const jni = await loadJni(fs.readFileSync(wasm), bytes.buffer, [name]);
assert.equal(jni.onLoad(), 0x10006);
assert.deepEqual([...jni.methods.get(name).keys()].sort(), ['load(Ljava/lang/String;)Z', 'unload()Z']);
console.log('APK libmain.so JNI_OnLoad registered NativeLoader methods');
""", lift.with_name("jni_host.mjs").resolve(), wasm, wasm.with_suffix(".img")], check=True)


if __name__ == "__main__":
    main()
