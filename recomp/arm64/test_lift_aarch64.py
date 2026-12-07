#!/usr/bin/env python3
"""Assemble an Android DSO, translate it, and assert its Wasm behavior in Node."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from elftools.elf.elffile import ELFFile

ASM = r'''
.text
.arch armv8.5-a+crypto+lse+memtag
.macro check_w_lane lane, expected
    umov w9, \lane
    mov w11, #\expected
    cmp w9, w11
    b.ne broken
.endm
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
    add x7, x0, #8
    mov w8, #1
    ldaddal w8, w9, [x7]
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
    str x0, [sp, #-16]!
    adrp x11, :got:fixture_got_callback
    ldr x11, [x11, :got_lo12:fixture_got_callback]
    mov w0, #9
    blr x11
    cmp w0, #40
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
    sub sp, sp, #32
    mov w9, #0x1234
    mov w10, #0x5678
    stp w9, w10, [sp]
    stp w10, w9, [sp, #8]
    movi v4.16b, #0x55
    movi v5.16b, #0x55
    movi v6.16b, #0x55
    movi v7.16b, #0x55
    mov x8, sp
    mov x11, #24
    ld4 {v4.s, v5.s, v6.s, v7.s}[2], [x8], x11
    sub x8, x8, #24
    ld4 {v24.s, v25.s, v26.s, v27.s}[0], [x8], #16
    ld3r {v0.8b, v1.8b, v2.8b}, [sp]
    check_w_lane v0.b[7], 0x34
    check_w_lane v1.b[6], 0x12
    check_w_lane v2.b[5], 0
    st4 {v4.s, v5.s, v6.s, v7.s}[2], [x8], #16
    mov x12, sp
    sub x8, x8, x12
    ldp x12, x13, [sp]
    ldp x14, x15, [sp, #16]
    add sp, sp, #32
    cmp x8, #32
    b.ne broken
    cmp x12, x14
    b.ne broken
    cmp x13, x15
    b.ne broken
    umov w8, v7.s[3]
    movz w11, #0x5555
    movk w11, #0x5555, lsl #16
    cmp w8, w11
    b.ne broken
    umov w8, v26.s[0]
    cmp w8, w10
    b.ne broken
    movi v0.16b, #0
    aese v0.16b, v0.16b
    umov w9, v0.b[15]
    cmp w9, #0x63
    b.ne broken
    movi v1.16b, #0
    aesd v0.16b, v1.16b
    umov x9, v0.d[0]
    umov x10, v0.d[1]
    orr x9, x9, x10
    cbnz x9, broken
    movz w9, #0xbfd4
    movk w9, #0x305d, lsl #16
    fmov s0, w9
    aesmc v0.16b, v0.16b
    umov w10, v0.s[0]
    movz w11, #0x6604
    movk w11, #0xe581, lsl #16
    cmp w10, w11
    b.ne broken
    aesimc v0.16b, v0.16b
    umov w10, v0.s[0]
    cmp w10, w9
    b.ne broken
    adrp x8, aes_vectors
    add x8, x8, :lo12:aes_vectors
    ldp q0, q1, [x8]
    ldr q2, [x8, #32]
    aese v0.16b, v1.16b
    aesmc v0.16b, v0.16b
    eor v0.16b, v0.16b, v2.16b
    umov x9, v0.d[0]
    umov x10, v0.d[1]
    orr x9, x9, x10
    cbnz x9, broken
    mov x9, #0x8000000000000000
    mov x10, #2
    fmov d0, x9
    fmov d1, x10
    mov v0.d[1], x10
    mov v1.d[1], x9
    pmull v0.1q, v0.1d, v1.1d
    umov x11, v0.d[0]
    cbnz x11, broken
    umov x11, v0.d[1]
    cmp x11, #1
    b.ne broken
    mov v0.d[1], x10
    pmull2 v1.1q, v0.2d, v1.2d
    umov x11, v1.d[0]
    cbnz x11, broken
    umov x11, v1.d[1]
    cmp x11, #1
    b.ne broken
    movi v0.16b, #1
    movi v1.16b, #2
    movi v2.16b, #3
    movi v3.16b, #4
    movi v4.16b, #51
    mov w9, #64
    mov v4.b[9], w9
    tbl v4.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v4.16b
    check_w_lane v4.b[8], 4
    check_w_lane v4.b[9], 0
    rbit v4.16b, v4.16b
    check_w_lane v4.b[8], 32
    uminv b4, v4.16b
    check_w_lane v4.b[0], 0
    cmeq d4, d4, d4
    check_w_lane v4.s[1], -1
    check_w_lane v4.s[2], 0
    movi v0.2s, #3
    movi v1.2s, #5
    umaxp v0.2s, v0.2s, v1.2s
    check_w_lane v0.s[1], 5
    movi v0.4s, #0xff, lsl #24
    movi v1.4s, #0xff, lsl #24
    sri v0.4s, v1.4s, #24
    check_w_lane v0.b[0], 255
    check_w_lane v0.b[3], 255
    movi v0.8h, #16, lsl #8
    uqshl v0.8h, v0.8h, #6
    check_w_lane v0.h[7], 65535
    movi v0.4h, #2
    movi v1.4h, #5
    shsub v1.4h, v0.4h, v1.4h
    check_w_lane v1.h[3], 65534
    movi v0.8h, #16
    movi v1.8h, #0xff, lsl #8
    mov w9, #2048
    mov v1.h[0], w9
    sqshrun v1.8b, v1.8h, #2
    check_w_lane v1.b[0], 255
    check_w_lane v1.b[1], 0
    movi v0.8b, #2
    movi v1.8b, #5
    usubl v0.8h, v0.8b, v1.8b
    check_w_lane v0.h[7], 65533
    movi v0.8b, #240
    uabd v0.8b, v0.8b, v1.8b
    check_w_lane v0.b[7], 235
    movi v0.2s, #2
    movi v1.2s, #5
    ssubl v0.2d, v0.2s, v1.2s
    check_w_lane v0.s[3], -1
    check_w_lane v0.s[2], -3
    movi v0.8h, #0x80, lsl #8
    sqdmulh v0.8h, v0.8h, v0.8h
    check_w_lane v0.h[7], 32767
    movi v1.8h, #2
    sqadd v0.8h, v0.8h, v1.8h
    check_w_lane v0.h[7], 32767
    str x0, [sp, #-16]!
    mov w0, #275
    bl large_switch
    cmp w0, #73
    b.ne .Lswitch_failed
    mov w0, #276
    bl large_switch
    cmp w0, #82
    b.ne .Lswitch_failed
    mov w0, #2
    bl flow_switch
    cmp w0, #23
    b.ne .Lswitch_failed
    mov w0, #0
    bl flow_switch
    cmp w0, #42
    b.ne .Lswitch_failed
    mov w0, #3
    bl flow_switch
    cmp w0, #33
    b.ne .Lswitch_failed
    ldr x0, [sp], #16
    b .Lswitch_done
.Lswitch_failed:
    add sp, sp, #16
    b broken
.Lswitch_done:
    mrs x9, id_aa64pfr1_el1
    cbz x9, .Lmte_disabled
    stg x9, [sp]
.Lmte_disabled:
    mrs x9, id_aa64pfr0_el1
    cmp x9, #0x11
    b.ne broken
    mrs x9, id_aa64isar0_el1
    cbnz x9, broken
    sevl
    wfe
    mov x9, #0xa0000000
    msr nzcv, x9
    mrs x10, nzcv
    b.pl broken
    cmp x10, x9
    b.ne broken
    movi v0.2s, #1
    clz v0.2s, v0.2s
    check_w_lane v0.s[1], 31
    movi v1.8b, #255
    movi v2.8b, #3
    uhadd v3.8b, v1.8b, v2.8b
    check_w_lane v3.b[7], 129
    uabdl v1.8h, v1.8b, v2.8b
    check_w_lane v1.h[7], 252
    mov x9, #20
    ucvtf s0, x9, #1
    fmov s1, #3.0
    fmov s2, #1.0
    fmsub s0, s0, s1, s2
    fcvtzs s0, s0
    fmov w9, s0
    cmp w9, #-29
    b.ne broken
    mov x9, #-1024
    scvtf d0, x9, #10
    fmov d1, #-1.0
    fcmp d0, d1
    b.ne broken
    fcvtzu d0, d0
    fmov x9, d0
    cbnz x9, broken
    adrp x8, fusion_inputs
    add x8, x8, :lo12:fusion_inputs
    ldp x9, x10, [x8]
    fmov d1, x9
    fmov d2, x10
    fmov d3, #-1.0
    fmadd d0, d1, d2, d3
    fmov x11, d0
    movz x12, #0xbc90, lsl #48
    cmp x11, x12
    b.ne broken
    dup v1.2d, x9
    dup v2.2d, x10
    dup v3.2d, v3.d[0]
    fmla v3.2d, v1.2d, v2.2d
    umov x11, v3.d[1]
    cmp x11, x12
    b.ne broken
    sub sp, sp, #16
    mov x7, sp
    mov w8, #250
    mov w9, #7
    strb w8, [x7]
    casalb w8, w9, [x7]
    swpab w9, w10, [x7]
    ldrb w11, [x7]
    add sp, sp, #16
    cmp w8, #250
    b.ne broken
    cmp w10, #7
    b.ne broken
    cmp w11, #7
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
.type large_switch,%function
large_switch:
    cmp w0, #275
    b.hi .Llarge_default
    mov w8, w0
    adrp x9, .Llarge_table
    add x9, x9, :lo12:.Llarge_table
    ldrsw x8, [x9, x8, lsl #2]
    add x8, x8, x9
    br x8
.Llarge_last:
    mov w0, #73
    ret
.Llarge_default:
    mov w0, #82
    ret
.size large_switch, .-large_switch
.type flow_switch,%function
flow_switch:
    .cfi_startproc
    cbz w0, .Lflow_late
    cmp w0, #2
    mov w8, #7
    csinc w8, w8, wzr, ne
    cmp w8, #7
    b.eq .Lflow_default
.Lflow_tail:
    adrp x9, .Lflow_table
    add x9, x9, :lo12:.Lflow_table
    ldrsw x8, [x9, x8, lsl #2]
    add x8, x8, x9
    br x8
.Lflow_first:
    mov w0, #23
    ret
.Lflow_last:
    mov w0, #42
    ret
.Lflow_default:
    mov w0, #33
    ret
.Lflow_late:
    mov w8, #4
    mov w9, #6
    cmp w0, #0
    csel w8, w9, w8, eq
    cmp w8, #7
    b.ne .Lflow_tail
    b .Lflow_default
    .cfi_endproc
.size flow_switch, .-flow_switch
.type code_callback,%function
code_callback:
    .cfi_startproc
    add w0, w0, #21
    ret
    .cfi_endproc
.size code_callback, .-code_callback
.global fixture_got_callback
.type fixture_got_callback,%function
fixture_got_callback:
    add w0, w0, #31
    ret
.size fixture_got_callback, .-fixture_got_callback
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
    .p2align 4
aes_vectors:
    .quad 0x7766554433221100, 0xffeeddccbbaa9988
    .quad 0x0706050403020100, 0x0f0e0d0c0b0a0908
    .quad 0x92bcf5571564725f, 0x1af9b91d293bbef7
fusion_inputs:
    .quad 0x3ff0000002000000, 0x3feffffffc000000
.p2align 3
jump_storage: .skip 256
    .section .rodata
    .p2align 2
.Llarge_table:
    .rept 275
    .word .Llarge_default - .Llarge_table
    .endr
    .word .Llarge_last - .Llarge_table
.Lflow_table:
    .word .Lflow_default - .Lflow_table
    .word .Lflow_first - .Lflow_table
    .rept 4
    .word .Lflow_default - .Lflow_table
    .endr
    .word .Lflow_last - .Lflow_table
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
                        "--split", "--opt-level", "3", "--constructors", "--relocated-callbacks", stripped.name,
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
  assert.equal(new Uint32Array(memory.buffer, (e.heap_origin() >>> 0) + 0x40008, 1)[0], 40000);
  assert.equal(e.__stack_pointer.value, mainStack);
  const view = new DataView(memory.buffer);
  assert.equal(view.getBigUint64(origin + 0x40010, true), 40000n);
  assert.equal(view.getBigUint64(origin + 0x40018, true), 120000n);
  assert.equal(view.getBigUint64(origin + 0x20000 + 48, true), 20n);
  assert.equal(view.getBigUint64(origin + 0x10000 + 48, true), 11n);
  console.log('AArch64 Worker shares memory and atomic updates with independent stacks and TLS');
});
""", wasm, wasm.with_suffix(".img"), hex(entry), hex(increment)], check=True)
        probe = Path(d) / "jni_failures.c"
        probe.write_text(r'''
#include <jni.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <unistd.h>
#include <android/looper.h>
#include <wchar.h>
#include <math.h>
static jobject nonvirtual_v(JNIEnv *env, jobject receiver, jclass owner, jmethodID method, ...) {
    va_list args;
    va_start(args, method);
    jobject result = (*env)->CallNonvirtualObjectMethodV(env, receiver, owner, method, args);
    va_end(args);
    return result;
}
JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *unused) {
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return -1;
    jclass string = (*env)->FindClass(env, "java/lang/String");
    jmethodID missing = (*env)->GetStaticMethodID(env, string, "missingProbeMethod", "()I");
    if (!missing || (*env)->CallStaticIntMethodA(env, string, missing, 0) != 0) return -2;
    jthrowable error = (*env)->ExceptionOccurred(env);
    if (!error || !(*env)->ExceptionCheck(env)) return -3;
    (*env)->ExceptionClear(env);
    jclass expected = (*env)->FindClass(env, "java/lang/NoSuchMethodError");
    if (!expected || !(*env)->IsSameObject(env, (*env)->GetObjectClass(env, error), expected)) return -4;
    if ((*env)->PushLocalFrame(env, 4) != JNI_OK || (*env)->FindClass(env, "probe/Absent")) return -5;
    (*env)->PopLocalFrame(env, 0);
    jthrowable outer_error = (*env)->ExceptionOccurred(env);
    if (!outer_error || !(*env)->IsSameObject(env, outer_error, (*env)->ExceptionOccurred(env))) return -31;
    (*env)->ExceptionClear(env);
    jclass no_class = (*env)->FindClass(env, "java/lang/NoClassDefFoundError");
    if (!(*env)->IsSameObject(env, (*env)->GetObjectClass(env, outer_error), no_class)) return -32;
    jstring valid = (*env)->NewStringUTF(env, "ok");
    jclass object = (*env)->FindClass(env, "java/lang/Object");
    jmethodID to_string = (*env)->GetMethodID(env, object, "toString", "()Ljava/lang/String;");
    jstring virtual = (*env)->CallObjectMethod(env, valid, to_string);
    if ((*env)->GetStringLength(env, virtual) != 2) return -7;
    jstring base = nonvirtual_v(env, valid, object, to_string);
    if (!base || (*env)->GetStringLength(env, base) <= sizeof("java.lang.String@") - 1) return -8;
    jmethodID get_class = (*env)->GetMethodID(env, object, "getClass", "()Ljava/lang/Class;");
    jobject actual = (*env)->CallNonvirtualObjectMethodA(env, valid, object, get_class, 0);
    if (!(*env)->IsSameObject(env, actual, string)) return -9;
    jclass player = (*env)->FindClass(env, "com/unity3d/player/UnityPlayer");
    jfieldID current = (*env)->GetStaticFieldID(env, player, "currentActivity", "Landroid/app/Activity;");
    jobject activity = (*env)->GetStaticObjectField(env, player, current);
    jclass activity_type = (*env)->GetObjectClass(env, activity);
    jfieldID activity_player = (*env)->GetFieldID(env, activity_type, "mUnityPlayer",
        "Lcom/unity3d/player/UnityPlayerForActivityOrService;");
    if (!activity_player) return -25;
    jobject actual_player = (*env)->GetObjectField(env, activity, activity_player);
    if (!actual_player || !(*env)->IsInstanceOf(env, actual_player, player)) return -26;
    jclass pad = (*env)->FindClass(env, "com/unity3d/player/PlayAssetDeliveryUnityWrapper");
    jmethodID pad_init = (*env)->GetStaticMethodID(env, pad, "init",
        "(Lcom/unity3d/player/UnityPlayer;Landroid/content/Context;)Lcom/unity3d/player/PlayAssetDeliveryUnityWrapper;");
    jobject pad_instance = (*env)->CallStaticObjectMethod(env, pad, pad_init, actual_player, activity);
    jmethodID pad_missing = (*env)->GetMethodID(env, pad, "playCoreApiMissing", "()Z");
    if (!pad_instance || !(*env)->CallBooleanMethod(env, pad_instance, pad_missing)) return -27;
    jclass context = (*env)->FindClass(env, "android/content/Context");
    jmethodID info_method = (*env)->GetMethodID(env, context, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
    jobject info = (*env)->CallObjectMethod(env, activity, info_method);
    jfieldID target_sdk = (*env)->GetFieldID(env, (*env)->GetObjectClass(env, info), "targetSdkVersion", "I");
    if (!target_sdk || (*env)->GetIntField(env, info, target_sdk) != 35) return -28;
    jclass version = (*env)->FindClass(env, "android/os/Build$VERSION");
    jfieldID release = (*env)->GetStaticFieldID(env, version, "RELEASE", "Ljava/lang/String;");
    if (!release || (*env)->GetStringLength(env, (*env)->GetStaticObjectField(env, version, release)) != 3) return -29;
    volatile float odd_tie = 7.5f, even_tie = 2.5f, divisor = 5.0f, negative_multiple = -10.0f;
    if (remainderf(odd_tie, divisor) != -2.5f || remainderf(even_tie, divisor) != 2.5f ||
        !signbit(remainderf(negative_multiple, divisor))) return -46;
    const float halves[] = {1.0f, 2.0f, -3.5f, 4.25f};
    unsigned long widened, fp_status;
    __asm__ volatile("ldr q0, [%2]\n\tfcvtl2 v0.2d, v0.4s\n\tfmov %0, v0.d[1]\n\t"
        "msr fpsr, xzr\n\tfmov s1, wzr\n\tfdiv s2, s1, s1\n\tmrs %1, fpsr"
        : "=&r"(widened), "=&r"(fp_status) : "r"(halves) : "v0", "v1", "v2", "memory");
    if (widened != 0x4011000000000000UL || !(fp_status & 1)) return -37;
    const float thresholds[] = {0.5f, 2.0f, 5.0f, 1.0f};
    unsigned long gt, ge;
    __asm__ volatile("ldr q0, [%2]\n\tldr q1, [%3]\n\tfacgt v2.2s, v0.2s, v1.2s\n\t"
        "facge v3.4s, v0.4s, v1.4s\n\tfmov %0, d2\n\tfmov %1, d3"
        : "=&r"(gt), "=&r"(ge) : "r"(halves), "r"(thresholds) : "v0", "v1", "v2", "v3", "memory");
    if (gt != 0xffffffffUL || ge != ~0UL) return -38;
    const wchar_t wide[] = {0x12345, 0xff000000, 0, 0x9876};
    const wchar_t other[] = {0x12345, 0x01000000};
    if (wcslen(wide) != 2 || wmemchr(wide, 0x9876, 4) != wide + 3 ||
        wmemchr(wide, 0x9876, 3) || wmemcmp(wide, other, 2) <= 0) return -30;
    jlongArray longs = (*env)->NewLongArray(env, 2);
    jlong input[] = {0x100000001LL, -2};
    (*env)->SetLongArrayRegion(env, longs, 0, 2, input);
    jlong *values = (*env)->GetLongArrayElements(env, longs, 0);
    if (!values || values[0] != input[0] || values[1] != input[1]) return -33;
    values[1] = -9;
    (*env)->ReleaseLongArrayElements(env, longs, values, 0);
    (*env)->GetLongArrayRegion(env, longs, 1, 1, input);
    if (input[0] != -9) return -34;
    jfloatArray floats = (*env)->NewFloatArray(env, 3);
    jfloat coords[] = {1.25f, -3.5f};
    (*env)->SetFloatArrayRegion(env, floats, 1, 2, coords);
    jfloat *points = (*env)->GetFloatArrayElements(env, floats, 0);
    if (!points || points[0] != 0 || points[1] != 1.25f || points[2] != -3.5f) return -39;
    points[1] = 7.0f;
    (*env)->ReleaseFloatArrayElements(env, floats, points, JNI_ABORT);
    (*env)->GetFloatArrayRegion(env, floats, 1, 1, coords);
    if (coords[0] != 1.25f) return -40;
    jstring key = (*env)->NewStringUTF(env, "volume");
    jmethodID open_prefs = (*env)->GetMethodID(env, context, "getSharedPreferences",
        "(Ljava/lang/String;I)Landroid/content/SharedPreferences;");
    jobject prefs = (*env)->CallObjectMethod(env, activity, open_prefs, key, 0);
    jclass prefs_class = (*env)->GetObjectClass(env, prefs);
    jmethodID get_float = (*env)->GetMethodID(env, prefs_class, "getFloat", "(Ljava/lang/String;F)F");
    jvalue pair[] = {{.l = key}, {.f = -2.25f}};
    if ((*env)->CallFloatMethod(env, prefs, get_float, key, 0.625f) != 0.625f ||
        (*env)->CallFloatMethodA(env, prefs, get_float, pair) != -2.25f) return -35;
    jmethodID edit = (*env)->GetMethodID(env, prefs_class, "edit", "()Landroid/content/SharedPreferences$Editor;");
    jobject editor = (*env)->CallObjectMethod(env, prefs, edit);
    jclass editor_class = (*env)->GetObjectClass(env, editor);
    jmethodID put_float = (*env)->GetMethodID(env, editor_class, "putFloat",
        "(Ljava/lang/String;F)Landroid/content/SharedPreferences$Editor;");
    (*env)->CallObjectMethodA(env, editor, put_float, pair);
    jmethodID commit = (*env)->GetMethodID(env, editor_class, "commit", "()Z");
    if (!(*env)->CallBooleanMethod(env, editor, commit) ||
        (*env)->CallFloatMethod(env, prefs, get_float, key, 0.625f) != -2.25f) return -36;
    jclass activity_base = (*env)->FindClass(env, "android/app/Activity");
    jmethodID get_path = (*env)->GetMethodID(env, activity_base, "getPackageCodePath", "()Ljava/lang/String;");
    jstring path = nonvirtual_v(env, activity, activity_base, get_path);
    if (!path) return -10;
    const char *utf = (*env)->GetStringUTFChars(env, path, 0);
    int mismatch = strcmp(utf, "/base.apk") ||
        strcspn(utf, ".") != 5 || strspn(utf, "/abs") != 4;
    const char *number = " \t-0x1fZ";
    char *end;
    if (strtol(number, &end, 0) != -31 || *end != 'Z') return -12;
    if (strtoul("18446744073709551616!", &end, 10) != ~0UL || *end != '!') return -13;
    char address[INET6_ADDRSTRLEN];
    struct in_addr ipv4;
    struct in6_addr ipv6;
    if (inet_pton(AF_INET, "192.0.2.123", &ipv4) != 1 ||
        ((const unsigned char *)&ipv4)[3] != 123 ||
        inet_pton(AF_INET, "192.0.02.123", &ipv4) != 0) return -14;
    if (inet_pton(AF_INET6, "::ffff:192.0.2.123", &ipv6) != 1 ||
        !inet_ntop(AF_INET6, &ipv6, address, sizeof(address)) ||
        strcmp(address, "::ffff:192.0.2.123")) return -15;
    if (socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EAFNOSUPPORT) return -16;
    struct addrinfo *answers = (void *)1;
    if (getaddrinfo("example.invalid", "443", 0, &answers) != EAI_SYSTEM ||
        answers || errno != ENOSYS) return -17;
    char cwd[2];
    if (getcwd(cwd, 1)) return -18;
    if (errno != ERANGE) return -19;
    if (getcwd(cwd, sizeof(cwd)) != cwd) return -20;
    if (cwd[0] != '/' || cwd[1] != '\0') return -21;
    if (ALooper_forThread()) return -22;
    ALooper *looper = ALooper_prepare(ALOOPER_PREPARE_ALLOW_NON_CALLBACKS);
    if (!looper || looper != ALooper_forThread() ||
        ALooper_pollOnce(0, 0, 0, 0) != ALOOPER_POLL_TIMEOUT) return -23;
    ALooper_acquire(looper);
    ALooper_wake(looper);
    ALooper_release(looper);
    if (ALooper_pollOnce(0, 0, 0, 0) != ALOOPER_POLL_WAKE ||
        ALooper_pollOnce(0, 0, 0, 0) != ALOOPER_POLL_TIMEOUT) return -24;
    (*env)->ReleaseStringUTFChars(env, path, utf);
    if (mismatch) return -11;
    return (*env)->GetStringLength(env, valid) == 2 && !(*env)->ExceptionCheck(env) ? JNI_VERSION_1_6 : -6;
}
''', encoding="utf-8")
        subprocess.run([*cc, "-O1", probe, "-o", lib], check=True)
        subprocess.run([sys.executable, lift, lib, "JNI_OnLoad", wasm,
                        "--clang", args.wasm_clang, "--host-dispatch"], check=True)
        subprocess.run([args.node, "--input-type=module", "-e", """
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
const [host, wasm, image, imports] = process.argv.slice(1);
const {loadJni} = await import(pathToFileURL(host));
const log = [];
const player = 'com/unity3d/player/UnityPlayer', activity = player + 'Activity';
const activityPlayer = player + 'ForActivityOrService';
const pad = 'com/unity3d/player/PlayAssetDeliveryUnityWrapper';
const jni = await loadJni(fs.readFileSync(wasm), Uint8Array.from(fs.readFileSync(image)).buffer,
  [player, activity, activityPlayer, pad], JSON.parse(fs.readFileSync(imports)), {}, new Map([['/base.apk', new Uint8Array()]]),
  {targetSdkVersion: 35, onNativeLog: (_, message) => log.push(message)});
jni.setCurrentActivity(jni.newObject(activity), jni.newObject(activityPlayer));
assert.equal(jni.onLoad(), 0x10006);
assert.deepEqual(log, [
  '[jni unavailable] java/lang/NoSuchMethodError: java/lang/String.missingProbeMethod()I',
  '[jni unavailable] java/lang/NoClassDefFoundError: probe/Absent',
]);
console.log('JNI missing method and class are catchable; a subsequent JNI call succeeds');
""", lift.with_name("jni_host.mjs").resolve(), wasm, wasm.with_suffix(".img"),
                        wasm.with_suffix(".imports.json")], check=True)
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
