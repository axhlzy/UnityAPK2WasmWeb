const INVALID_ENUM = 0x0500, INVALID_VALUE = 0x0501, INVALID_OPERATION = 0x0502;
const CONTEXT_LOST_WEBGL = 0x9242, CONTEXT_LOST = 0x0507;
const EXTENSIONS = 0x1f03, COMPRESSED_TEXTURE_FORMATS = 0x86a3;
const PRIMITIVE_RESTART_FIXED_INDEX = 0x8d69;
const COLOR = 0x1800, DEPTH = 0x1801, STENCIL = 0x1802;
const INT_MAX = 0x7fffffff, INT_MIN = -0x80000000;
const LONG_MAX = (1n << 63n) - 1n, LONG_MIN = -(1n << 63n);

const binding = new Set([
  0x8069, 0x806a, 0x8514, 0x8c1d, // texture 2D, 3D, cube, 2D array
  0x8894, 0x8895, 0x88ed, 0x88ef, // array, element, pixel pack, pixel unpack
  0x8f36, 0x8f37, 0x8a28, 0x8c8f, // copy read/write, uniform, transform feedback buffer
  0x8ca6, 0x8caa, 0x8ca7, // draw/read framebuffer, renderbuffer
  0x8b8d, 0x85b5, 0x8e25, 0x8919, // program, vertex array, transform feedback, sampler
]);
const normalized = new Set([0x0b70, 0x0b73, 0x0c22, 0x8005]);
const pixelStore = new Set([
  0x0cf2, 0x0cf3, 0x0cf4, 0x0cf5, 0x806d, 0x806e, // unpack row length, skips, alignment, image height
  0x0d02, 0x0d03, 0x0d04, 0x0d05, // pack row length, skips, alignment
]);
const u32 = arg => Number(BigInt.asUintN(32, arg));
const i32 = arg => Number(BigInt.asIntN(32, arg));
const bool = arg => BigInt.asUintN(8, arg) !== 0n;

export function createGlesState({gl, view, text, f32, objectName}) {
  const syncs = new Map();
  let nextSync = 1n;
  const getSync = (g, id) => {
    const entry = syncs.get(id);
    return entry?.context === g ? entry.sync : null;
  };
  const errors = new WeakMap();
  const clearInts = new Int32Array(4), clearUints = new Uint32Array(4), clearFloats = new Float32Array(4);

  function fail(ctx, error) {
    errors.set(ctx, (errors.get(ctx) ?? 0) | (1 << (error - INVALID_ENUM)));
    return 0n;
  }

  function parameter(ctx, name) {
    switch (name) {
      case 0x821b: return 3; // GL_MAJOR_VERSION
      case 0x821c: return 0; // GL_MINOR_VERSION
      case PRIMITIVE_RESTART_FIXED_INDEX: return true; // WebGL2 keeps this enabled.
      // Browser extension names and binary formats are not GLES bridge features.
      case 0x821d: // GL_NUM_EXTENSIONS
      case 0x8df9: // GL_NUM_SHADER_BINARY_FORMATS
      case 0x87fe: return 0; // GL_NUM_PROGRAM_BINARY_FORMATS
      case 0x8df8: // GL_SHADER_BINARY_FORMATS
      case 0x87ff: return undefined; // GL_PROGRAM_BINARY_FORMATS (empty arrays)
      case 0x8dfa: return true; // GL_SHADER_COMPILER
      case 0x86a2: return ctx.getParameter(COMPRESSED_TEXTURE_FORMATS)?.length; // GL_NUM_COMPRESSED_TEXTURE_FORMATS
      default:
        if (name >= 0x9240 && name <= 0x9247) {
          fail(ctx, INVALID_ENUM); // WebGL-only pixel store, renderer and sync enums
          return undefined;
        }
        return ctx.getParameter(name);
    }
  }

  function writeQuery(name, ptr, value, kind) {
    if (value == null) return 0n;
    const sequence = Array.isArray(value) || ArrayBuffer.isView(value);
    const count = sequence ? value.length : 1;
    if (!count) return 0n;
    const stride = kind === 'bool' ? 1 : kind === 'long' ? 8 : 4;
    const out = view(ptr, count * stride);
    const scale = normalized.has(name) ? INT_MAX : 1;
    for (let idx = 0; idx < count; idx++) {
      const item = sequence ? value[idx] : value;
      const offset = idx * stride;
      switch (kind) {
        case 'bool': out.setUint8(offset, item ? 1 : 0); break;
        case 'float': out.setFloat32(offset, Number(item), true); break;
        case 'int': {
          const value = Math.round(Number(item) * scale);
          out.setInt32(offset, Math.min(INT_MAX, Math.max(INT_MIN, value)), true);
          break;
        }
        case 'long': {
          const value = typeof item === 'bigint' ? item : BigInt(Math.round(Number(item) * scale));
          out.setBigInt64(offset, value > LONG_MAX ? LONG_MAX : value < LONG_MIN ? LONG_MIN : value, true);
          break;
        }
      }
    }
    return 0n;
  }

  function guestBinding(name, value) {
    if (value === null) return 0n;
    const id = objectName?.(value);
    if (id == null) throw new Error(`No guest name for GLES binding 0x${name.toString(16)}`);
    return id;
  }

  function query(name, ptr, kind) {
    const ctx = gl(), pname = u32(name);
    let value = parameter(ctx, pname);
    if (binding.has(pname) && value !== undefined) value = guestBinding(pname, value);
    return writeQuery(pname, ptr, value, kind);
  }

  function indexed(target, index, ptr, kind) {
    const ctx = gl(), pname = u32(target), slot = u32(index);
    let value = ctx.getIndexedParameter(pname, slot);
    if (pname === 0x8a28 || pname === 0x8c8f) {
      if (value === null && slot >= ctx.getParameter(pname === 0x8a28 ? 0x8a2f : 0x8c8b)) return 0n;
      value = guestBinding(pname, value);
    }
    return writeQuery(pname, ptr, value, kind);
  }

  function clearBuffer(method, values, load, secondary, buffer, drawbuffer, ptr) {
    const ctx = gl(), target = u32(buffer);
    if (target !== COLOR && target !== secondary) return fail(ctx, INVALID_ENUM);
    const count = target === COLOR ? 4 : 1;
    const data = view(ptr, count * 4);
    for (let i = 0; i < count; i++) values[i] = data[load](i * 4, true);
    ctx[method](target, i32(drawbuffer), values);
    return 0n;
  }

  return {
    glGetString(name) {
      const ctx = gl(), pname = u32(name);
      switch (pname) {
        case 0x1f00: // GL_VENDOR
        case 0x1f01: { // GL_RENDERER (browser-sanitized)
          const value = ctx.getParameter(pname);
          return value === null ? 0n : text(value);
        }
        case 0x1f02: return text('OpenGL ES 3.0 (WebGL 2.0)');
        case 0x8b8c: return text('OpenGL ES GLSL ES 3.00 (WebGL GLSL ES)');
        case EXTENSIONS: return text('');
        default: return fail(ctx, INVALID_ENUM);
      }
    },
    glGetStringi(name, _index) {
      return fail(gl(), u32(name) === EXTENSIONS ? INVALID_VALUE : INVALID_ENUM);
    },
    glGetError() {
      const ctx = gl(), browser = ctx.getError(), pending = errors.get(ctx) ?? 0;
      const first = pending & -pending;
      const error = browser || (first ? INVALID_ENUM + 31 - Math.clz32(first) : 0);
      if (pending && error >= INVALID_ENUM && error <= INVALID_OPERATION) {
        const remaining = pending & ~(1 << (error - INVALID_ENUM));
        if (remaining) errors.set(ctx, remaining);
        else errors.delete(ctx);
      }
      return BigInt(error === CONTEXT_LOST_WEBGL ? CONTEXT_LOST : error);
    },
    glGetIntegerv: (name, ptr) => query(name, ptr, 'int'),
    glGetInternalformativ(target, format, name, count, dst) {
      const g = gl(), n = Number(BigInt.asIntN(32, count));
      if (target !== 0x8d41n || n <= 0 || !dst) return 0n;
      // WebGL 2 exposes multisample counts only for renderbuffer-renderable
      // sized formats; extensions are not advertised by this bridge.
      const renderable = [0x8229, 0x822b, 0x8051, 0x8056, 0x8057, 0x8058, 0x8059,
        0x8c43, 0x8d62, 0x81a5, 0x81a6, 0x8cac, 0x8d48, 0x88f0, 0x8cad];
      const samples = renderable.includes(Number(format)) ?
        g.getInternalformatParameter(g.RENDERBUFFER, Number(format), g.SAMPLES) : null;
      if (name === 0x9380n) view(dst, 4).setInt32(0, samples?.length ?? 0, true);
      if (name === 0x80a9n) for (let i = 0; i < n && i < (samples?.length ?? 0); ++i)
        view(dst + BigInt(i * 4), 4).setInt32(0, samples[i], true);
      return 0n;
    },
    glGetFloatv: (name, ptr) => query(name, ptr, 'float'),
    glGetBooleanv: (name, ptr) => query(name, ptr, 'bool'),
    glGetInteger64v: (name, ptr) => query(name, ptr, 'long'),
    glGetIntegeri_v: (target, index, ptr) => indexed(target, index, ptr, 'int'),
    glGetInteger64i_v: (target, index, ptr) => indexed(target, index, ptr, 'long'),
    glIsEnabled(cap) {
      const ctx = gl(), name = u32(cap);
      return name === PRIMITIVE_RESTART_FIXED_INDEX || ctx.isEnabled(name) ? 1n : 0n;
    },
    glEnable(cap) {
      const ctx = gl(), name = u32(cap);
      if (name !== PRIMITIVE_RESTART_FIXED_INDEX) ctx.enable(name);
      return 0n;
    },
    glDisable(cap) {
      const ctx = gl(), name = u32(cap);
      if (name === PRIMITIVE_RESTART_FIXED_INDEX) return fail(ctx, INVALID_OPERATION);
      ctx.disable(name);
      return 0n;
    },
    glViewport(x, y, w, h) { gl().viewport(i32(x), i32(y), i32(w), i32(h)); return 0n; },
    glScissor(x, y, w, h) { gl().scissor(i32(x), i32(y), i32(w), i32(h)); return 0n; },
    glClearColor() { gl().clearColor(f32(0), f32(1), f32(2), f32(3)); return 0n; },
    glClearDepthf() { gl().clearDepth(f32(0)); return 0n; },
    glClearStencil(s) { gl().clearStencil(i32(s)); return 0n; },
    glClear(mask) { gl().clear(u32(mask)); return 0n; },
    glClearBufferiv: (buffer, drawbuffer, ptr) => clearBuffer('clearBufferiv', clearInts, 'getInt32', STENCIL, buffer, drawbuffer, ptr),
    glClearBufferuiv: (buffer, drawbuffer, ptr) => clearBuffer('clearBufferuiv', clearUints, 'getUint32', COLOR, buffer, drawbuffer, ptr),
    glClearBufferfv: (buffer, drawbuffer, ptr) => clearBuffer('clearBufferfv', clearFloats, 'getFloat32', DEPTH, buffer, drawbuffer, ptr),
    glClearBufferfi(buffer, drawbuffer, stencil) { gl().clearBufferfi(u32(buffer), i32(drawbuffer), f32(0), i32(stencil)); return 0n; },
    glBlendColor() { gl().blendColor(f32(0), f32(1), f32(2), f32(3)); return 0n; },
    glBlendEquation(mode) { gl().blendEquation(u32(mode)); return 0n; },
    glBlendEquationSeparate(rgb, alpha) { gl().blendEquationSeparate(u32(rgb), u32(alpha)); return 0n; },
    glBlendFunc(src, dst) { gl().blendFunc(u32(src), u32(dst)); return 0n; },
    glBlendFuncSeparate(sr, dr, sa, da) { gl().blendFuncSeparate(u32(sr), u32(dr), u32(sa), u32(da)); return 0n; },
    glColorMask(r, g, b, a) { gl().colorMask(bool(r), bool(g), bool(b), bool(a)); return 0n; },
    glDepthMask(flag) { gl().depthMask(bool(flag)); return 0n; },
    glDepthFunc(func) { gl().depthFunc(u32(func)); return 0n; },
    glDepthRangef() { gl().depthRange(f32(0), f32(1)); return 0n; },
    glStencilFunc(func, ref, mask) { gl().stencilFunc(u32(func), i32(ref), u32(mask)); return 0n; },
    glStencilFuncSeparate(face, func, ref, mask) { gl().stencilFuncSeparate(u32(face), u32(func), i32(ref), u32(mask)); return 0n; },
    glStencilMask(mask) { gl().stencilMask(u32(mask)); return 0n; },
    glStencilMaskSeparate(face, mask) { gl().stencilMaskSeparate(u32(face), u32(mask)); return 0n; },
    glStencilOp(fail, zfail, pass) { gl().stencilOp(u32(fail), u32(zfail), u32(pass)); return 0n; },
    glStencilOpSeparate(face, fail, zfail, pass) { gl().stencilOpSeparate(u32(face), u32(fail), u32(zfail), u32(pass)); return 0n; },
    glCullFace(mode) { gl().cullFace(u32(mode)); return 0n; },
    glFrontFace(mode) { gl().frontFace(u32(mode)); return 0n; },
    glLineWidth() { gl().lineWidth(f32(0)); return 0n; },
    glPolygonOffset() { gl().polygonOffset(f32(0), f32(1)); return 0n; },
    glSampleCoverage(invert) { gl().sampleCoverage(f32(0), bool(invert)); return 0n; },
    glPixelStorei(name, value) {
      const ctx = gl(), pname = u32(name);
      if (!pixelStore.has(pname)) return fail(ctx, INVALID_ENUM);
      ctx.pixelStorei(pname, i32(value));
      return 0n;
    },
    glHint(target, mode) { gl().hint(u32(target), u32(mode)); return 0n; },
    glFlush() { gl().flush(); return 0n; },
    glFinish() { gl().finish(); return 0n; },
    glFenceSync(condition, flags) {
      const g = gl(), sync = g.fenceSync(Number(condition), Number(flags));
      if (!sync) return 0n;
      const id = nextSync++;
      syncs.set(id, {context: g, sync});
      return id;
    },
    glClientWaitSync(id, flags, timeout) {
      const g = gl(), sync = getSync(g, id);
      if (!sync) return BigInt(g.WAIT_FAILED);
      const wait = Math.min(Number(BigInt.asUintN(64, timeout)), g.getParameter(g.MAX_CLIENT_WAIT_TIMEOUT_WEBGL));
      return BigInt(g.clientWaitSync(sync, Number(flags), wait));
    },
    glDeleteSync(id) {
      const g = gl(), sync = getSync(g, id);
      if (sync) {
        g.deleteSync(sync);
        syncs.delete(id);
      }
      return 0n;
    },
  };
}
