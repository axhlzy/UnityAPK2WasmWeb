import {decodeEtc2Rgba} from './etc2_rgba.mjs';

const etcContexts = new WeakMap();
function expandEtc(g, format) {
  if (format !== 0x9274 && format !== 0x9275 && format !== 0x9278 && format !== 0x9279) return 0;
  if (!etcContexts.has(g)) etcContexts.set(g, !!g.getExtension('WEBGL_compressed_texture_etc'));
  return etcContexts.get(g) ? 0 : format & 1 ? g.SRGB8_ALPHA8 : g.RGBA8;
}

const contexts = new WeakMap();
function state(gl) {
  let s = contexts.get(gl);
  if (!s) contexts.set(gl, s = {next: 1, names: new WeakMap(), slots: new Map()});
  return s;
}
export const glesImageObjectName = (gl, ref) => state(gl).names.get(ref);

export function createGlesImages({gl, view, bytesAt, readBytes, f32}) {
  const api = {};
  const int = n => Number(BigInt.asIntN(32, n));
  const enum_ = n => Number(BigInt.asUintN(32, n));
  const cell = (ptr, n) => view(ptr + BigInt(n * 4), 4);
  const output = (ptr, n) => cell(ptr, 0).setInt32(0, Number(n), true);
  const invalidate = (target, count, ptr) => {
    gl().invalidateFramebuffer(enum_(target),
      Array.from({length: int(count)}, (_, i) => cell(ptr, i).getUint32(0, true)));
    return 0n;
  };
  for (const [singular, plural] of [['Texture', 'Textures'], ['Framebuffer', 'Framebuffers'], ['Renderbuffer', 'Renderbuffers']]) {
    api[`glGen${plural}`] = (count, dst) => {
      const g = gl(), s = state(g), n = int(count);
      for (let i = 0; i < n; ++i) {
        const obj = g[`create${singular}`]();
        const id = obj ? s.next++ : 0;
        if (obj) { s.slots.set(id, {obj, singular}); s.names.set(obj, BigInt(id)); }
        cell(dst, i).setUint32(0, id, true);
      }
      return 0n;
    };
    api[`glBind${singular}`] = (target, id) => {
      const g = gl();
      g[`bind${singular}`](enum_(target), getObject(g, id, singular));
      return 0n;
    };
    api[`glDelete${plural}`] = (count, src) => {
      const g = gl(), s = state(g), n = int(count);
      for (let i = 0; i < n; ++i) {
        const id = cell(src, i).getUint32(0, true), row = s.slots.get(id);
        if (row?.singular !== singular) continue;
        g[`delete${singular}`](row.obj);
        s.names.delete(row.obj);
        s.slots.delete(id);
      }
      return 0n;
    };
  }
  function getObject(g, id, kind) {
    if (!id) return null;
    const row = state(g).slots.get(enum_(id));
    if (row?.singular !== kind) throw new Error(`invalid GLES ${kind} name ${id}`);
    return row.obj;
  }
  const textureSwizzle = new WeakMap();
  const alphaStorage = new WeakSet();
  const bound2D = g => g.getParameter(g.TEXTURE_BINDING_2D);
  const isAlphaSwizzle = g => {
    const swizzle = textureSwizzle.get(bound2D(g));
    return swizzle && swizzle[0] === 0 && swizzle[1] === 0 && swizzle[2] === 0 && swizzle[3] === g.RED;
  };
  const actions = {
    glActiveTexture: 'activeTexture', glGenerateMipmap: 'generateMipmap',
    glRenderbufferStorage: 'renderbufferStorage',
    glRenderbufferStorageMultisample: 'renderbufferStorageMultisample', glTexStorage3D: 'texStorage3D',
  };
  for (const [name, fn] of Object.entries(actions)) api[name] = (...args) => {
    // Host dispatch also supplies unused integer registers and the guest stack pointer.
    const arity = {activeTexture: 1, generateMipmap: 1,
      renderbufferStorage: 4, renderbufferStorageMultisample: 5, texStorage3D: 6}[fn];
    gl()[fn](...args.slice(0, arity).map(int)); return 0n;
  };
  function pixelView(g, width, height, format, type, ptr, pack = false, depth = 1, volume = false) {
    if (!ptr) return null;
    const components = {0x1903: 1, 0x1904: 1, 0x1906: 1, 0x1907: 3, 0x1908: 4, 0x1909: 1,
      0x190a: 2, 0x1902: 1, 0x8227: 2, 0x8228: 2, 0x8d94: 1, 0x8d98: 3, 0x8d99: 4, 0x84f9: 1}[format];
    const types = {0x1400: Int8Array, 0x1401: Uint8Array, 0x1402: Int16Array, 0x1403: Uint16Array,
      0x1404: Int32Array, 0x1405: Uint32Array, 0x1406: Float32Array, 0x140b: Uint16Array,
      0x8363: Uint16Array, 0x8033: Uint16Array, 0x8034: Uint16Array, 0x84fa: Uint32Array,
      0x8368: Uint32Array, 0x8c3b: Uint32Array, 0x8c3e: Uint32Array};
    const ArrayType = types[type];
    if (!components || !ArrayType || width < 0 || height < 0) throw new Error('unsupported GLES pixel layout');
    if (!width || !height) return new ArrayType();
    const pixel = ArrayType.BYTES_PER_ELEMENT * (type >= 0x8000 ? 1 : components);
    const alignment = g.getParameter(pack ? g.PACK_ALIGNMENT : g.UNPACK_ALIGNMENT);
    const row = g.getParameter(pack ? g.PACK_ROW_LENGTH : g.UNPACK_ROW_LENGTH) || width;
    const stride = Math.ceil(row * pixel / alignment) * alignment;
    const skipRows = g.getParameter(pack ? g.PACK_SKIP_ROWS : g.UNPACK_SKIP_ROWS);
    const skipPixels = g.getParameter(pack ? g.PACK_SKIP_PIXELS : g.UNPACK_SKIP_PIXELS);
    const imageHeight = volume && g.getParameter(g.UNPACK_IMAGE_HEIGHT) || height;
    const skipImages = volume ? g.getParameter(g.UNPACK_SKIP_IMAGES) : 0;
    const length = ((skipImages + depth - 1) * imageHeight + skipRows + height - 1) * stride + (skipPixels + width) * pixel;
    const src = (pack ? bytesAt : readBytes)(ptr, BigInt(length));
    return new ArrayType(src.buffer, src.byteOffset, length / ArrayType.BYTES_PER_ELEMENT);
  }
  function uploadAlpha(g, width, height, ptr, upload) {
    if (!ptr) { upload(null); return; }
    const fields = [g.UNPACK_ALIGNMENT, g.UNPACK_ROW_LENGTH, g.UNPACK_SKIP_ROWS, g.UNPACK_SKIP_PIXELS];
    const values = fields.map(field => g.getParameter(field));
    const [alignment, row, skipRows, skipPixels] = values;
    const src = pixelView(g, width, height, g.RED, g.UNSIGNED_BYTE, ptr);
    const rgba = new Uint8Array(width * height * 4);
    const stride = Math.ceil((row || width) / alignment) * alignment;
    for (let y = 0; y < height; ++y) {
      const start = (skipRows + y) * stride + skipPixels;
      for (let x = 0; x < width; ++x) rgba[(y * width + x) * 4 + 3] = src[start + x];
    }
    try {
      for (let i = 1; i < fields.length; ++i) if (values[i]) g.pixelStorei(fields[i], 0);
      upload(rgba);
    } finally {
      for (let i = 1; i < fields.length; ++i) if (values[i]) g.pixelStorei(fields[i], values[i]);
    }
  }
  function uploadEtc(g, ptr, size, width, height, format, upload) {
    const pixels = new Uint8Array(decodeEtc2Rgba(readBytes(ptr, size), width, height, format >= 0x9278).buffer);
    const params = [g.UNPACK_ALIGNMENT, g.UNPACK_ROW_LENGTH, g.UNPACK_SKIP_ROWS, g.UNPACK_SKIP_PIXELS];
    const before = params.map(p => g.getParameter(p));
    try {
      for (let i = 0; i < params.length; ++i) g.pixelStorei(params[i], i === 0 ? 1 : 0);
      upload(pixels);
    } finally {
      for (let i = 0; i < params.length; ++i) g.pixelStorei(params[i], before[i]);
    }
  }
  return Object.assign(api, {
    glTexParameteri(target, param, value) {
      const g = gl(), t = enum_(target), pname = enum_(param);
      if (pname >= 0x8e42 && pname <= 0x8e45) {
        if (t === g.TEXTURE_2D) {
          const texture = bound2D(g);
          if (texture) {
            let channels = textureSwizzle.get(texture);
            if (!channels) textureSwizzle.set(texture, channels = [g.RED, 0x1904, 0x1905, g.ALPHA]);
            channels[pname - 0x8e42] = enum_(value);
          }
        }
      } else g.texParameteri(t, pname, int(value));
      return 0n;
    },
    glTexStorage2D(target, levels, internal, width, height) {
      const g = gl(), t = enum_(target), format = enum_(internal);
      const expanded = t === g.TEXTURE_2D && format === g.R8 && isAlphaSwizzle(g);
      if (expanded) alphaStorage.add(bound2D(g));
      g.texStorage2D(t, int(levels), expanded ? g.RGBA8 : expandEtc(g, format) || format, int(width), int(height));
      return 0n;
    },
    glGenSamplers(count, dst) {
      const g = gl(), s = state(g);
      for (let i = 0, n = int(count); i < n; ++i) {
        const obj = g.createSampler(), id = obj ? s.next++ : 0;
        if (obj) { s.slots.set(id, {obj, singular: 'Sampler'}); s.names.set(obj, BigInt(id)); }
        cell(dst, i).setUint32(0, id, true);
      }
      return 0n;
    },
    glDeleteSamplers(count, ptr) {
      const g = gl(), s = state(g);
      for (let i = 0, n = int(count); i < n; ++i) {
        const id = cell(ptr, i).getUint32(0, true), row = s.slots.get(id);
        if (row?.singular !== 'Sampler') continue;
        g.deleteSampler(row.obj); s.names.delete(row.obj); s.slots.delete(id);
      }
      return 0n;
    },
    glBindSampler(unit, id) { const g = gl(); g.bindSampler(enum_(unit), getObject(g, id, 'Sampler')); return 0n; },
    glSamplerParameteri(id, name, param) {
      const g = gl(); g.samplerParameteri(getObject(g, id, 'Sampler'), enum_(name), int(param)); return 0n;
    },
    glSamplerParameterf(id, name) {
      const g = gl(); g.samplerParameterf(getObject(g, id, 'Sampler'), enum_(name), f32(0)); return 0n;
    },
    glTexParameterf(target, name) { gl().texParameterf(enum_(target), enum_(name), f32(0)); return 0n; },
    glGetTexParameteriv(target, name, dst) { output(dst, gl().getTexParameter(enum_(target), enum_(name))); return 0n; },
    glTexImage3D(target, level, internal, w, h, d, border, format, sp) {
      const g = gl(), type = cell(sp, 0).getUint32(0, true);
      const ptr = view(sp + 8n, 8).getBigUint64(0, true);
      g.texImage3D(enum_(target), int(level), enum_(internal), int(w), int(h), int(d), int(border),
        enum_(format), type, pixelView(g, int(w), int(h), enum_(format), type, ptr, false, int(d), true));
      return 0n;
    },
    glTexSubImage3D(target, level, x, y, z, w, h, d, sp) {
      const g = gl(), format = cell(sp, 0).getUint32(0, true), type = cell(sp + 8n, 0).getUint32(0, true);
      const ptr = view(sp + 16n, 8).getBigUint64(0, true);
      g.texSubImage3D(enum_(target), int(level), int(x), int(y), int(z), int(w), int(h), int(d),
        format, type, pixelView(g, int(w), int(h), format, type, ptr, false, int(d), true));
      return 0n;
    },
    glCompressedTexImage3D(target, level, format, w, h, d, border, size, sp) {
      const ptr = view(sp, 8).getBigUint64(0, true);
      gl().compressedTexImage3D(enum_(target), int(level), enum_(format), int(w), int(h), int(d), int(border),
        readBytes(ptr, BigInt(int(size))));
      return 0n;
    },
    glCompressedTexSubImage3D(target, level, x, y, z, w, h, d, sp) {
      const format = cell(sp, 0).getUint32(0, true), size = cell(sp + 8n, 0).getInt32(0, true);
      const ptr = view(sp + 16n, 8).getBigUint64(0, true);
      gl().compressedTexSubImage3D(enum_(target), int(level), int(x), int(y), int(z), int(w), int(h), int(d),
        format, readBytes(ptr, BigInt(size)));
      return 0n;
    },
    glTexImage2D(target, level, internal, width, height, border, format, type, sp) {
      const ptr = view(sp, 8).getBigUint64(0, true), g = gl();
      if (enum_(target) === g.TEXTURE_2D && enum_(internal) === g.R8 && enum_(format) === g.RED &&
          enum_(type) === g.UNSIGNED_BYTE && isAlphaSwizzle(g)) {
        alphaStorage.add(bound2D(g));
        uploadAlpha(g, int(width), int(height), ptr, pixels =>
          g.texImage2D(g.TEXTURE_2D, int(level), g.RGBA8, int(width), int(height), int(border), g.RGBA, g.UNSIGNED_BYTE, pixels));
        return 0n;
      }
      g.texImage2D(enum_(target), int(level), enum_(internal), int(width), int(height), int(border), enum_(format), enum_(type),
        pixelView(g, int(width), int(height), enum_(format), enum_(type), ptr));
      return 0n;
    },
    glTexSubImage2D(target, level, x, y, width, height, format, type, sp) {
      const g = gl(), ptr = view(sp, 8).getBigUint64(0, true);
      if (enum_(target) === g.TEXTURE_2D && enum_(format) === g.RED && enum_(type) === g.UNSIGNED_BYTE &&
          alphaStorage.has(bound2D(g))) {
        uploadAlpha(g, int(width), int(height), ptr, pixels =>
          g.texSubImage2D(g.TEXTURE_2D, int(level), int(x), int(y), int(width), int(height), g.RGBA, g.UNSIGNED_BYTE, pixels));
        return 0n;
      }
      g.texSubImage2D(enum_(target), int(level), int(x), int(y), int(width), int(height), enum_(format), enum_(type),
        pixelView(g, int(width), int(height), enum_(format), enum_(type), ptr));
      return 0n;
    },
    glCompressedTexImage2D(target, level, format, width, height, border, size, ptr) {
      const g = gl(), t = enum_(target), fmt = enum_(format), w = int(width), h = int(height);
      const expanded = expandEtc(g, fmt);
      if (expanded) {
        uploadEtc(g, ptr, size, w, h, fmt, pixels =>
          g.texImage2D(t, int(level), expanded, w, h, int(border), g.RGBA, g.UNSIGNED_BYTE, pixels));
      } else g.compressedTexImage2D(t, int(level), fmt, w, h, int(border), readBytes(ptr, size));
      return 0n;
    },
    glCompressedTexSubImage2D(target, level, x, y, width, height, format, size, sp) {
      const ptr = view(sp, 8).getBigUint64(0, true);
      const g = gl(), t = enum_(target), fmt = enum_(format), w = int(width), h = int(height);
      if (expandEtc(g, fmt)) {
        uploadEtc(g, ptr, size, w, h, fmt, pixels =>
          g.texSubImage2D(t, int(level), int(x), int(y), w, h, g.RGBA, g.UNSIGNED_BYTE, pixels));
      } else g.compressedTexSubImage2D(t, int(level), int(x), int(y), w, h, fmt, readBytes(ptr, size));
      return 0n;
    },
    glBlitFramebuffer(sx0, sy0, sx1, sy1, dx0, dy0, dx1, dy1, sp) {
      const args = view(sp, 16);
      gl().blitFramebuffer(int(sx0), int(sy0), int(sx1), int(sy1),
        int(dx0), int(dy0), int(dx1), int(dy1), args.getUint32(0, true), args.getUint32(8, true));
      return 0n;
    },
    glFramebufferTexture2D(target, attachment, kind, id, level) {
      const g = gl(); g.framebufferTexture2D(enum_(target), enum_(attachment), enum_(kind), getObject(g, id, 'Texture'), int(level)); return 0n;
    },
    glFramebufferRenderbuffer(target, attachment, kind, id) {
      const g = gl(); g.framebufferRenderbuffer(enum_(target), enum_(attachment), enum_(kind), getObject(g, id, 'Renderbuffer')); return 0n;
    },
    glFramebufferTextureLayer(target, attachment, id, level, layer) {
      const g = gl(); g.framebufferTextureLayer(enum_(target), enum_(attachment), getObject(g, id, 'Texture'), int(level), int(layer)); return 0n;
    },
    glCheckFramebufferStatus: target => BigInt(gl().checkFramebufferStatus(enum_(target))),
    glInvalidateFramebuffer: invalidate,
    glDiscardFramebufferEXT: invalidate,
    glDrawBuffers(count, ptr) {
      gl().drawBuffers(Array.from({length: int(count)}, (_, i) => cell(ptr, i).getUint32(0, true))); return 0n;
    },
    glReadBuffer(src) { gl().readBuffer(enum_(src)); return 0n; },
    glReadPixels(x, y, width, height, format, type, ptr) {
      const g = gl();
      g.readPixels(int(x), int(y), int(width), int(height), enum_(format), enum_(type),
        g.getParameter(g.PIXEL_PACK_BUFFER_BINDING) !== null ? Number(ptr) :
          pixelView(g, int(width), int(height), enum_(format), enum_(type), ptr, true));
      return 0n;
    },
  });
}
