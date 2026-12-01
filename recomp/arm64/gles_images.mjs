const contexts = new WeakMap();
function state(gl) {
  let s = contexts.get(gl);
  if (!s) contexts.set(gl, s = {next: 1, names: new WeakMap(), slots: new Map()});
  return s;
}
export const glesImageObjectName = (gl, ref) => state(gl).names.get(ref);

export function createGlesImages({gl, view, bytesAt, f32}) {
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
  const actions = {
    glActiveTexture: 'activeTexture', glGenerateMipmap: 'generateMipmap', glTexParameteri: 'texParameteri',
    glTexStorage2D: 'texStorage2D', glRenderbufferStorage: 'renderbufferStorage',
    glRenderbufferStorageMultisample: 'renderbufferStorageMultisample', glTexStorage3D: 'texStorage3D',
  };
  for (const [name, fn] of Object.entries(actions)) api[name] = (...args) => {
    // Host dispatch also supplies unused integer registers and the guest stack pointer.
    const arity = {activeTexture: 1, generateMipmap: 1, texParameteri: 3, texStorage2D: 5,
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
    const src = bytesAt(ptr, BigInt(length));
    return new ArrayType(src.buffer, src.byteOffset, length / ArrayType.BYTES_PER_ELEMENT);
  }
  return Object.assign(api, {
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
        bytesAt(ptr, BigInt(int(size))));
      return 0n;
    },
    glCompressedTexSubImage3D(target, level, x, y, z, w, h, d, sp) {
      const format = cell(sp, 0).getUint32(0, true), size = cell(sp + 8n, 0).getInt32(0, true);
      const ptr = view(sp + 16n, 8).getBigUint64(0, true);
      gl().compressedTexSubImage3D(enum_(target), int(level), int(x), int(y), int(z), int(w), int(h), int(d),
        format, bytesAt(ptr, BigInt(size)));
      return 0n;
    },
    glTexImage2D(target, level, internal, width, height, border, format, type, sp) {
      const ptr = view(sp, 8).getBigUint64(0, true), g = gl();
      g.texImage2D(enum_(target), int(level), enum_(internal), int(width), int(height), int(border), enum_(format), enum_(type),
        pixelView(g, int(width), int(height), enum_(format), enum_(type), ptr));
      return 0n;
    },
    glTexSubImage2D(target, level, x, y, width, height, format, type, sp) {
      const g = gl(), ptr = view(sp, 8).getBigUint64(0, true);
      g.texSubImage2D(enum_(target), int(level), int(x), int(y), int(width), int(height), enum_(format), enum_(type),
        pixelView(g, int(width), int(height), enum_(format), enum_(type), ptr));
      return 0n;
    },
    glCompressedTexImage2D(target, level, format, width, height, border, size, ptr) {
      gl().compressedTexImage2D(enum_(target), int(level), enum_(format), int(width), int(height), int(border), bytesAt(ptr, size));
      return 0n;
    },
    glCompressedTexSubImage2D(target, level, x, y, width, height, format, size, sp) {
      const ptr = view(sp, 8).getBigUint64(0, true);
      gl().compressedTexSubImage2D(enum_(target), int(level), int(x), int(y), int(width), int(height), enum_(format), bytesAt(ptr, size));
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
        pixelView(g, int(width), int(height), enum_(format), enum_(type), ptr, true)); return 0n;
    },
  });
}
