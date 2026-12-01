const contexts = new WeakMap();
const UTF8 = new TextEncoder();
const i32 = n => Number(BigInt.asIntN(32, n));
const u32 = n => Number(BigInt.asUintN(32, n));
const flag = n => (u32(n) & 255) !== 0;
const result = n => n ? 1n : 0n;

export function glesDrawObjectName(context, object) {
  return object === null ? 0n : contexts.get(context)?.names.get(object);
}

const bufferBindings = new Map([[0x8892, 0x8894], [0x8893, 0x8895], [0x8f36, 0x8f36],
  [0x8f37, 0x8f37], [0x88eb, 0x88ed], [0x88ec, 0x88ef], [0x8a11, 0x8a28], [0x8c8e, 0x8c8f]]);

export function createGlesDraw({gl, view, bytesAt, cstring, f32, reserve, release, onShaderError}) {
  function current() {
    const ctx = gl();
    if (!ctx) throw new Error('GLES draw call without a current context');
    let state = contexts.get(ctx);
    if (!state) {
      state = {
        ctx, names: new WeakMap(),
        shader: new Map(), program: new Map(), buffer: new Map(), vao: new Map(),
        locations: new Map(), nextName: 1n, nextLocation: 0n,
        mapped: new Map(),
      };
      contexts.set(ctx, state);
    }
    return state;
  }
  function register(s, kind, object, extra) {
    if (!object) return 0n;
    const name = s.nextName++;
    s[kind].set(name, {object, ...extra});
    s.names.set(object, name);
    return name;
  }
  function entry(s, kind, raw) {
    const name = BigInt.asUintN(32, raw);
    const item = s[kind].get(name);
    if (!item) throw new Error(`unknown GLES ${kind} name ${name}`);
    return item;
  }
  const boundBuffer = (s, target) => {
    const binding = bufferBindings.get(target);
    return binding === undefined ? null : s.ctx.getParameter(binding);
  };
  function transferBuffer(g, src, dst) {
    const read = g.getParameter(g.COPY_READ_BUFFER_BINDING);
    const write = g.getParameter(g.COPY_WRITE_BUFFER_BINDING);
    try {
      g.bindBuffer(g.COPY_READ_BUFFER, src);
      const size = g.getBufferParameter(g.COPY_READ_BUFFER, g.BUFFER_SIZE);
      const usage = g.getBufferParameter(g.COPY_READ_BUFFER, g.BUFFER_USAGE);
      if (!size) return;
      // WebGL forbids GPU copies between index and non-index buffers.
      const bytes = new Uint8Array(size);
      g.getBufferSubData(g.COPY_READ_BUFFER, 0, bytes);
      g.bindBuffer(g.COPY_WRITE_BUFFER, dst);
      g.bufferData(g.COPY_WRITE_BUFFER, bytes, usage);
    } finally {
      g.bindBuffer(g.COPY_READ_BUFFER, read);
      g.bindBuffer(g.COPY_WRITE_BUFFER, write);
    }
  }
  function bufferFor(s, target, name) {
    if (!u32(name)) return null;
    const g = s.ctx, row = entry(s, 'buffer', name);
    const copy = target === g.COPY_READ_BUFFER || target === g.COPY_WRITE_BUFFER;
    const kind = target === g.ELEMENT_ARRAY_BUFFER ? 'index' : copy ? 'copy' : 'data';
    if (!row.kind || (row.kind === 'copy' && kind === 'data')) row.kind = kind;
    if (copy || row.kind === kind) return row.object;
    if (row.other) return row.other;
    const variant = g.createBuffer();
    if (!variant) throw new Error('could not allocate WebGL buffer variant');
    // Classify before any COPY binding, which would otherwise fix it as non-index.
    const base = kind === 'index' ? g.ELEMENT_ARRAY_BUFFER : g.ARRAY_BUFFER;
    const previous = boundBuffer(s, base);
    g.bindBuffer(base, variant);
    g.bindBuffer(base, previous);
    transferBuffer(g, row.object, variant);
    s.names.set(variant, BigInt(u32(name)));
    if (row.kind === 'copy') {
      // No vertex or uniform bindings refer to the provisional object.
      const old = row.object;
      for (const t of [g.COPY_READ_BUFFER, g.COPY_WRITE_BUFFER])
        if (boundBuffer(s, t) === old) g.bindBuffer(t, variant);
      g.deleteBuffer(old);
      s.names.delete(old);
      row.object = variant;
      row.kind = kind;
    } else {
      row.other = variant;
    }
    return variant;
  }
  function bufferChanged(s, target) {
    const actual = boundBuffer(s, target);
    const row = actual && s.buffer.get(s.names.get(actual));
    if (row?.other) transferBuffer(s.ctx, actual, actual === row.object ? row.other : row.object);
  }
  function mapBuffer(target, offset, size, access) {
    const s = current(), t = u32(target), mode = u32(access), buffer = boundBuffer(s, t);
    if (!buffer || s.mapped.has(buffer) || size <= 0n || offset < 0n || !(mode & 3) ||
        offset + size > BigInt(s.ctx.getBufferParameter(t, s.ctx.BUFFER_SIZE))) return 0n;
    const address = reserve(size);
    if (!address) return 0n;
    try {
      if (mode & 1) s.ctx.getBufferSubData(t, Number(offset), bytesAt(address, size));
      s.mapped.set(buffer, {address, offset, size, mode});
      return address;
    } catch (error) {
      release(address);
      throw error;
    }
  }
  function flushBuffer(target, offset, size) {
    const s = current(), t = u32(target), row = s.mapped.get(boundBuffer(s, t));
    if (row && (row.mode & 16) && offset >= 0n && size > 0n && offset + size <= row.size) {
      s.ctx.bufferSubData(t, Number(row.offset + offset), bytesAt(row.address + offset, size));
      bufferChanged(s, t);
    }
    return 0n;
  }
  function unmapBuffer(target) {
    const s = current(), t = u32(target), buffer = boundBuffer(s, t), row = s.mapped.get(buffer);
    if (!row) return 0n;
    try {
      if ((row.mode & 18) === 2) {
        s.ctx.bufferSubData(t, Number(row.offset), bytesAt(row.address, row.size));
        bufferChanged(s, t);
      }
      return 1n;
    } finally {
      s.mapped.delete(buffer);
      release(row.address);
    }
  }
  function nullable(s, kind, name) {
    return u32(name) === 0 ? null : entry(s, kind, name).object;
  }
  function put(ptr, n) {
    if (ptr) view(ptr, 4).setInt32(0, Number(n), true);
  }
  function writeString(str, max, length, dst) {
    const cap = i32(max);
    if (cap < 0) throw new RangeError('negative GLES text output size');
    let used = 0;
    if (cap > 0) {
      const bytes = bytesAt(dst, BigInt(cap));
      if (str && cap > 1) {
        const payload = bytes.subarray(0, cap - 1);
        if (payload.buffer instanceof SharedArrayBuffer) {
          const scratch = new Uint8Array(Math.min(payload.length, str.length * 3));
          used = UTF8.encodeInto(str, scratch).written;
          payload.set(scratch.subarray(0, used));
        } else {
          used = UTF8.encodeInto(str, payload).written;
        }
      }
      bytes[used] = 0;
    }
    put(length, used);
    return 0n;
  }
  function stringLength(str) {
    return str ? UTF8.encode(str).length + 1 : 0;
  }
  function typedArray(Type, ptr, size) {
    if (size < 0) throw new RangeError('negative GLES data count');
    if (!size) return new Type(0);
    const byteCount = size * Type.BYTES_PER_ELEMENT;
    const bytes = bytesAt(ptr, BigInt(byteCount));
    if (bytes.byteOffset % Type.BYTES_PER_ELEMENT === 0)
      return new Type(bytes.buffer, bytes.byteOffset, size);
    return new Type(bytes.slice().buffer);
  }
  function forgetLocations(s, program) {
    for (const id of program.locationNames.values()) s.locations.delete(id);
    program.locationNames.clear();
  }
  function reapShader(s, shader) {
    if (shader.deleted && !shader.attachments) s.shader.delete(s.names.get(shader.object));
  }
  function reapProgram(s, program) {
    if (!program?.deleted || s.ctx.getParameter(s.ctx.CURRENT_PROGRAM) === program.object) return;
    s.program.delete(s.names.get(program.object));
    forgetLocations(s, program);
    for (const shader of program.shaders) {
      shader.attachments--;
      reapShader(s, shader);
    }
  }
  function location(s, raw) {
    const name = BigInt(i32(raw));
    if (name === -1n) return null;
    const loc = s.locations.get(name);
    if (!loc) throw new Error(`unknown GLES uniform location ${name}`);
    return loc;
  }
  const command = (method, convert) => (...args) => {
    const s = current();
    s.ctx[method](...convert(s, ...args));
    return 0n;
  };
  const api = {
    glCreateShader(type) {
      const s = current();
      return register(s, 'shader', s.ctx.createShader(u32(type)), {attachments: 0, deleted: false});
    },
    glCreateProgram() {
      const s = current();
      return register(s, 'program', s.ctx.createProgram(), {locationNames: new Map(), shaders: new Set(), deleted: false});
    },
    glShaderSource(name, count, strings, lengths) {
      const s = current(), shader = entry(s, 'shader', name);
      const n = i32(count);
      if (n < 0) throw new RangeError('negative GLES shader source count');
      const pointers = n ? view(strings, n * 8) : null;
      const sizes = lengths && n ? view(lengths, n * 4) : null;
      const decoder = new TextDecoder();
      let source = '';
      for (let i = 0; i < n; i++) {
        const ptr = pointers.getBigUint64(i * 8, true);
        const size = sizes ? sizes.getInt32(i * 4, true) : -1;
        if (size < 0) source += decoder.decode() + cstring(ptr, -1, 1024 * 1024);
        else if (size) source += decoder.decode(bytesAt(ptr, BigInt(size)), {stream: true});
      }
      s.ctx.shaderSource(shader.object, source + decoder.decode());
      return 0n;
    },
    glCompileShader: command('compileShader', (s, shader) => [entry(s, 'shader', shader).object]),
    glAttachShader(program, shader) {
      const s = current(), p = entry(s, 'program', program), sh = entry(s, 'shader', shader);
      s.ctx.attachShader(p.object, sh.object);
      if (!p.shaders.has(sh) && s.ctx.getAttachedShaders(p.object)?.includes(sh.object)) {
        p.shaders.add(sh);
        sh.attachments++;
      }
      return 0n;
    },
    glDetachShader(program, shader) {
      const s = current(), p = entry(s, 'program', program), sh = entry(s, 'shader', shader);
      s.ctx.detachShader(p.object, sh.object);
      if (p.shaders.delete(sh)) {
        sh.attachments--;
        reapShader(s, sh);
      }
      return 0n;
    },
    glBindAttribLocation: command('bindAttribLocation', (s, p, index, name) => [entry(s, 'program', p).object, u32(index), cstring(name)]),
    glTransformFeedbackVaryings(program, count, names, mode) {
      const s = current(), n = i32(count);
      if (n < 0) throw new RangeError('negative GLES varying count');
      const list = new Array(n);
      if (n) {
        const ptrs = view(names, n * 8);
        for (let i = 0; i < n; i++) list[i] = cstring(ptrs.getBigUint64(i * 8, true));
      }
      s.ctx.transformFeedbackVaryings(entry(s, 'program', program).object, list, u32(mode));
      return 0n;
    },
    glLinkProgram(program) {
      const s = current(), p = entry(s, 'program', program);
      s.ctx.linkProgram(p.object);
      forgetLocations(s, p);
      return 0n;
    },
    glValidateProgram: command('validateProgram', (s, program) => [entry(s, 'program', program).object]),
    glUseProgram(program) {
      const s = current(), ctx = s.ctx;
      const previous = s.program.get(s.names.get(ctx.getParameter(ctx.CURRENT_PROGRAM)));
      ctx.useProgram(nullable(s, 'program', program));
      reapProgram(s, previous);
      return 0n;
    },
    glDeleteShader(shader) {
      const s = current(), sh = s.shader.get(BigInt(u32(shader)));
      if (sh && !sh.deleted) {
        s.ctx.deleteShader(sh.object);
        sh.deleted = true;
        reapShader(s, sh);
      }
      return 0n;
    },
    glDeleteProgram(program) {
      const s = current(), p = s.program.get(BigInt(u32(program)));
      if (p && !p.deleted) {
        s.ctx.deleteProgram(p.object);
        p.deleted = true;
        reapProgram(s, p);
      }
      return 0n;
    },
    glIsShader: name => result(current().shader.has(BigInt(u32(name)))),
    glIsProgram: name => result(current().program.has(BigInt(u32(name)))),
    glGetShaderiv(shader, pname, dst) {
      const s = current(), sh = entry(s, 'shader', shader), p = u32(pname), ctx = s.ctx;
      const value = p === 0x8b84 ? stringLength(ctx.getShaderInfoLog(sh.object)) :
        p === 0x8b88 ? stringLength(ctx.getShaderSource(sh.object)) :
        p === 0x8b80 ? sh.deleted : ctx.getShaderParameter(sh.object, p);
      if (p === ctx.COMPILE_STATUS && value === false && !sh.reportedFailure) {
        sh.reportedFailure = true;
        onShaderError?.(ctx.getShaderInfoLog(sh.object));
      }
      if (value !== null) put(dst, value);
      return 0n;
    },
    glGetProgramiv(program, pname, dst) {
      const s = current(), pr = entry(s, 'program', program), p = u32(pname), ctx = s.ctx;
      let value;
      if (p === 0x8b84) value = stringLength(ctx.getProgramInfoLog(pr.object));
      else if (p === 0x8b80) value = pr.deleted;
      else if (p === 0x8b85) value = pr.shaders.size;
      else if (p === 0x8b87 || p === 0x8b8a || p === 0x8c76 || p === 0x8a35) {
        const [countEnum, getter] = p === 0x8b87 ? [ctx.ACTIVE_UNIFORMS, 'getActiveUniform'] :
          p === 0x8b8a ? [ctx.ACTIVE_ATTRIBUTES, 'getActiveAttrib'] :
          p === 0x8c76 ? [ctx.TRANSFORM_FEEDBACK_VARYINGS, 'getTransformFeedbackVarying'] :
          [ctx.ACTIVE_UNIFORM_BLOCKS, 'getActiveUniformBlockName'];
        const count = ctx.getProgramParameter(pr.object, countEnum);
        value = 0;
        for (let i = 0; i < count; i++) {
          const info = ctx[getter](pr.object, i);
          value = Math.max(value, stringLength(typeof info === 'string' ? info : info?.name));
        }
      } else value = ctx.getProgramParameter(pr.object, p);
      if (p === ctx.LINK_STATUS && value === false && !pr.reportedFailure) {
        pr.reportedFailure = true;
        onShaderError?.(ctx.getProgramInfoLog(pr.object));
      }
      if (value !== null) put(dst, value);
      return 0n;
    },
    glGetAttachedShaders(program, max, count, dst) {
      const s = current(), p = entry(s, 'program', program), cap = i32(max);
      if (cap < 0) throw new RangeError('negative GLES shader output count');
      const n = Math.min(cap, p.shaders.size);
      if (n) {
        const out = view(dst, n * 4);
        let i = 0;
        for (const sh of p.shaders) {
          if (i === n) break;
          out.setUint32(i++ * 4, Number(s.names.get(sh.object)), true);
        }
      }
      put(count, n);
      return 0n;
    },
    glGetAttribLocation(program, name) {
      const s = current();
      return BigInt(s.ctx.getAttribLocation(entry(s, 'program', program).object, cstring(name)));
    },
    glGetFragDataLocation(program, name) {
      const s = current();
      return BigInt(s.ctx.getFragDataLocation(entry(s, 'program', program).object, cstring(name)));
    },
    glGetUniformLocation(program, name) {
      const s = current(), p = entry(s, 'program', program), key = cstring(name);
      let id = p.locationNames.get(key);
      if (id !== undefined) return id;
      const loc = s.ctx.getUniformLocation(p.object, key);
      if (!loc) return -1n;
      const alias = key.endsWith('[0]') ? key.slice(0, -3) : `${key}[0]`;
      id = p.locationNames.get(alias);
      if (id === undefined) {
        id = s.nextLocation++;
        s.locations.set(id, loc);
      }
      p.locationNames.set(key, id);
      return id;
    },
    glGetUniformBlockIndex(program, name) {
      const s = current();
      return BigInt(s.ctx.getUniformBlockIndex(entry(s, 'program', program).object, cstring(name)));
    },
    glUniformBlockBinding: command('uniformBlockBinding', (s, p, index, binding) => [entry(s, 'program', p).object, u32(index), u32(binding)]),
    glGetUniformIndices(program, count, names, dst) {
      const s = current(), n = i32(count);
      if (n < 0) throw new RangeError('negative GLES uniform index count');
      if (!n) return 0n;
      const ptrs = view(names, n * 8), list = new Array(n);
      for (let i = 0; i < n; i++) list[i] = cstring(ptrs.getBigUint64(i * 8, true));
      const indices = s.ctx.getUniformIndices(entry(s, 'program', program).object, list);
      if (indices) {
        const out = view(dst, n * 4);
        for (let i = 0; i < n; i++) out.setUint32(i * 4, indices[i], true);
      }
      return 0n;
    },
    glGetShaderPrecisionFormat(shaderType, precisionType, range, precision) {
      const info = current().ctx.getShaderPrecisionFormat(u32(shaderType), u32(precisionType));
      if (info) {
        const out = view(range, 8);
        out.setInt32(0, info.rangeMin, true);
        out.setInt32(4, info.rangeMax, true);
        put(precision, info.precision);
      }
      return 0n;
    },
    glGetActiveUniformsiv(program, count, indices, pname, dst) {
      const s = current(), p = entry(s, 'program', program).object, n = i32(count);
      const items = typedArray(Uint32Array, indices, n);
      if (!n) return 0n;
      if (u32(pname) === 0x8a39) { // UNIFORM_NAME_LENGTH is not a WebGL query.
        const out = view(dst, n * 4);
        for (let i = 0; i < n; i++) {
          const info = s.ctx.getActiveUniform(p, items[i]);
          if (!info) return 0n;
          out.setInt32(i * 4, stringLength(info.name), true);
        }
        return 0n;
      }
      const values = s.ctx.getActiveUniforms(p, items, u32(pname));
      if (values) writeValues(dst, values, 'setInt32');
      return 0n;
    },
    glGetActiveUniformBlockiv(program, index, pname, dst) {
      const s = current(), p = entry(s, 'program', program).object, i = u32(index);
      if (u32(pname) === 0x8a41) { // UNIFORM_BLOCK_NAME_LENGTH
        const name = s.ctx.getActiveUniformBlockName(p, i);
        if (name !== null) put(dst, stringLength(name));
        return 0n;
      }
      const values = s.ctx.getActiveUniformBlockParameter(p, i, u32(pname));
      if (values !== null) writeValues(dst, values, 'setInt32');
      return 0n;
    },
    glGetActiveUniformBlockName(program, index, max, length, dst) {
      const s = current();
      const name = s.ctx.getActiveUniformBlockName(entry(s, 'program', program).object, u32(index));
      return name === null ? 0n : writeString(name, max, length, dst);
    },
    glBindBuffer: command('bindBuffer', (s, target, name) => [u32(target), bufferFor(s, u32(target), name)]),
    glBindBufferBase: command('bindBufferBase', (s, target, index, name) => [u32(target), u32(index), bufferFor(s, u32(target), name)]),
    glBindBufferRange: command('bindBufferRange', (s, target, index, name, offset, size) => [u32(target), u32(index), bufferFor(s, u32(target), name), Number(offset), Number(size)]),
    glBufferData(target, size, ptr, usage) {
      const s = current(), t = u32(target);
      s.ctx.bufferData(t, ptr && size >= 0n ? bytesAt(ptr, size) : Number(size), u32(usage));
      bufferChanged(s, t);
      return 0n;
    },
    glBufferSubData(target, offset, size, ptr) {
      const s = current(), t = u32(target);
      s.ctx.bufferSubData(t, Number(offset), bytesAt(ptr, size));
      bufferChanged(s, t);
      return 0n;
    },
    glCopyBufferSubData(readTarget, writeTarget, readOffset, writeOffset, size) {
      const s = current(), t = u32(writeTarget);
      s.ctx.copyBufferSubData(u32(readTarget), t, Number(readOffset), Number(writeOffset), Number(size));
      bufferChanged(s, t);
      return 0n;
    },
    glMapBufferRange: mapBuffer,
    glMapBufferRangeEXT: mapBuffer,
    glFlushMappedBufferRange: flushBuffer,
    glFlushMappedBufferRangeEXT: flushBuffer,
    glUnmapBuffer: unmapBuffer,
    glUnmapBufferOES: unmapBuffer,
    glGetBufferParameteriv: getBufferParameter('setInt32'),
    glGetBufferParameteri64v: getBufferParameter('setBigInt64'),
    glBindVertexArray: command('bindVertexArray', (s, name) => [nullable(s, 'vao', name)]),
    glEnableVertexAttribArray: command('enableVertexAttribArray', (_s, index) => [u32(index)]),
    glDisableVertexAttribArray: command('disableVertexAttribArray', (_s, index) => [u32(index)]),
    glVertexAttribPointer: command('vertexAttribPointer', (s, index, size, type, normalized, stride, offset) =>
      [u32(index), i32(size), u32(type), flag(normalized), i32(stride), arrayBufferOffset(s, offset)]),
    glVertexAttribIPointer: command('vertexAttribIPointer', (s, index, size, type, stride, offset) =>
      [u32(index), i32(size), u32(type), i32(stride), arrayBufferOffset(s, offset)]),
    glVertexAttribDivisor: command('vertexAttribDivisor', (_s, index, divisor) => [u32(index), u32(divisor)]),
    glGetVertexAttribiv: getVertexAttrib('setInt32', true),
    glGetVertexAttribfv: getVertexAttrib('setFloat32', false),
    glGetVertexAttribIiv: getVertexAttrib('setInt32', false),
    glGetVertexAttribIuiv: getVertexAttrib('setUint32', false),
    glGetVertexAttribPointerv(index, pname, dst) {
      const s = current();
      view(dst, 8).setBigUint64(0, BigInt(s.ctx.getVertexAttribOffset(u32(index), u32(pname))), true);
      return 0n;
    },
    glDrawArrays: command('drawArrays', (_s, mode, first, count) => [u32(mode), i32(first), i32(count)]),
    glDrawArraysInstanced: command('drawArraysInstanced', (_s, mode, first, count, instances) => [u32(mode), i32(first), i32(count), i32(instances)]),
    glDrawElements: command('drawElements', (s, mode, count, type, offset) =>
      [u32(mode), i32(count), u32(type), elementBufferOffset(s, offset)]),
    glDrawElementsInstanced: command('drawElementsInstanced', (s, mode, count, type, offset, instances) =>
      [u32(mode), i32(count), u32(type), elementBufferOffset(s, offset), i32(instances)]),
    glDrawRangeElements: command('drawRangeElements', (s, mode, start, end, count, type, offset) =>
      [u32(mode), u32(start), u32(end), i32(count), u32(type), elementBufferOffset(s, offset)]),
  };

  function arrayBufferOffset(s, offset) {
    if (offset && !s.ctx.getParameter(s.ctx.ARRAY_BUFFER_BINDING))
      throw new Error('GLES client-side vertex arrays are not supported by WebGL2');
    return Number(offset);
  }
  function elementBufferOffset(s, offset) {
    if (offset && !s.ctx.getParameter(s.ctx.ELEMENT_ARRAY_BUFFER_BINDING))
      throw new Error('GLES client-side indices are not supported by WebGL2');
    return Number(offset);
  }
  function writeValues(dst, values, setter, round = false) {
    if (typeof values === 'number' || typeof values === 'boolean') {
      view(dst, 4)[setter](0, round ? Math.round(values) : Number(values), true);
    } else {
      const out = view(dst, values.length * 4);
      for (let i = 0; i < values.length; i++) out[setter](i * 4, round ? Math.round(values[i]) : Number(values[i]), true);
    }
  }
  function getBufferParameter(setter) {
    return (target, pname, dst) => {
      const value = current().ctx.getBufferParameter(u32(target), u32(pname));
      if (value !== null) {
        if (setter === 'setBigInt64') view(dst, 8).setBigInt64(0, BigInt(value), true);
        else put(dst, value);
      }
      return 0n;
    };
  }
  function getVertexAttrib(setter, round) {
    return (index, pname, dst) => {
      const s = current(), p = u32(pname);
      let value = s.ctx.getVertexAttrib(u32(index), p);
      if (p === s.ctx.VERTEX_ATTRIB_ARRAY_BUFFER_BINDING) {
        const name = glesDrawObjectName(s.ctx, value);
        if (name === undefined) throw new Error('unknown WebGL vertex attribute buffer');
        value = Number(name);
      }
      if (value !== null) writeValues(dst, value, setter, round);
      return 0n;
    };
  }
  for (const [suffix, kind, create, remove, is] of [
    ['Buffers', 'buffer', 'createBuffer', 'deleteBuffer', 'isBuffer'],
    ['VertexArrays', 'vao', 'createVertexArray', 'deleteVertexArray', 'isVertexArray'],
  ]) {
    api[`glGen${suffix}`] = (count, dst) => {
      const s = current(), n = i32(count);
      if (n < 0) throw new RangeError('negative GLES object count');
      if (n) {
        const names = view(dst, n * 4);
        for (let i = 0; i < n; i++) names.setUint32(i * 4, Number(register(s, kind, s.ctx[create]())), true);
      }
      return 0n;
    };
    api[`glDelete${suffix}`] = (count, src) => {
      const s = current(), n = i32(count);
      if (n < 0) throw new RangeError('negative GLES object count');
      if (n) {
        const names = view(src, n * 4);
        for (let i = 0; i < n; i++) {
          const name = BigInt(names.getUint32(i * 4, true)), obj = s[kind].get(name);
          if (obj) {
            s.ctx[remove](obj.object);
            if (obj.other) s.ctx[remove](obj.other);
            s[kind].delete(name);
          }
        }
      }
      return 0n;
    };
    api[`gl${is[0].toUpperCase()}${is.slice(1)}`] = name => {
      const s = current(), item = s[kind].get(BigInt(u32(name)));
      return result(item && s.ctx[is](item.object));
    };
  }
  for (const [suffix, kind, method] of [
    ['ShaderInfoLog', 'shader', 'getShaderInfoLog'],
    ['ProgramInfoLog', 'program', 'getProgramInfoLog'],
    ['ShaderSource', 'shader', 'getShaderSource'],
  ]) {
    api[`glGet${suffix}`] = (name, max, length, dst) => {
      const s = current();
      return writeString(s.ctx[method](entry(s, kind, name).object), max, length, dst);
    };
  }
  for (const [suffix, method] of [['ActiveAttrib', 'getActiveAttrib'], ['ActiveUniform', 'getActiveUniform'], ['TransformFeedbackVarying', 'getTransformFeedbackVarying']]) {
    api[`glGet${suffix}`] = (program, index, max, length, size, type, dst) => {
      const s = current();
      const info = s.ctx[method](entry(s, 'program', program).object, u32(index));
      if (info) {
        writeString(info.name, max, length, dst);
        put(size, info.size);
        put(type, info.type);
      }
      return 0n;
    };
  }
  for (const [suffix, setter] of [['fv', 'setFloat32'], ['iv', 'setInt32'], ['uiv', 'setUint32']]) {
    api[`glGetUniform${suffix}`] = (program, id, dst) => {
      const s = current(), loc = location(s, id);
      if (!loc) throw new Error('cannot query GLES uniform location -1');
      const values = s.ctx.getUniform(entry(s, 'program', program).object, loc);
      if (values !== null) writeValues(dst, values, setter);
      return 0n;
    };
  }
  for (let n = 1; n <= 4; n++) {
    for (const [suffix, Type, convert] of [['f', Float32Array, (_arg, i) => f32(i)], ['i', Int32Array, i32], ['ui', Uint32Array, u32]]) {
      const method = `uniform${n}${suffix}`;
      api[`glUniform${n}${suffix}`] = (id, ...args) => {
        const s = current(), loc = location(s, id);
        if (loc) {
          const values = new Array(n);
          for (let i = 0; i < n; i++) values[i] = convert(args[i], i);
          s.ctx[method](loc, ...values);
        }
        return 0n;
      };
      api[`glUniform${n}${suffix}v`] = (id, count, ptr) => {
        const s = current(), loc = location(s, id), instances = i32(count);
        if (loc && instances !== 0) s.ctx[`${method}v`](loc, typedArray(Type, ptr, n * instances));
        return 0n;
      };
    }
    api[`glVertexAttrib${n}f`] = (index) => {
      const s = current(), values = new Array(n);
      for (let i = 0; i < n; i++) values[i] = f32(i);
      s.ctx[`vertexAttrib${n}f`](u32(index), ...values);
      return 0n;
    };
    api[`glVertexAttrib${n}fv`] = command(`vertexAttrib${n}fv`, (_s, index, ptr) => [u32(index), typedArray(Float32Array, ptr, n)]);
  }
  for (const suffix of ['i', 'ui']) {
    const convert = suffix === 'i' ? i32 : u32, Type = suffix === 'i' ? Int32Array : Uint32Array;
    api[`glVertexAttribI4${suffix}`] = command(`vertexAttribI4${suffix}`, (_s, index, x, y, z, w) => [u32(index), convert(x), convert(y), convert(z), convert(w)]);
    api[`glVertexAttribI4${suffix}v`] = command(`vertexAttribI4${suffix}v`, (_s, index, ptr) => [u32(index), typedArray(Type, ptr, 4)]);
  }
  for (let columns = 2; columns <= 4; columns++) {
    for (let rows = 2; rows <= 4; rows++) {
      const shape = columns === rows ? columns : `${columns}x${rows}`;
      api[`glUniformMatrix${shape}fv`] = (id, count, transpose, ptr) => {
        const s = current(), loc = location(s, id), instances = i32(count);
        if (loc && instances !== 0) s.ctx[`uniformMatrix${shape}fv`](loc, flag(transpose), typedArray(Float32Array, ptr, rows * columns * instances));
        return 0n;
      };
    }
  }
  for (const suffix of ['BindVertexArray', 'GenVertexArrays', 'DeleteVertexArrays', 'IsVertexArray'])
    api[`gl${suffix}OES`] = api[`gl${suffix}`];
  for (const suffix of ['DrawArraysInstanced', 'DrawElementsInstanced', 'VertexAttribDivisor']) {
    api[`gl${suffix}ANGLE`] = api[`gl${suffix}`];
    api[`gl${suffix}EXT`] = api[`gl${suffix}`];
  }
  return api;
}
