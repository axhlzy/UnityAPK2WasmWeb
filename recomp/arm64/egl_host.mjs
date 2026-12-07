// EGL display/config/surface handles belong to the guest; the canvas remains browser-owned.
export function createEgl({windows, view, text, proc, onPresent, presentEvery = 60, sharedFences}) {
  const display = 1n, config = 2n;
  const surfaces = new Map(), contexts = new Map(), fences = new Map();
  let next = 3n, current = 0n, draw = 0n, read = 0n, error = 0x3000n;
  const firstFence = 0x100000n;
  const fenceSlot = id => id >= firstFence && id < firstFence + BigInt(sharedFences?.length ?? 0) ?
    Number(id - firstFence) : -1;
  let fenceTimer;
  function serviceFences() {
    for (const [id, {gl, sync}] of fences) {
      const slot = fenceSlot(id), state = Atomics.load(sharedFences, slot);
      if (state === 3) {
        gl.deleteSync(sync);
        fences.delete(id);
        Atomics.store(sharedFences, slot, 0);
      } else if (state === 1 && gl.getSyncParameter(sync, gl.SYNC_STATUS) === gl.SIGNALED) {
        Atomics.compareExchange(sharedFences, slot, 1, 2);
        Atomics.notify(sharedFences, slot);
      }
    }
    fenceTimer = fences.size ? setTimeout(serviceFences, 4) : undefined;
  }
  const fmt = new Map([[0x3024, 8], [0x3023, 8], [0x3022, 8], [0x3021, 8], [0x3025, 24],
    [0x3026, 8], [0x3020, 32], [0x3028, 2], [0x302e, 1], [0x3031, 0], [0x3032, 0],
    [0x3033, 5], [0x3040, 0x44], [0x3042, 0], [0x303f, 0x308e], [0x3027, 0x3038],
    [0x303b, 0], [0x303c, 1], [0x302a, 4096], [0x3029, 4096], [0x302b, 16777216]]);
  const fail = code => { error = BigInt(code); return 0n; };
  const out = (dst, n) => { if (dst) view(dst, 4).setInt32(0, Number(n), true); };
  function attributes(ptr) {
    const values = new Map();
    if (!ptr) return values;
    for (let i = 0n; i < 1024n; i += 8n) {
      const key = view(ptr + i, 4).getInt32(0, true);
      if (key === 0x3038) return values;
      values.set(key, view(ptr + i + 4n, 4).getInt32(0, true));
    }
    throw new Error('unterminated EGL attribute list');
  }
  const browsers = new WeakMap();
  const api = {
    eglGetDisplay: id => id === 0n ? display : fail(0x300c),
    eglInitialize(d, major, minor) {
      if (d !== display) return fail(0x3008);
      out(major, 1); out(minor, 4); return 1n;
    },
    eglGetError() { const result = error; error = 0x3000n; return result; },
    eglQueryString(d, name) {
      if (d !== display) return fail(0x3008);
      const val = {12371: 'ANDWASM', 12372: '1.4', 12373: '', 12429: 'OpenGL_ES'}[Number(name)];
      return val === undefined ? fail(0x300c) : text(val);
    },
    eglChooseConfig(d, attr, dst, size, count) {
      if (d !== display || !count || size < 0n) return fail(d !== display ? 0x3008 : 0x300c);
      let match = true;
      for (const [key, val] of attributes(attr)) {
        if (val === -1) continue;
        if (!fmt.has(key)) return fail(0x3004);
        const actual = fmt.get(key);
        if (key === 0x3033 || key === 0x3040 || key === 0x3042) match &&= (actual & val) === val;
        else if (key === 0x3027 || key === 0x3028 || key === 0x303f || key === 0x302e) match &&= actual === val;
        else match &&= actual >= val;
      }
      out(count, match && (!dst || size) ? 1 : 0);
      if (match && dst && size) view(dst, 8).setBigUint64(0, config, true);
      return 1n;
    },
    eglGetConfigAttrib(d, c, attr, dst) {
      if (d !== display || c !== config) return fail(d !== display ? 0x3008 : 0x3005);
      const val = fmt.get(Number(attr));
      if (val === undefined) return fail(0x3004);
      out(dst, val); return 1n;
    },
    eglCreateWindowSurface(d, c, win) {
      if (d !== display || c !== config) return fail(d !== display ? 0x3008 : 0x3005);
      const canvas = windows.get(win)?.canvas;
      if (!canvas) return fail(0x300b);
      const id = next++;
      surfaces.set(id, {canvas}); return id;
    },
    eglCreatePbufferSurface(d, c, attr) {
      if (d !== display || c !== config) return fail(d !== display ? 0x3008 : 0x3005);
      const opts = attributes(attr), id = next++;
      surfaces.set(id, {canvas: new OffscreenCanvas(opts.get(0x3057) ?? 1, opts.get(0x3056) ?? 1), pbuffer: true});
      return id;
    },
    eglCreateContext(d, c, shared, attr) {
      if (d !== display || c !== config) return fail(d !== display ? 0x3008 : 0x3005);
      if (shared && !contexts.has(shared)) return fail(0x3006);
      const version = attributes(attr).get(0x3098) ?? 1;
      if (version !== 2 && version !== 3) return fail(0x3009);
      const id = next++;
      contexts.set(id, {version, shared, gl: null}); return id;
    },
    eglMakeCurrent(d, a, b, id) {
      if (d !== display) return fail(0x3008);
      if (!(a || b || id)) { current = draw = read = 0n; return 1n; }
      const ctx = contexts.get(id), s = surfaces.get(a);
      if (!ctx || !s || !surfaces.has(b)) return fail(!ctx ? 0x3006 : 0x300d);
      const gl = browsers.get(s.canvas) ?? s.canvas.getContext('webgl2', {alpha: true, depth: true, stencil: true, antialias: false});
      if (!gl || (ctx.gl && ctx.gl !== gl)) return fail(0x3009);
      if (ctx.shared && contexts.get(ctx.shared).gl && contexts.get(ctx.shared).gl !== gl) return fail(0x3009);
      browsers.set(s.canvas, gl);
      ctx.gl = gl; current = id; draw = a; read = b; return 1n;
    },
    eglGetCurrentContext: () => current,
    eglGetCurrentSurface: which => which === 0x3059n ? draw : which === 0x305an ? read : fail(0x300c),
    eglQuerySurface(d, surface, attr, dst) {
      if (d !== display) return fail(0x3008);
      const s = surfaces.get(surface);
      if (!s) return fail(0x300d);
      if (attr !== 0x3057n && attr !== 0x3056n) return fail(0x3004);
      out(dst, attr === 0x3057n ? s.canvas.width : s.canvas.height); return 1n;
    },
    eglDestroyContext(d, id) { return d === display && contexts.delete(id) ? 1n : fail(d === display ? 0x3006 : 0x3008); },
    eglDestroySurface(d, id) { return d === display && surfaces.delete(id) ? 1n : fail(d === display ? 0x300d : 0x3008); },
    eglSwapInterval(d, interval) { return d === display && (interval === 0n || interval === 1n) ? 1n : fail(0x300c); },
    eglSurfaceAttrib(d, id, attr, value) {
      if (d !== display) return fail(0x3008);
      if (!surfaces.has(id)) return fail(0x300d);
      return attr === 0x3093n && value === 0x3095n ? 1n : fail(0x3009); // BUFFER_DESTROYED
    },
    eglPresentationTimeANDROID(d, id, time) {
      if (d !== display) return fail(0x3008);
      const surface = surfaces.get(id);
      if (!surface || surface.pbuffer) return fail(0x300d);
      // EGL accepts a hint, not a deadline; canvas presentation is browser-paced.
      surface.presentationTime = BigInt.asIntN(64, time);
      return 1n;
    },
    eglCreateSyncKHR(d, type, attr) {
      if (d !== display) return fail(0x3008);
      if (type !== 0x30f9n || attributes(attr).size) return fail(0x3004);
      const gl = contexts.get(current)?.gl;
      if (!gl) return fail(0x3009);
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      if (!sync) return fail(0x3003);
      let id;
      if (sharedFences) {
        const slot = sharedFences.findIndex(state => state === 0);
        if (slot < 0) { gl.deleteSync(sync); return fail(0x3003); }
        Atomics.store(sharedFences, slot, 1);
        // Swappy can block this worker in the same Wasm call. WebGL cannot
        // report an asynchronously signaled fence before the event loop yields.
        // Finish the submitted commands before publishing completion to its waiter.
        gl.finish();
        Atomics.store(sharedFences, slot, 2);
        Atomics.notify(sharedFences, slot);
        id = firstFence + BigInt(slot);
        if (fenceTimer === undefined) fenceTimer = setTimeout(serviceFences, 0);
      } else id = next++;
      fences.set(id, {gl, sync});
      return id;
    },
    eglClientWaitSyncKHR(d, id, flags, timeout) {
      if (d !== display) return fail(0x3008);
      if (flags & ~1n) return fail(0x300c);
      const local = fences.get(id), slot = fenceSlot(id);
      if (local) {
        const {gl, sync} = local;
        const limit = gl.getParameter(gl.MAX_CLIENT_WAIT_TIMEOUT_WEBGL);
        const result = gl.clientWaitSync(sync, Number(flags), Math.min(Number(BigInt.asUintN(64, timeout)), limit));
        return result === gl.WAIT_FAILED ? fail(0x300c) : result === gl.TIMEOUT_EXPIRED ? 0x30f5n : 0x30f6n;
      }
      if (slot < 0) return fail(0x300c);
      if (Atomics.load(sharedFences, slot) === 1)
        Atomics.wait(sharedFences, slot, 1, Math.min(Number(BigInt.asUintN(64, timeout)) / 1e6, 0x7fffffff));
      const state = Atomics.load(sharedFences, slot);
      return state === 2 ? 0x30f6n : state === 1 ? 0x30f5n : fail(0x300c);
    },
    eglDestroySyncKHR(d, id) {
      if (d !== display) return fail(0x3008);
      const slot = fenceSlot(id);
      if (slot >= 0) {
        const state = Atomics.load(sharedFences, slot);
        if (state !== 1 && state !== 2) return fail(0x300c);
        Atomics.store(sharedFences, slot, 3);
        Atomics.notify(sharedFences, slot);
        return 1n;
      }
      const fence = fences.get(id);
      if (!fence) return fail(0x300c);
      fence.gl.deleteSync(fence.sync);
      fences.delete(id);
      return 1n;
    },
    eglGetSyncAttribKHR(d, id, key, dst) {
      if (d !== display) return fail(0x3008);
      const fence = fences.get(id);
      if (!fence || !dst) return fail(0x300c);
      const {gl, sync} = fence;
      if (key === 0x30f1n) {
        const slot = fenceSlot(id);
        const signaled = slot >= 0 ? Atomics.load(sharedFences, slot) === 2 :
          gl.getSyncParameter(sync, gl.SYNC_STATUS) === gl.SIGNALED;
        out(dst, signaled ? 0x30f2 : 0x30f3);
      }
      else if (key === 0x30f7n) out(dst, 0x30f9); // EGL_SYNC_TYPE_KHR
      else if (key === 0x30f8n) out(dst, 0x30f0); // EGL_SYNC_CONDITION_KHR
      else return fail(0x3004);
      return 1n;
    },
    eglSwapBuffers(d, id) {
      if (d !== display || !surfaces.has(id) || draw !== id || !current) return fail(0x300d);
      const gl = contexts.get(current).gl;
      gl.flush();
      const surface = surfaces.get(id);
      if (!surface.pbuffer && onPresent) {
        const count = surface.presentCount = (surface.presentCount ?? 0) + 1;
        if (count === 1 || count === 8 || count % presentEvery === 0)
          onPresent(gl, count);
      }
      return 1n;
    },
    eglTerminate(d) {
      if (d !== display) return fail(0x3008);
      clearTimeout(fenceTimer);
      fenceTimer = undefined;
      if (sharedFences) for (const id of fences.keys()) {
        Atomics.store(sharedFences, fenceSlot(id), 0);
        Atomics.notify(sharedFences, fenceSlot(id));
      }
      for (const {gl, sync} of fences.values()) gl.deleteSync(sync);
      fences.clear();
      surfaces.clear(); contexts.clear(); current = draw = read = 0n;
      return 1n;
    },
    eglGetProcAddress: proc,
  };
  return {api, gl: () => contexts.get(current)?.gl};
}
