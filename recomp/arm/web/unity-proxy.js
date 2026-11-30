// Emscripten 3.1.x FULL_ES3 keeps client-array caches on the WebGL owner.
// A worker's proxy context doesn't own those caches or need to rotate them.
if (typeof GL !== 'undefined' && GL.newRenderingFrameStarted) {
  const beginFrame = GL.newRenderingFrameStarted;
  GL.newRenderingFrameStarted = function () {
    if (GL.currentContext && GL.currentContext.tempVertexBufferCounters2) {
      beginFrame.call(this);
    }
  };
}

// The legacy offscreen backbuffer only attaches DEPTH_COMPONENT16. Unity
// requests a depth/stencil EGL configuration; provide the actual attachment.
if (typeof GL !== 'undefined' && GL.createOffscreenFramebuffer) {
  const create = GL.createOffscreenFramebuffer;
  const resize = GL.resizeOffscreenFramebuffer;
  function depthStencil(context) {
    const gl = context.GLctx;
    const previous = gl.getParameter(gl.RENDERBUFFER_BINDING);
    gl.bindRenderbuffer(gl.RENDERBUFFER, context.defaultDepthTarget);
    gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH24_STENCIL8,
                           gl.drawingBufferWidth, gl.drawingBufferHeight);
    gl.bindRenderbuffer(gl.RENDERBUFFER, previous);
  }
  GL.createOffscreenFramebuffer = function (context) {
    create.call(this, context);
    const gl = context.GLctx;
    if (!gl.getContextAttributes().stencil || !gl.DEPTH24_STENCIL8) return;
    const previous = gl.getParameter(gl.FRAMEBUFFER_BINDING);
    gl.bindFramebuffer(gl.FRAMEBUFFER, context.defaultFbo);
    depthStencil(context);
    gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, null);
    gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_STENCIL_ATTACHMENT,
                               gl.RENDERBUFFER, context.defaultDepthTarget);
    context.unityDepthStencil = true;
    gl.bindFramebuffer(gl.FRAMEBUFFER, previous);
  };
  GL.resizeOffscreenFramebuffer = function (context) {
    resize.call(this, context);
    if (context.unityDepthStencil) depthStencil(context);
  };
}

// Unity uploads an index buffer through COPY_WRITE_BUFFER before its first
// ELEMENT_ARRAY_BUFFER bind. WebGL fixes a buffer's kind on its first bind.
// Promote copy-first buffers only once, when Unity first uses them as indices.
if (typeof GL !== 'undefined' && GL.registerContext) {
  const register = GL.registerContext;
  GL.registerContext = function (gl, attributes) {
    const handle = register.call(this, gl, attributes);
    if (!gl || !gl.getBufferSubData) return handle;
    const bind = gl.bindBuffer.bind(gl);
    const firstTarget = new WeakMap();
    gl.bindBuffer = function (target, buffer) {
      if (!buffer) return bind(target, null);
      const first = firstTarget.get(buffer);
      if (first === undefined) firstTarget.set(buffer, target);
      const name = buffer.name;
      if (target !== gl.ELEMENT_ARRAY_BUFFER || !name ||
          (first !== gl.COPY_WRITE_BUFFER && first !== gl.COPY_READ_BUFFER)) {
        return bind(target, buffer);
      }
      const read = gl.getParameter(gl.COPY_READ_BUFFER_BINDING);
      const write = gl.getParameter(gl.COPY_WRITE_BUFFER_BINDING);
      bind(gl.COPY_READ_BUFFER, buffer);
      const data = new Uint8Array(gl.getBufferParameter(gl.COPY_READ_BUFFER, gl.BUFFER_SIZE));
      const usage = gl.getBufferParameter(gl.COPY_READ_BUFFER, gl.BUFFER_USAGE);
      if (data.length) gl.getBufferSubData(gl.COPY_READ_BUFFER, 0, data);
      const index = gl.createBuffer();
      index.name = name;
      firstTarget.set(index, target);
      bind(target, index);
      gl.bufferData(target, data, usage);
      bind(gl.COPY_READ_BUFFER, read === buffer ? index : read);
      if (write === buffer) bind(gl.COPY_WRITE_BUFFER, index);
      GL.buffers[name] = index;
      gl.deleteBuffer(buffer);
    };
    return handle;
  };
}

// A failed Unity worker can leave other guest workers waiting on its locks.
if (typeof window !== 'undefined' && typeof PThread !== 'undefined') {
  Module.onGuestFailure = () => queueMicrotask(() => PThread.terminateAllThreads());
  Module.onAbort = Module.onGuestFailure;
}
if (typeof ENVIRONMENT_IS_PTHREAD !== 'undefined' && ENVIRONMENT_IS_PTHREAD) {
  // Worker.onerror on the browser thread normally loses the Wasm stack.
  self.addEventListener('error', (event) => {
    if (event.error && event.error.stack)
      self.postMessage({cmd: 'printErr', text: '[worker stack] ' + event.error.stack});
  });
}
