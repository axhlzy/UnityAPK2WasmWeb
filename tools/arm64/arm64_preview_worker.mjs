import {loadJni} from '../../recomp/arm64/jni_host.mjs';

const build = new URL('../../build/arm64/', import.meta.url);
const playerBuild = 'libunity-player-threaded';
const playerClass = 'com/unity3d/player/UnityPlayer';
const activityPlayerClass = `${playerClass}ForActivityOrService`;
const surfaceClass = 'android/view/Surface';
const renderMethod = 'nativeRender()Z';
const params = new URL(self.location.href).searchParams;
const sampling = params.has('sample');
const renderCalls = {};
const renderOps = [];
const bufferTargets = new WeakMap();
if (sampling) {
  const proto = WebGL2RenderingContext.prototype;
  const textureFormats = new Set();
  for (const [name, index] of [['texStorage2D', 2], ['compressedTexSubImage2D', 6]]) {
    const original = proto[name];
    proto[name] = function (...args) {
      const format = args[index];
      const key = `${name} 0x${format.toString(16)}`;
      if (!textureFormats.has(key)) {
        textureFormats.add(key);
        postMessage({trace: `texture ${key}`});
      }
      return Reflect.apply(original, this, args);
    };
  }
  for (const key of ['clear', 'clearBufferfv', 'clearBufferfi', 'drawArrays', 'drawArraysInstanced',
    'drawElements', 'drawElementsInstanced', 'blitFramebuffer', 'invalidateFramebuffer', 'bindBuffer']) {
    const original = proto[key];
    proto[key] = function (...args) {
      if (key === 'bindBuffer') {
        const [binding, buffer] = args;
        const previous = buffer && bufferTargets.get(buffer);
        if (buffer && !previous) bufferTargets.set(buffer, binding);
        if (args[0] !== this.ELEMENT_ARRAY_BUFFER) return Reflect.apply(original, this, args);
        this.getError();
        const value = Reflect.apply(original, this, args);
        renderOps.push([key, [binding, Boolean(buffer), previous ?? 0], this.getError()]);
        if (renderOps.length > 16) renderOps.shift();
        return value;
      }
      const target = this.getParameter(this.DRAW_FRAMEBUFFER_BINDING) ? 'fbo' : 'default';
      const operation = `${key}:${target}`;
      renderCalls[operation] = (renderCalls[operation] ?? 0) + 1;
      if (target === 'default') this.getError();
      const value = Reflect.apply(original, this, args);
      if (target === 'default') {
        const error = this.getError();
        const data = [key, args, error];
        if (error && key.startsWith('draw')) {
          const p = this.getParameter(this.CURRENT_PROGRAM);
          data.push({program: Boolean(p), linked: p && this.getProgramParameter(p, this.LINK_STATUS),
            element: Boolean(this.getParameter(this.ELEMENT_ARRAY_BUFFER_BINDING)),
            array: Boolean(this.getParameter(this.ARRAY_BUFFER_BINDING)),
            fbo: this.checkFramebufferStatus(this.DRAW_FRAMEBUFFER),
            texture2d: Boolean(this.getParameter(this.TEXTURE_BINDING_2D))});
        }
        renderOps.push(data);
        if (renderOps.length > 16) renderOps.shift();
      }
      return value;
    };
  }
}

async function download(path) {
  const response = await fetch(new URL(path, build));
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return path.endsWith('.json') && !path.startsWith('apk-assets/')
    ? response.json() : response.arrayBuffer();
}

async function compilePlayer() {
  const path = `${playerBuild}.wasm`;
  const response = await fetch(new URL(path, build));
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  const mime = response.headers.get('content-type')?.split(';', 1)[0];
  return mime === 'application/wasm' && WebAssembly.compileStreaming
    ? WebAssembly.compileStreaming(response) : WebAssembly.compile(await response.arrayBuffer());
}

async function loadAssets(backgroundJobs) {
  const [names, bootConfig, apk] = await Promise.all([
    download('apk-assets.json'), download('boot.config'), download('base.apk'),
  ]);
  const files = await Promise.all(names.map(async name => {
    const path = name.split('/').map(encodeURIComponent).join('/');
    return [name, await download(`apk-assets/${path}`)];
  }));
  // Unity's supported launch option changes scheduling, not the physics implementation.
  let config = bootConfig;
  if (params.get('jobs') !== 'apk') {
    let text = new TextDecoder().decode(bootConfig).trimEnd();
    if (Number.isInteger(backgroundJobs) && backgroundJobs >= 1 && backgroundJobs <= 16)
      text = text.replace(/^background-job-worker-count=.*\r?\n?/gm, '').trimEnd() +
        `\nbackground-job-worker-count=${backgroundJobs}`;
    config = new TextEncoder().encode(`${text}\njob-worker-count=0\n`).buffer;
  }
  return new Map([['bin/Data/boot.config', config], ...files, ['/base.apk', apk]]);
}

async function boot(canvas, backgroundJobs) {
  let phase;
  const start = (step, state = 'starting') => {
    phase = step;
    postMessage({state, phase, detail: `${phase}…`});
  };
  const fail = error => postMessage({
    state: 'error', phase, detail: `${phase}: ${error.message ?? error}`, stack: error.stack,
  });

  try {
    start('Loading APK assets and compiling ARM64 WebAssembly', 'loading');
    const [wasm, image, imports, classes, assets] = await Promise.all([
      compilePlayer(), download(`${playerBuild}.img`),
      download(`${playerBuild}.imports.json`), download('classes.json'), loadAssets(backgroundJobs),
    ]);
    start('Instantiating shared ARM64 WebAssembly');
    let traceEnabled = false, traceLeft = 1200;
    let nextCheckpoint = 0;
    const jni = await loadJni(wasm, image, [...classes, surfaceClass], imports, {}, assets,
      {threaded: true, androidActivity: true,
        ...(imports.$apk ?? {packageName: 'local.unitywasm.demo', versionName: '1.0', versionCode: 1}),
        diagnostics: sampling,
        presentEvery: params.has('frames') ? 1 : undefined,
        environment: params.get('gc') === 'off' ? {GC_DONT_GC: '1', GC_DISABLE_INCREMENTAL: '1'} : {},
        trace: sampling ? (name, lr, registers) => {
          if (name === 'checkpoint') {
            if (traceEnabled && performance.now() >= nextCheckpoint) {
              nextCheckpoint = performance.now() + 1000;
              const detail = !imports.$apk && lr === 0x4cd7a4n ? ` registers=${registers()}; delivered=${jni.diagnostics(0xc855e8n, 8).getBigInt64(0, true)}` : '';
              postMessage({trace: `${name} ${lr.toString(16)}${detail}`});
            }
            return;
          }
          if (traceEnabled && traceLeft > 0 &&
              /pthread_kill|pthread_cond|sem_|usleep|syscall|sigaction|abort|egl/.test(name)) {
            --traceLeft;
            postMessage({trace: `${name} ${lr.toString(16)}`});
          }
        } : undefined,
        onPresent: (gl, count) => {
          const width = gl.drawingBufferWidth, height = gl.drawingBufferHeight;
          const presented = {width, height, count};
          traceEnabled = true;
          if (sampling) {
            presented.renderCalls = {...renderCalls};
            if (!imports.$apk && (!imports.$fmod || BigInt(imports.$fmod.info) === 0x8ba46cn)) {
            const read = jni.diagnostics;
            const splash = read(0xc69cc0n, 8).getBigUint64(0, true);
            if (splash) {
              const s = read(splash, 0x68);
              presented.splash = {mode: s.getUint32(8, true), since: s.getFloat64(0x18, true),
                duration: s.getFloat64(0x20, true), skip: s.getUint8(0x61),
                logo: Number(s.getBigUint64(0x58, true))};
            }
            presented.playerStarted = read(0xc82401n, 1).getUint8(0);
            presented.scene = read(0xc82208n, 8).getBigUint64(0, true).toString(16);
            presented.bridge = [0xcb7608n, 0xcb7610n, 0xcb7628n, 0xcb7630n].map(a =>
              read(a, 8).getBigUint64(0, true).toString(16));
            const ticks = read(0xcb4f40n, 0x38);
            const initial = read(0xc73fc0n, 8).getBigUint64(0, true);
            presented.clock = {now: performance.now(), base: initial ? read(initial, 8).getFloat64(0, true) : null,
              mono: ticks.getFloat64(0, true), boot: ticks.getFloat64(8, true),
              drift: ticks.getFloat64(16, true), jitter: ticks.getFloat64(0x28, true)};
            }
            presented.renderOps = renderOps;
            presented.viewport = [...gl.getParameter(gl.VIEWPORT)];
            presented.clearColor = [...gl.getParameter(gl.COLOR_CLEAR_VALUE)];
            presented.colorMask = gl.getParameter(gl.COLOR_WRITEMASK);
            const previous = gl.getParameter(gl.READ_FRAMEBUFFER_BINDING);
            gl.bindFramebuffer(gl.READ_FRAMEBUFFER, null);
            const samples = [];
            const pixel = new Uint8Array(4);
            for (const p of [0.2, 0.5, 0.8]) {
              gl.readPixels(width * p, height * p, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pixel);
              samples.push([...pixel]);
            }
            gl.bindFramebuffer(gl.READ_FRAMEBUFFER, previous);
            presented.samples = samples;
          }
          postMessage({presented});
        },
        onShaderError: shaderError => postMessage({shaderError}),
        onNativeLog: (level, message) => postMessage({nativeLog: {level, message}}),
        verboseNativeLog: sampling,
        onActivityIndicator: busy => postMessage({busy}),
        fmod: {
          // Older profiles carry explicit addresses; APK-only builds use RegisterNatives.
          ...(!imports.$apk || imports.$fmod ? {
            info: BigInt(imports.$fmod?.info ?? 0x8ba46cn),
            mix: BigInt(imports.$fmod?.mix ?? 0x8ba534n),
          } : {}),
          onPcm: (pcm, rate, frames, channels) => postMessage({pcm, rate, frames, channels}, [pcm]),
          onError: error => postMessage({audioError: error.stack ?? String(error)}),
        }});
    start('JNI_OnLoad');
    const version = jni.onLoad();
    if (version !== 0x00010006) throw new Error(`unexpected JNI version ${version}`);

    const lifecycleClass = jni.methods.get(activityPlayerClass)?.has(renderMethod) ? activityPlayerClass : playerClass;
    const player = jni.newObject(lifecycleClass);
    const invoke = (method, ...args) => jni.invokeNative(
      jni.methods.get(lifecycleClass)?.has(method) ? lifecycleClass : playerClass, player, method, ...args);
    const activity = jni.newObject(`${playerClass}Activity`);
    jni.setCurrentActivity(activity, player);
    start('libil2cpp.so JNI_OnLoad');
    jni.initializeLinkedJni('libil2cpp.so');
    const surface = jni.newObject(surfaceClass, canvas);
    const activityInit = 'initJni(Landroid/content/Context;I)V';
    const init = jni.methods.get(playerClass)?.has(activityInit)
      ? [activityInit, [activity, 0n]] // Unity ContextType.ActivityOrService.
      : ['initJni(Landroid/content/Context;)V', [activity]];
    for (const [method, args] of [
      init,
      ['nativeRecreateGfxState(ILandroid/view/Surface;)V', [0n, surface]],
      ['nativeSendSurfaceChangedEvent()V', []],
      ['nativeFocusChanged(Z)V', [1n]],
      ['nativeResume()V', []],
    ]) {
      start(method);
      invoke(method, ...args);
    }

    start(renderMethod);
    let running = false;
    let down = 0n;
    const touches = [];
    self.addEventListener('message', ({data}) => {
      if (data.jniReflection) {
        jni.deliverReflectionCallback(data.jniReflection);
        return;
      }
      if (!running || !data.touch) return;
      if (data.touch.action === 2 && touches.at(-1)?.action === 2) touches[touches.length - 1] = data.touch;
      else touches.push(data.touch);
    });
    function frame() {
      try {
        jni.pollActivityEvents();
        const touch = touches.shift();
        if (touch) {
          if (touch.action === 0) down = jni.uptimeMillis();
          const accepted = jni.injectTouch(player, touch, down);
          if (sampling) postMessage({trace: `touch action=${touch.action}, native=${accepted}`});
        }
        if (BigInt.asUintN(8, invoke(renderMethod)) === 0n) {
          postMessage({state: 'stopped', phase, detail: 'Unity nativeRender returned false; the frame loop stopped.'});
          return;
        }
        if (!running) {
          running = true;
          postMessage({state: 'running', phase, detail: 'Unity nativeRender returned true; the frame loop is running.'});
        }
        requestAnimationFrame(frame);
      } catch (error) {
        fail(error);
      }
    }
    frame();
  } catch (error) {
    fail(error);
  }
}

self.addEventListener('message', ({data}) => boot(data.canvas, data.backgroundJobs), {once: true});
