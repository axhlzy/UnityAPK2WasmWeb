import {loadJni} from './jni_host.mjs';
import {makeCooperativeThreads} from './cooperative_threads.mjs';

const post = value => worker.postMessage(value);
const message = error => error.stack || String(error);
let receiveTouch;
const pendingHttp = new Map();
let requestId = 0;
function requestConfig(url) {
  const id = ++requestId;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingHttp.delete(id);
      reject(new Error('Douyin HTTP bridge timed out'));
    }, 13000);
    pendingHttp.set(id, reply => {
      clearTimeout(timer);
      if (reply.error) reject(new Error(reply.error));
      else resolve(reply);
    });
    post({http: {id, url}});
  });
}

// Blocking the only JS Worker also blocks every coroutine that could wake it.
const nativeWait = Atomics.wait;
Atomics.wait = (cell, index, expected, timeout) => {
  const status = nativeWait(cell, index, expected, 0);
  if (status === 'not-equal' || timeout <= 0) return status;
  throw new Error('blocking Atomics.wait on the only Douyin Worker');
};

async function boot({path, image, imports, classes, entries, frameBuffer, width, height}) {
  const memory = new TTWebAssembly.Memory({initial: 2048, maximum: 65536, shared: true});
  const scheduler = makeCooperativeThreads(memory);
  const canvas = new OffscreenCanvas(width, height);
  const frame = new Int32Array(frameBuffer, 0, 1);
  const framebuffer = new Uint8Array(frameBuffer, 4);
  const pixels = new Uint8Array(framebuffer.length);
  const stride = width * 4;
  const surfaceClass = 'android/view/Surface';
  const playerClass = 'com/unity3d/player/UnityPlayer';
  const render = 'nativeRender()Z';
  const checkpoint = phase => post({phase});
  let jni, phase = '编译共享版 Unity Wasm';
  let stopped = false;
  function fail(error) {
    if (stopped) return;
    stopped = true;
    post({error: `${phase}: ${message(error)}`});
  }
  const onNativeLog = (level, text) => post({nativeLog: {level, text}});
  Error.stackTraceLimit = 128;
  let presented = false;
  const activeWaits = new Map();
  let signalSlots;
  const makeContinuation = label => {
    const recorded = new Set();
    return scheduler.continuation((capture, pending, [token, address]) => {
      const name = imports[token.toString(16)] ?? token.toString(16);
      activeWaits.set(label, name);
      const clear = () => { if (activeWaits.get(label) === name) activeWaits.delete(label); };
      void pending.then(clear, clear);
      if (recorded.size >= 24) return;
      const stack = capture();
      const signature = stack.match(/wasm-function\[\d+\]/g)?.join(',') ?? stack;
      if (label === 1) {
        const where = `address=0x${address.toString(16)}`;
        const timer = setTimeout(() => {
          if (stopped || presented) return;
          const owner = name.startsWith('pthread_mutex_') ? (jni.diagnostics(address + 4n, 4).getUint32(0, true) & 0x7fffffff) : null;
          const pendingSignals = [];
          if (signalSlots) for (const [id, bits] of signalSlots.entries()) if (bits) pendingSignals.push([id, bits.toString(16)]);
          onNativeLog('warn', `[pthread stalled] ${name} ${where} owner=${owner} ownerWait=${activeWaits.get(owner)} signals=${JSON.stringify(pendingSignals)}`);
        }, 3000);
        void pending.then(() => clearTimeout(timer), () => clearTimeout(timer));
      }
      if (recorded.has(signature)) return;
      recorded.add(signature);
      onNativeLog('info', `[pthread wait ${label}-${recorded.size}] ${stack}`);
    });
  };
  checkpoint(phase);
  const module = await TTWebAssembly.compile(path);
  const instantiate = (_, host) => new TTWebAssembly.Instance(module, host);
  const fmod = {
    onPcm: (pcm, rate, frames, channels) => post({pcm, rate, frames, channels}),
    onError: error => post({audioError: message(error)}),
  };
  const signalReceivers = new Map();
  const signalThread = id => queueMicrotask(() => {
    try { void signalReceivers.get(id)?.()?.catch?.(fail); }
    catch (error) { fail(error); }
  });
  const javaHeap = {objects: new Map(), globalRefs: new Map(), weakRefs: new Map()};
  const options = {memory, instantiate, onNativeLog, spawnThread, fmod, signalThread, javaHeap,
    oilHttp: {requests: new Map(), handlers: new Map(), request: requestConfig},
    postReflectionCallback: value => jni?.deliverReflectionCallback(value)};

  function spawnThread(payload, onMessage) {
    const {controls, keyDefinitions, signals, signalMask, recordOffset, imports, classes, assets,
      assetFdStorage, methodHeads, clockOrigin, thread, looper} = payload;
    signalSlots = signals.pending;
    const continuation = makeContinuation(thread.id);
    const inbox = [];
    let port;
    onNativeLog('log', `[pthread] launch ${thread.id} ${looper ? 'Java Looper' : `0x${thread.entry.toString(16)}`}`);
    void (async () => {
      let exit = 1;
      try {
        const child = await loadJni(path, null, classes, imports, {}, assets, {
          ...options, controls, keyDefinitions, signals, signalMask, assetFdStorage, methodHeads,
          clockOrigin, thread, continuation,
        });
        signalReceivers.set(thread.id, child.deliverParkedSignals);
        if (looper) {
          port = {};
          const done = child.runLooper(port, looper);
          for (const data of inbox) port.onmessage({data});
          inbox.length = 0;
          await done;
        } else {
          const result = await child.runThread();
          new DataView(memory.buffer, recordOffset + 8, 8).setBigUint64(0, result, true);
        }
      } catch (error) {
        exit = -1;
        Atomics.store(controls, 4, 1);
        fail(error);
      } finally {
        signalReceivers.delete(thread.id);
        continuation.dispose();
        Atomics.store(new Int32Array(memory.buffer, recordOffset + 16, 1), 0, 0);
        const status = new Int32Array(memory.buffer, recordOffset, 1);
        Atomics.store(status, 0, exit);
        scheduler.notify(status, 0);
        onMessage({exited: true});
      }
    })();
    return {postMessage(data) { if (port) port.onmessage({data}); else inbox.push(data); }};
  }

  function onPresent(gl, count) {
    if (Atomics.load(frame, 0) !== 0) return;
    const previous = gl.getParameter(gl.READ_FRAMEBUFFER_BINDING);
    gl.bindFramebuffer(gl.READ_FRAMEBUFFER, null);
    gl.readPixels(0, 0, width, height, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
    gl.bindFramebuffer(gl.READ_FRAMEBUFFER, previous);
    for (let y = 0; y < height; ++y) {
      const row = (height - 1 - y) * stride;
      framebuffer.set(pixels.subarray(row, row + stride), y * stride);
    }
    Atomics.store(frame, 0, 1);
    if (count === 1) {
      presented = true;
      checkpoint('Unity 已提交首帧');
    }
  }
  try {
    checkpoint(phase = '实例化共享版 Unity Wasm');
    jni = await loadJni(path, image, [...classes, surfaceClass], imports, {}, new Map(entries), {
      ...options, ...imports.$apk, androidActivity: true, diagnostics: true, continuation: makeContinuation(1), onPresent,
      environment: {GC_DONT_GC: '1', GC_DISABLE_INCREMENTAL: '1', ...(options.environment ?? {})},
      onShaderError: error => onNativeLog('error', error), presentEveryFrame: true,
    });
    signalReceivers.set(1, jni.deliverParkedSignals);
    checkpoint(phase = 'Unity JNI_OnLoad');
    if (await jni.onLoad() !== 0x10006) throw new Error('Unexpected Unity JNI version');
    const alternate = `${playerClass}ForActivityOrService`;
    const owner = jni.methods.get(alternate)?.has(render) ? alternate : playerClass;
    const player = jni.newObject(owner);
    const activity = jni.newObject(`${playerClass}Activity`);
    const invoke = (name, ...args) => jni.invokeNative(jni.methods.get(owner)?.has(name) ? owner : playerClass, player, name, ...args);
    jni.setCurrentActivity(activity, player);
    javaHeap.currentActivity = activity;
    checkpoint(phase = 'IL2CPP JNI_OnLoad');
    await jni.initializeLinkedJni('libil2cpp.so');
    const init = 'initJni(Landroid/content/Context;I)V';
    for (const [name, args] of [
      jni.methods.get(playerClass)?.has(init) ? [init, [activity, 0n]] : ['initJni(Landroid/content/Context;)V', [activity]],
      ['nativeRecreateGfxState(ILandroid/view/Surface;)V', [0n, jni.newObject(surfaceClass, canvas)]],
      ['nativeSendSurfaceChangedEvent()V', []], ['nativeFocusChanged(Z)V', [1n]], ['nativeResume()V', []],
    ]) {
      checkpoint(phase = name);
      await invoke(name, ...args);
    }
    const touches = [];
    let down = 0n;
    receiveTouch = event => {
      if (event.action === 2 && touches.at(-1)?.action === 2) touches[touches.length - 1] = event;
      else touches.push(event);
    };
    const schedule = globalThis.requestAnimationFrame || (callback => setTimeout(callback, 1000 / 60));
    checkpoint(phase = render);
    async function draw() {
      if (stopped) return;
      try {
        jni.pollActivityEvents();
        const touch = touches.shift();
        if (touch) {
          if (touch.action === 0) down = jni.uptimeMillis();
          await jni.injectTouch(player, touch, down);
        }
        if (!BigInt.asUintN(8, await invoke(render))) throw new Error('Unity stopped the frame loop');
        schedule(draw);
      } catch (error) { fail(error); }
    }
    void draw();
  } catch (error) { fail(error); }
}

worker.onMessage(data => {
  if (data.boot) void boot(data.boot).catch(error => post({error: message(error)}));
  else if (data.touch) receiveTouch?.(data.touch);
  else if (data.httpReply) {
    const {id} = data.httpReply;
    const receive = pendingHttp.get(id);
    pendingHttp.delete(id);
    receive?.(data.httpReply);
  }
});
post({ready: true});
