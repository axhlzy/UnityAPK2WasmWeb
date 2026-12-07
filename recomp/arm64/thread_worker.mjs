import {loadJni} from './jni_host.mjs';

self.onmessage = async ({data}) => {
  const {module, memory, controls, keyDefinitions, signals, signalMask,
    recordOffset, imports, classes, assets, assetFdStorage, methodHeads, clockOrigin, verboseNativeLog,
    diagnostics, thread, looper, port} = data;
  const record = () => new Int32Array(memory.buffer, recordOffset, 1);
  let exitState = 1;
  try {
    const jni = await loadJni(module, null, classes, imports, {}, assets,
      {memory, controls, keyDefinitions, signals, signalMask, assetFdStorage, methodHeads, clockOrigin,
        verboseNativeLog, diagnostics, thread,
        postReflectionCallback: jniReflection => self.postMessage({jniReflection}),
        onNativeLog: (level, message) => self.postMessage({nativeLog: {level, message}})});
    if (looper) {
      await jni.runLooper(port, looper);
      return;
    }
    const result = jni.runThread();
    new DataView(memory.buffer, recordOffset + 8, 8).setBigUint64(0, result, true);
  } catch (err) {
    self.postMessage({error: err.stack || String(err)});
    Atomics.store(controls, 4, 1);
    console.error('[AArch64 pthread]', err);
    exitState = -1;
  } finally {
    Atomics.store(new Int32Array(memory.buffer, recordOffset + 16, 1), 0, 0);
    Atomics.store(record(), 0, exitState);
    Atomics.notify(record(), 0);
    port.postMessage({exited: true});
    port.close();
    self.close();
  }
};
