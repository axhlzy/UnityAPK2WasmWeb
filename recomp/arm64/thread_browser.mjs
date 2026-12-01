// Use the page as the launcher: a guest worker can be blocked in pthread_join
// or pthread_cond_wait before a child has finished loading its module graph.
export function spawnBrowserThread(payload, onMessage) {
  const {port1, port2} = new MessageChannel();
  port1.onmessage = ({data}) => {
    if (data.exited) port1.close();
    onMessage(data);
  };
  self.postMessage({pthread: payload, port: port2}, [port2]);
  return port1;
}

export function handleThreadRequest(data, reportError = console.error) {
  if (!data?.pthread) return false;
  const {pthread, port} = data;
  let worker;
  const failed = error => {
    worker?.terminate();
    Atomics.store(pthread.controls, 4, 1);
    const state = new Int32Array(pthread.memory.buffer, pthread.recordOffset, 1);
    Atomics.store(state, 0, -1);
    Atomics.notify(state, 0);
    reportError(error);
  };
  try {
    worker = new Worker(new URL('./thread_worker.mjs', import.meta.url), {type: 'module'});
    worker.onmessage = ({data}) => {
      if (!handleThreadRequest(data, reportError)) {
        if (data?.error) reportError(data.error);
        else if (data?.nativeLog) console[data.nativeLog.level](data.nativeLog.message);
      }
    };
    worker.onerror = event => failed(event.message || 'AArch64 pthread module failed to start');
    worker.postMessage({...pthread, port}, [port]);
  } catch (error) {
    port.close();
    failed(String(error));
  }
  return true;
}
