import assert from 'node:assert/strict';
import {isMainThread, parentPort, Worker, workerData} from 'node:worker_threads';
import {sharedHeap, sharedHeapControlBytes} from './shared_heap.mjs';
import {createJniMethodTable} from './jni_methods.mjs';

const heap = 0x100000000n;
const bind = ({memory, controls, heads}) => {
  const {reserve, free: release} = sharedHeap(memory, 0, controls, heap);
  return createJniMethodTable({heap, reserve: size => reserve(size, 16n), release, threaded: true, heads,
    view: (ptr, size) => new DataView(memory.buffer, Number(ptr - heap), size)});
};
const fromMain = {owner: 'java/lang/String', name: '<init>', sig: '([BLjava/lang/String;)V', isStatic: false};
const competing = {owner: 'android/app/Activity', name: 'getPackageCodePath', sig: '()Ljava/lang/String;', isStatic: false};
const intern = (table, {owner, name, sig, isStatic}) => table.intern(owner, name, sig, isStatic);

if (isMainThread) {
  const memory = new WebAssembly.Memory({initial: 1, maximum: 8, shared: true});
  const controls = new Int32Array(new SharedArrayBuffer(sharedHeapControlBytes));
  Atomics.store(controls, 1, 4096);
  const table = bind({memory, controls});
  const worker = new Worker(new URL(import.meta.url), {workerData: {memory, controls, heads: table.heads}});
  try {
    const next = () => new Promise((resolve, reject) => {
      worker.once('error', reject);
      worker.once('message', data => { worker.off('error', reject); resolve(data); });
    });
    assert.equal(await next(), 'ready');
    const result = next();
    worker.postMessage(intern(table, fromMain));
    const expected = intern(table, competing);
    const {id, description, reverse} = await result;
    assert.deepEqual(description, fromMain);
    assert.equal(id, expected);
    assert.deepEqual(table.get(reverse), {...competing, name: 'getPackageName'});
    console.log('JNI method IDs are published across workers after creation in either worker');
  } finally { await worker.terminate(); }
} else {
  const table = bind(workerData);
  parentPort.once('message', ref => parentPort.postMessage({description: table.get(ref),
    id: intern(table, competing), reverse: intern(table, {...competing, name: 'getPackageName'})}));
  parentPort.postMessage('ready');
}
