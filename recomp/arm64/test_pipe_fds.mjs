import assert from 'node:assert/strict';
import {isMainThread, parentPort, Worker, workerData} from 'node:worker_threads';
import {createAssetFds} from './asset_fds.mjs';

const transfer = (table, fd, bytes, write, abort = () => false) =>
  table.transfer(fd, bytes.length, n => bytes.subarray(0, n), write, abort);

if (isMainThread) {
  const file = Uint8Array.of(7, 8);
  const table = createAssetFds([file]);
  const asset = table.open(file, 0n);
  const [r, w] = table.pipe(0x80800n).map(BigInt);
  const reader = table.dup(r);
  assert.equal(table.fcntl(r, 1, 0n), 1n);
  assert.equal(table.fcntl(reader, 1, 0n), 0n);
  assert.equal(transfer(table, r, new Uint8Array(1), false), -11n);
  const nearlyFull = new Uint8Array(65535).fill(23);
  assert.equal(transfer(table, w, nearlyFull, true), 65535n);
  assert.equal(transfer(table, w, Uint8Array.of(8, 9), true), -11n);
  assert.equal(table.events(r, 1), 1);
  assert.equal(transfer(table, r, new Uint8Array(65532), false), 65532n);
  assert.equal(transfer(table, w, Uint8Array.of(1, 2, 3, 4), true), 4n);
  const wrapped = new Uint8Array(7);
  assert.equal(transfer(table, reader, wrapped, false), 7n);
  assert.deepEqual([...wrapped], [23, 23, 23, 1, 2, 3, 4]);
  assert.equal(table.events(r, 1), 0);
  assert.equal(table.fcntl(r, 4, 0n), 0n);
  assert.equal(table.fcntl(reader, 3, 0n), 0n);
  table.close(r);
  const worker = new Worker(new URL(import.meta.url), {workerData: {storage: table.storage, w}});
  try {
    const until = Date.now() + 3000;
    const bytes = new Uint8Array(2);
    assert.equal(transfer(table, reader, bytes, false, () => Date.now() >= until), 2n);
    assert.deepEqual([...bytes], [42, 43]);
    assert.equal(await new Promise((resolve, reject) => { worker.once('message', resolve); worker.once('error', reject); }), 'complete');
    assert.equal(table.events(reader, 1), 16);
    assert.equal(transfer(table, reader, bytes, false), 0n);
    assert.deepEqual(table.locked(() => [...table.get(asset).bytes]), [7, 8]);
  } finally { await worker.terminate(); }
  console.log('Shared pipe: atomic nonblocking writes, wraparound, dup, readiness, wakeup and EOF passed');
} else {
  const table = createAssetFds([], workerData.storage);
  assert.equal(transfer(table, workerData.w, Uint8Array.of(42, 43), true), 2n);
  assert.equal(table.close(workerData.w), true);
  parentPort.postMessage('complete');
}
