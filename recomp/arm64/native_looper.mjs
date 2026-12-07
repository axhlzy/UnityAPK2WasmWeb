const handleBase = 0x7ff9000000000000n;
const pollWake = -1n, pollCallback = -2n, pollTimeout = -3n, pollError = -4n;

export function createNativeLooper({threadId, storage, pipeEvents, events, interrupted, writeInt, writePtr, invoke,
  canWait = true}) {
  const ref = handleBase + BigInt(threadId), index = 1 + threadId * 2;
  const registrations = new Map();
  let allowNonCallbacks = false;
  const slot = handle => {
    const id = handle - handleBase;
    return id > 0n && id < BigInt((storage.length - 1) >> 1) ? 1 + Number(id) * 2 : 0;
  };
  const active = at => at !== 0 && Atomics.load(storage, at) > 0;
  const epoch = pipeEvents?.epoch ?? (() => Atomics.load(storage, 0));
  const wait = pipeEvents?.wait ?? ((expected, time) => Atomics.wait(storage, 0, expected, time));
  const notify = pipeEvents?.wake ?? (() => { Atomics.add(storage, 0, 1); Atomics.notify(storage, 0); });
  const threadLooper = () => active(index) ? ref : 0n;
  const output = (outFd, outEvents, outData, fd, mask, data) => {
    if (outFd) writeInt(outFd, fd);
    if (outEvents) writeInt(outEvents, mask);
    if (outData) writePtr(outData, data);
  };
  const release = handle => {
    const at = slot(handle);
    if (at) {
      for (let refs; (refs = Atomics.load(storage, at)) > 0;)
        if (Atomics.compareExchange(storage, at, refs, refs - 1) === refs) break;
    }
    return 0n;
  };
  function poll(rawTimeout, outFd, outEvents, outData, _r4, _r5, _r6, _r7, sp) {
    const timeout = Number(BigInt.asIntN(32, rawTimeout));
    const end = timeout < 0 ? Infinity : performance.now() + timeout;
    output(outFd, outEvents, outData, 0, 0, 0n);
    if (!threadLooper()) return pollError;
    for (;;) {
      const seq = epoch();
      let ranCallback = false, ready;
      for (const [fd, item] of registrations) {
        const pollMask = events(BigInt(fd), (item.mask & 1) | ((item.mask & 2) << 1));
        const mask = (pollMask & 1) | ((pollMask & 0x3c) >> 1);
        if (!mask) continue;
        if (!item.callback) {
          ready ??= {fd, mask, item};
          continue;
        }
        ranCallback = true;
        const keep = invoke(item.callback, BigInt(fd), sp, BigInt(mask), item.data);
        if (BigInt.asIntN(32, keep) === 0n && registrations.get(fd) === item) registrations.delete(fd);
      }
      if (ready) {
        const {fd, mask, item} = ready;
        output(outFd, outEvents, outData, fd, mask, item.data);
        return BigInt(item.ident);
      }
      if (ranCallback) return pollCallback;
      if (Atomics.exchange(storage, index + 1, 0) || interrupted()) return pollWake;
      const remaining = end - performance.now();
      if (timeout === 0 || remaining <= 0) return pollTimeout;
      if (!canWait) return pollError;
      wait(seq, Math.min(250, remaining));
    }
  }
  return {
    ALooper_forThread: threadLooper,
    ALooper_prepare(flags) {
      if (!threadLooper()) {
        allowNonCallbacks = Boolean(flags & 1n);
        Atomics.store(storage, index, 1);
      }
      return ref;
    },
    ALooper_acquire(handle) {
      const at = slot(handle);
      if (at) {
        for (let refs; (refs = Atomics.load(storage, at)) > 0;)
          if (Atomics.compareExchange(storage, at, refs, refs + 1) === refs) break;
      }
      return 0n;
    },
    ALooper_release: release,
    ALooper_wake(handle) {
      const at = slot(handle);
      if (active(at)) {
        Atomics.store(storage, at + 1, 1);
        notify();
      }
      return 0n;
    },
    ALooper_addFd(handle, rawFd, rawIdent, rawMask, callback, data) {
      const fd = Number(BigInt.asIntN(32, rawFd)), ident = Number(BigInt.asIntN(32, rawIdent));
      const mask = Number(BigInt.asUintN(32, rawMask));
      if (handle !== threadLooper() || !handle || fd < 0 || (!callback && (!allowNonCallbacks || ident < 0))) return -1n;
      if (events(BigInt(fd), 0) & 0x20) return -1n;
      registrations.set(fd, {ident, mask, callback, data});
      return 1n;
    },
    ALooper_removeFd(handle, fd) {
      return handle === threadLooper() && handle ? BigInt(registrations.delete(Number(BigInt.asIntN(32, fd)))) : -1n;
    },
    ALooper_pollOnce: poll,
  };
}
