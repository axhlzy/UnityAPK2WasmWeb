// Process-wide descriptors for immutable files and POSIX pipes.
const limit = 4096;
const stride = 4;
const descriptions = 2 + limit;
const tableEnd = descriptions + stride * limit;
const pipeCount = 32, pipeCapacity = 65536, pipeBuf = 4096;
const pipeMetaBytes = (1 + pipeCount * 4) * 4;
const fdFlagsOffset = tableEnd * 8;
const pipeMetaOffset = fdFlagsOffset + limit * 4;
const pipeDataOffset = pipeMetaOffset + pipeMetaBytes;
const totalBytes = pipeDataOffset + pipeCount * pipeCapacity;
export const pollInvalid = 0x20;
const pollIn = 1, pollOut = 4, pollErr = 8, pollHup = 16;

export function createAssetFds(sources, storage = new BigInt64Array(new SharedArrayBuffer(totalBytes), 0, tableEnd)) {
  const ids = new Map(sources.map((file, i) => [file, i]));
  const fdFlags = new Int32Array(storage.buffer, fdFlagsOffset, limit);
  const pipeMeta = new Int32Array(storage.buffer, pipeMetaOffset, pipeMetaBytes / 4);
  const pipeData = new Uint8Array(storage.buffer, pipeDataOffset);
  const epoch = () => Atomics.load(pipeMeta, 0);
  const wait = (expected, ms) => Atomics.wait(pipeMeta, 0, expected, ms);
  const notify = () => { Atomics.add(pipeMeta, 0, 1); Atomics.notify(pipeMeta, 0); };
  function locked(fn) {
    while (Atomics.compareExchange(storage, 0, 0n, 1n) !== 0n) Atomics.wait(storage, 0, 1n);
    try { return fn(); }
    finally { Atomics.store(storage, 0, 0n); Atomics.notify(storage, 0, 1); }
  }
  function slot(fd) { return fd >= 3n && fd < BigInt(limit + 3) ? Number(fd) - 1 : -1; }
  function description(fd) {
    const at = slot(fd);
    return at < 0 ? 0 : Number(storage[at]);
  }
  function freeSlot() {
    for (let at = 2; at < descriptions; ++at) if (!storage[at]) return at;
    return -1;
  }
  function allocate(at, source, flags, closeOnExec) {
    if (at < 0) return 0;
    for (let base = descriptions; base < tableEnd; base += stride) {
      if (storage[base]) continue;
      storage[base] = 1n;
      storage[base + 1] = source;
      storage[base + 2] = flags;
      storage[base + 3] = 0n;
      storage[at] = BigInt(base);
      fdFlags[at - 2] = closeOnExec;
      return base;
    }
    return 0;
  }
  const pipeIndex = base => base && storage[base + 1] < 0n ? Number(-1n - storage[base + 1]) : -1;
  const pipeSlot = index => 1 + index * 4;
  function isPipe(fd) {
    const at = slot(fd);
    const base = at < 0 ? 0 : Number(Atomics.load(storage, at));
    return base !== 0 && Atomics.load(storage, base + 1) < 0n;
  }
  function events(fd, requested) {
    return locked(() => {
      const base = description(fd);
      if (!base) return undefined;
      const index = pipeIndex(base);
      if (index < 0) return requested & (pollIn | pollOut);
      const at = pipeSlot(index), used = pipeMeta[at + 3];
      if (storage[base + 2] & 1n) return (pipeMeta[at] ? 0 : pollErr) |
        (used < pipeCapacity ? requested & pollOut : 0);
      return (pipeMeta[at + 1] ? 0 : pollHup) | (used ? requested & pollIn : 0);
    });
  }
  function transfer(fd, count, toGuest, writing, interrupted) {
    for (;;) {
      const seq = epoch();
      const result = locked(() => {
        const base = description(fd), index = pipeIndex(base);
        if (index < 0) return null; // Not a pipe; use regular file I/O.
        const flags = storage[base + 2];
        if (Boolean(flags & 1n) !== writing) return -9n;
        if (!count) return 0n;
        const at = pipeSlot(index), begin = pipeMeta[at + 2], used = pipeMeta[at + 3];
        if (writing && !pipeMeta[at]) return -32n;
        if (!writing && !used && !pipeMeta[at + 1]) return 0n;
        const available = writing ? pipeCapacity - used : used;
        if (!available || (writing && count <= pipeBuf && available < count))
          return flags & 0x800n ? -11n : undefined;
        const n = Math.min(count, available);
        const start = writing ? (begin + used) % pipeCapacity : begin;
        const first = Math.min(n, pipeCapacity - start), off = index * pipeCapacity;
        const data = toGuest(n);
        if (writing) {
          pipeData.set(data.subarray(0, first), off + start);
          if (first < n) pipeData.set(data.subarray(first), off);
        } else {
          data.set(pipeData.subarray(off + start, off + start + first));
          if (first < n) data.set(pipeData.subarray(off, off + n - first), first);
          pipeMeta[at + 2] = (begin + n) % pipeCapacity;
        }
        pipeMeta[at + 3] = used + (writing ? n : -n);
        notify();
        return BigInt(n);
      });
      if (result !== undefined) return result;
      if (interrupted()) return -4n;
      wait(seq, 250);
    }
  }
  return {
    storage, locked, events, transfer, epoch, wait, wake: notify, isPipe,
    localFd: () => BigInt(limit + 3) + Atomics.add(storage, 1, 1n),
    open(file, flags) {
      const index = ids.get(file);
      if (index === undefined) return null;
      return locked(() => {
        const at = freeSlot();
        return allocate(at, BigInt(index), flags & ~0x80000n, Number(Boolean(flags & 0x80000n))) ? BigInt(at + 1) : -1n;
      });
    },
    pipe(flags) {
      return locked(() => {
        let index = 0;
        while (index < pipeCount && (pipeMeta[pipeSlot(index)] || pipeMeta[pipeSlot(index) + 1])) ++index;
        const reader = freeSlot();
        if (index === pipeCount || reader < 0) return null;
        const source = BigInt(-index - 1), closeOnExec = Number(Boolean(flags & 0x80000n));
        const status = flags & 0x800n;
        const base = allocate(reader, source, status, closeOnExec);
        if (!base) return null;
        const writer = freeSlot();
        if (writer < 0 || !allocate(writer, source, status | 1n, closeOnExec)) {
          storage[reader] = storage[base] = 0n;
          return null;
        }
        pipeMeta.set([1, 1, 0, 0], pipeSlot(index));
        return [reader + 1, writer + 1];
      });
    },
    fcntl(fd, command, arg) {
      return locked(() => {
        const base = description(fd);
        if (!base) return null;
        const at = slot(fd) - 2;
        if (command === 1) return BigInt(fdFlags[at]);
        if (command === 2) { fdFlags[at] = Number(arg & 1n); return 0n; }
        if (command === 3) return storage[base + 2];
        if (command === 4) {
          storage[base + 2] = (storage[base + 2] & ~0xc00n) | (arg & 0xc00n);
          if (pipeIndex(base) >= 0) notify();
          return 0n;
        }
        return -22n;
      });
    },
    // Call inside locked() while reading or modifying the shared offset.
    get(fd) {
      const base = description(fd);
      if (!base) return undefined;
      if (pipeIndex(base) >= 0) return {pipe: true, flags: storage[base + 2]};
      const file = sources[Number(storage[base + 1])];
      const bytes = file instanceof Uint8Array ? file : new Uint8Array(file);
      return {bytes, flags: storage[base + 2],
        get offset() { return Number(storage[base + 3]); },
        set offset(value) { storage[base + 3] = BigInt(value); }};
    },
    dup(fd) {
      return locked(() => {
        const base = description(fd);
        if (!base) return null;
        const at = freeSlot();
        if (at < 0) return -1n;
        ++storage[base];
        storage[at] = BigInt(base);
        fdFlags[at - 2] = 0;
        return BigInt(at + 1);
      });
    },
    close(fd) {
      return locked(() => {
        const base = description(fd);
        if (!base) return false;
        storage[slot(fd)] = 0n;
        if (--storage[base] === 0n) {
          const index = pipeIndex(base);
          if (index >= 0) {
            pipeMeta[pipeSlot(index) + Number(storage[base + 2] & 1n)] = 0;
            notify();
          }
        }
        return true;
      });
    },
  };
}
