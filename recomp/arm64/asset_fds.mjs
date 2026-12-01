// Process-wide descriptors for immutable APK and virtual system files.
const limit = 4096;
const stride = 4;
const descriptions = 2 + limit;

export function createAssetFds(sources, storage = new BigInt64Array(new SharedArrayBuffer((descriptions + stride * limit) * 8))) {
  const ids = new Map(sources.map((file, i) => [file, i]));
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
  return {
    storage, locked,
    localFd: () => BigInt(limit + 3) + Atomics.add(storage, 1, 1n),
    open(file, flags) {
      const index = ids.get(file);
      if (index === undefined) return null;
      return locked(() => {
        const at = freeSlot();
        if (at < 0) return -1n;
        for (let base = descriptions; base < storage.length; base += stride) {
          if (storage[base]) continue;
          storage[base] = 1n;
          storage[base + 1] = BigInt(index);
          storage[base + 2] = flags;
          storage[base + 3] = 0n;
          storage[at] = BigInt(base);
          return BigInt(at + 1);
        }
        return -1n;
      });
    },
    // Call inside locked() while reading or modifying the shared offset.
    get(fd) {
      const base = description(fd);
      if (!base) return undefined;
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
        return BigInt(at + 1);
      });
    },
    close(fd) {
      return locked(() => {
        const base = description(fd);
        if (!base) return false;
        storage[slot(fd)] = 0n;
        --storage[base];
        return true;
      });
    },
  };
}
