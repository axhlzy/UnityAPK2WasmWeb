// The guest heap starts at a fixed linear-memory offset. All instances use
// the same allocator lock and size-bucketed free lists, including cross-thread frees.
export const sharedHeapControlBytes = (8 + 32) * 4;

export function sharedHeap(memory, origin, controls, guestBase) {
  const lock = 0, bump = 1, bins = 8;
  const firstBin = bytes => bins + 31 - Math.clz32(bytes);
  const uint = i => Atomics.load(controls, i) >>> 0;
  const set = (i, n) => Atomics.store(controls, i, n);
  const exclusive = fn => {
    while (Atomics.compareExchange(controls, lock, 0, 1) !== 0)
      Atomics.wait(controls, lock, 1);
    try { return fn(); }
    finally { set(lock, 0); Atomics.notify(controls, lock, 1); }
  };
  const words = () => new Uint32Array(memory.buffer, origin);
  // Four words precede an allocation: size, live flag, next free offset, padding.
  const header = offset => (offset >>> 2) - 4;
  const extend = (size, alignment, prefix) => {
    const high = uint(bump);
    const ptr = Math.ceil((high + prefix) / alignment) * alignment;
    const end = ptr + size;
    if (origin + end > 0xffffffff) return 0;
    const missing = origin + end - memory.buffer.byteLength;
    if (missing > 0) {
      const required = Math.ceil(missing / 65536);
      const length = memory.buffer.byteLength / 65536;
      const batch = Math.min(65536 - length, Math.max(required, 128));
      try {
        memory.grow(batch);
      } catch (err) {
        if (!(err instanceof RangeError)) throw err;
        if (batch === required) return 0;
        try { memory.grow(required); }
        catch (retry) { if (retry instanceof RangeError) return 0; throw retry; }
      }
    }
    set(bump, end);
    return ptr;
  };
  const offsetOf = ptr => Number(ptr - guestBase);
  const capacity = ptr => {
    const offset = offsetOf(ptr);
    if (offset < 16 || offset >= uint(bump) || offset % 16) return undefined;
    const h = header(offset), data = words();
    return data[h + 1] === 1 ? BigInt(data[h]) : undefined;
  };
  return {
    reserve(size, alignment) {
      if (size < 0n || size > 0xffffffffn) return 0n;
      const bytes = Math.ceil(Number(size || 1n) / 16) * 16;
      const align = Number(alignment);
      return exclusive(() => {
        let data = words();
        for (let bin = firstBin(bytes); bin < bins + 32; ++bin) {
          let prev = 0;
          for (let ptr = uint(bin); ptr;) {
            const h = header(ptr), next = data[h + 2];
            if (data[h] >= bytes && ptr % align === 0) {
              if (prev) data[header(prev) + 2] = next;
              else set(bin, next);
              data[h + 1] = 1;
              return guestBase + BigInt(ptr);
            }
            prev = ptr;
            ptr = next;
          }
        }
        const ptr = extend(bytes, align, 16);
        if (!ptr) return 0n;
        const h = header(ptr);
        if (h + 1 >= data.length) data = words();
        data[h] = bytes;
        data[h + 1] = 1;
        return guestBase + BigInt(ptr);
      });
    },
    reservePages(size) {
      const offset = exclusive(() => extend(Number(size), 4096, 0));
      return offset ? guestBase + BigInt(offset) : 0n;
    },
    capacity,
    free(ptr) {
      if (!ptr) return 0n;
      return exclusive(() => {
        if (capacity(ptr) === undefined) throw new Error(`invalid guest free at 0x${ptr.toString(16)}`);
        const offset = offsetOf(ptr), h = header(offset), data = words();
        const bin = firstBin(data[h]);
        data[h + 1] = 0;
        data[h + 2] = uint(bin);
        set(bin, offset);
        return 0n;
      });
    },
  };
}
