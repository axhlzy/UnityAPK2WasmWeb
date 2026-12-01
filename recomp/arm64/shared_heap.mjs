// The guest heap starts at a fixed linear-memory offset. All instances use
// the same allocator lock and free list, including cross-thread frees.
export function sharedHeap(memory, origin, controls, guestBase) {
  const lock = 0, bump = 1, freeHead = 2;
  const uint = i => Atomics.load(controls, i) >>> 0;
  const set = (i, n) => Atomics.store(controls, i, n);
  const exclusive = fn => {
    while (Atomics.compareExchange(controls, lock, 0, 1) !== 0)
      Atomics.wait(controls, lock, 1);
    try { return fn(); }
    finally { set(lock, 0); Atomics.notify(controls, lock, 1); }
  };
  const header = offset => new DataView(memory.buffer, origin + offset - 16, 16);
  const extend = (size, alignment, prefix) => {
    const high = uint(bump);
    const ptr = Math.ceil((high + prefix) / alignment) * alignment;
    const end = ptr + size;
    if (origin + end > 0xffffffff) return 0;
    const missing = origin + end - memory.buffer.byteLength;
    if (missing > 0) {
      try { memory.grow(Math.ceil(missing / 65536)); }
      catch (err) { if (err instanceof RangeError) return 0; throw err; }
    }
    set(bump, end);
    return ptr;
  };
  const offsetOf = ptr => Number(ptr - guestBase);
  const capacity = ptr => {
    const offset = offsetOf(ptr);
    if (offset < 16 || offset >= uint(bump) || offset % 16) return undefined;
    const h = header(offset);
    return h.getUint32(4, true) === 1 ? BigInt(h.getUint32(0, true)) : undefined;
  };
  return {
    reserve(size, alignment) {
      if (size < 0n || size > 0xffffffffn) return 0n;
      const bytes = Math.ceil(Number(size || 1n) / 16) * 16;
      const align = Number(alignment);
      return exclusive(() => {
        let prev = 0;
        let ptr = uint(freeHead);
        for (; ptr; prev = ptr, ptr = header(ptr).getUint32(8, true)) {
          const h = header(ptr);
          if (h.getUint32(0, true) < bytes || ptr % align) continue;
          const next = h.getUint32(8, true);
          if (prev) header(prev).setUint32(8, next, true);
          else set(freeHead, next);
          h.setUint32(4, 1, true);
          return guestBase + BigInt(ptr);
        }
        ptr = extend(bytes, align, 16);
        if (!ptr) return 0n;
        const h = header(ptr);
        h.setUint32(0, bytes, true);
        h.setUint32(4, 1, true);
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
        const offset = offsetOf(ptr), h = header(offset);
        h.setUint32(4, 0, true);
        h.setUint32(8, uint(freeHead), true);
        set(freeHead, offset);
        return 0n;
      });
    },
  };
}
