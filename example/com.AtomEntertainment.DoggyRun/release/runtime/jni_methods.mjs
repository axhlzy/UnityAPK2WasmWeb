const bucketCount = 256;
const headerBytes = 20;

export function createJniMethodTable({heap, reserve, release, view, heads: inherited, threaded}) {
  const heads = inherited ?? (threaded ? new Int32Array(new SharedArrayBuffer(bucketCount * 4)) : undefined);
  const byId = new Map(), byKey = new Map();
  const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', {fatal: true});
  const bucketOf = ref => Number(ref & BigInt(bucketCount - 1));
  const address = offset => heap + BigInt(offset >>> 0);

  function find(ref, head, stop = 0) {
    for (let offset = head; offset !== stop && offset;) {
      const ptr = address(offset), header = view(ptr, headerBytes);
      if (header.getBigUint64(8, true) === ref) {
        const payload = view(ptr + BigInt(headerBytes), header.getUint32(4, true));
        const bytes = new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength);
        const [owner, name, sig] = decoder.decode(bytes.slice()).split('\0');
        return {owner, name, sig, isStatic: Boolean(header.getUint32(16, true))};
      }
      offset = header.getInt32(0, true);
    }
  }

  function get(ref) {
    let record = byId.get(ref);
    if (!record && heads && (ref >> 60n) === 6n) {
      record = find(ref, Atomics.load(heads, bucketOf(ref)));
      if (record) byId.set(ref, record);
    }
    return record;
  }

  function intern(owner, name, sig, isStatic) {
    if (!owner) throw new Error(`invalid declaring class for ${name}${sig}`);
    const key = `${owner}\0${name}\0${sig}\0${Number(isStatic)}`;
    const existing = byKey.get(key);
    if (existing !== undefined) return existing;
    let hash = 0xcbf29ce484222325n;
    for (let i = 0; i < key.length; ++i)
      hash = BigInt.asUintN(64, (hash ^ BigInt(key.charCodeAt(i))) * 0x100000001b3n);
    const ref = 0x6000000000000000n | BigInt.asUintN(60, hash);
    const record = {owner, name, sig, isStatic};
    const check = other => {
      if (other && (other.owner !== owner || other.name !== name || other.sig !== sig || other.isStatic !== isStatic))
        throw new Error(`JNI method ID collision for ${owner}.${name}${sig}`);
    };
    if (heads) {
      const bucket = bucketOf(ref);
      let head = Atomics.load(heads, bucket);
      let other = byId.get(ref) ?? find(ref, head);
      if (!other) {
        const bytes = encoder.encode(`${owner}\0${name}\0${sig}`);
        const ptr = reserve(BigInt(headerBytes + bytes.length));
        if (!ptr) throw new Error('could not allocate a shared JNI method record');
        const header = view(ptr, headerBytes + bytes.length);
        header.setUint32(4, bytes.length, true);
        header.setBigUint64(8, ref, true);
        header.setUint32(16, Number(isStatic), true);
        new Uint8Array(header.buffer, header.byteOffset + headerBytes, bytes.length).set(bytes);
        const offset = Number(ptr - heap) | 0;
        for (;;) {
          header.setInt32(0, head, true);
          // Publish initialized, immutable records; readers use the atomic bucket head.
          const current = Atomics.compareExchange(heads, bucket, head, offset);
          if (current === head) break;
          other = find(ref, current, head);
          if (other) { release(ptr); break; }
          head = current;
        }
      }
      check(other);
    } else {
      check(byId.get(ref));
    }
    byId.set(ref, record);
    byKey.set(key, ref);
    return ref;
  }

  return {get, intern, heads};
}
