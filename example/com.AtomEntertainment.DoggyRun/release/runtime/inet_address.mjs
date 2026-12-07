function ipv4(text) {
  const parts = text.split('.');
  if (parts.length !== 4 || parts.some(p => !/^(?:0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255)) return null;
  return Uint8Array.from(parts, Number);
}

export function parseInetAddress(family, text) {
  if (family === 2) return ipv4(text);
  if (text.includes('.')) {
    const offset = text.lastIndexOf(':') + 1;
    if (!offset) return null;
    const bytes = ipv4(text.slice(offset));
    if (!bytes) return null;
    text = `${text.slice(0, offset)}${(bytes[0] * 256 + bytes[1]).toString(16)}:${(bytes[2] * 256 + bytes[3]).toString(16)}`;
  }
  const sides = text.split('::');
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(':') : [], right = sides[1] ? sides[1].split(':') : [];
  const written = left.length + right.length;
  if ((sides.length === 1 ? written !== 8 : written >= 8) ||
      left.some(w => !/^[0-9a-f]{1,4}$/i.test(w)) || right.some(w => !/^[0-9a-f]{1,4}$/i.test(w))) return null;
  const bytes = new Uint8Array(16);
  const out = new DataView(bytes.buffer);
  for (let i = 0; i < left.length; ++i) out.setUint16(i * 2, parseInt(left[i], 16));
  for (let i = 0; i < right.length; ++i) out.setUint16((8 - right.length + i) * 2, parseInt(right[i], 16));
  return bytes;
}

export function formatInetAddress(family, bytes) {
  if (family === 2) return bytes.join('.');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const words = Array.from({length: 8}, (_, i) => view.getUint16(i * 2));
  let bestStart = 0, bestSize = 0;
  for (let i = 0; i < words.length;) {
    if (words[i]) { ++i; continue; }
    const start = i;
    while (i < words.length && !words[i]) ++i;
    if (i - start > bestSize) { bestStart = start; bestSize = i - start; }
  }
  if (bestStart === 0 && bestSize === 5 && words[5] === 0xffff) return `::ffff:${bytes.subarray(12).join('.')}`;
  const hex = words.map(w => w.toString(16));
  if (bestSize < 2) return hex.join(':');
  return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestSize).join(':')}`;
}
