// ETC2 color and EAC alpha decoding adapted from detex.
// Copyright (c) 2015 Harm Hanemaaijer <fgenfb@yahoo.com>
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
// ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
// ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
// OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

const rgbModifiers = [[2,8], [5,17], [9,29], [13,42], [18,60], [24,80], [33,106], [47,183]];
const distances = [3,6,11,16,23,32,41,64];
const alphaModifiers = [
  [-3,-6,-9,-15,2,5,8,14], [-3,-7,-10,-13,2,6,9,12], [-2,-5,-8,-13,1,4,7,12], [-2,-4,-6,-13,1,3,5,12],
  [-3,-6,-8,-12,2,5,7,11], [-3,-7,-9,-11,2,6,8,10], [-4,-7,-8,-11,3,6,7,10], [-3,-5,-8,-11,2,4,7,10],
  [-2,-6,-8,-10,1,5,7,9], [-2,-5,-8,-10,1,4,7,9], [-2,-4,-8,-10,1,3,7,9], [-2,-5,-7,-10,1,4,6,9],
  [-3,-4,-7,-10,2,3,6,9], [-1,-2,-3,-10,0,1,2,9], [-4,-6,-8,-9,3,5,7,8], [-3,-5,-7,-9,2,4,6,8],
];
const expand5 = n => (n << 3) | (n >> 2);
const expand6 = n => (n << 2) | (n >> 4);
const expand7 = n => (n << 1) | (n >> 6);
const delta = n => (n & 7) - ((n & 4) << 1);

export function decodeEtc2Rgba(src, width, height, hasAlpha = true) {
  const columns = Math.ceil(width / 4), rows = Math.ceil(height / 4);
  const stride = hasAlpha ? 16 : 8;
  if (src.length !== columns * rows * stride) throw new Error('invalid ETC2 payload length');
  const dst = new Uint8ClampedArray(width * height * 4);
  const colors = new Int16Array(12);
  const color = (slot, r, g, b) => { colors[slot] = r; colors[slot + 1] = g; colors[slot + 2] = b; };
  let off = 0;
  for (let by = 0; by < rows; ++by) for (let bx = 0; bx < columns; ++bx, off += stride) {
    const p = off + stride - 8, a = src[p], b = src[p + 1], c = src[p + 2], d = src[p + 3];
    const i0 = a >> 3, i1 = b >> 3, i2 = c >> 3;
    const r = i0 + delta(a), g = i1 + delta(b), bl = i2 + delta(c);
    let mode = 0, distance = 0;
    if (!(d & 2)) {
      color(0, (a >> 4) * 17, (b >> 4) * 17, (c >> 4) * 17);
      color(3, (a & 15) * 17, (b & 15) * 17, (c & 15) * 17);
    } else if (r < 0 || r > 31) {
      mode = 1; // T
      color(0, (((a & 24) >> 1) | (a & 3)) * 17, (b >> 4) * 17, (b & 15) * 17);
      color(3, (c >> 4) * 17, (c & 15) * 17, (d >> 4) * 17);
      distance = distances[((d & 12) >> 1) | (d & 1)];
    } else if (g < 0 || g > 31) {
      mode = 2; // H
      color(0, ((a & 120) >> 3) * 17, (((a & 7) << 1) | ((b & 16) >> 4)) * 17,
        ((b & 8) | ((b & 3) << 1) | (c >> 7)) * 17);
      color(3, ((c & 120) >> 3) * 17, (((c & 7) << 1) | (d >> 7)) * 17, ((d & 120) >> 3) * 17);
      const first = (colors[0] << 16) | (colors[1] << 8) | colors[2];
      const second = (colors[3] << 16) | (colors[4] << 8) | colors[5];
      distance = distances[(d & 4) | ((d & 1) << 1) | Number(first >= second)];
    } else if (bl < 0 || bl > 31) {
      mode = 3; // Planar
      const e = src[p + 4], f = src[p + 5], h = src[p + 6], j = src[p + 7];
      color(0, expand6((a & 126) >> 1), expand7(((a & 1) << 6) | ((b & 126) >> 1)),
        expand6(((b & 1) << 5) | (c & 24) | ((c & 3) << 1) | (d >> 7)));
      color(3, expand6(((d & 124) >> 1) | (d & 1)), expand7(e >> 1), expand6(((e & 1) << 5) | (f >> 3)));
      color(6, expand6(((f & 7) << 3) | (h >> 5)), expand7(((h & 31) << 2) | (j >> 6)), expand6(j & 63));
    } else {
      color(0, expand5(i0), expand5(i1), expand5(i2));
      color(3, expand5(r), expand5(g), expand5(bl));
    }
    const select = (src[p + 4] << 24) | (src[p + 5] << 16) | (src[p + 6] << 8) | src[p + 7];
    const al = (src[off + 2] << 16) | (src[off + 3] << 8) | src[off + 4];
    const ah = (src[off + 5] << 16) | (src[off + 6] << 8) | src[off + 7];
    const alpha = alphaModifiers[src[off + 1] & 15], scale = src[off + 1] >> 4;
    for (let y = 0; y < Math.min(4, height - by * 4); ++y) for (let x = 0; x < Math.min(4, width - bx * 4); ++x) {
      const i = x * 4 + y, out = ((by * 4 + y) * width + bx * 4 + x) * 4;
      const index = ((select >>> i) & 1) | ((select >>> (15 + i)) & 2);
      let slot = 0, modifier = 0;
      if (mode === 3) {
        for (let k = 0; k < 3; ++k)
          dst[out + k] = ((colors[k] << 2) + x * (colors[k + 3] - colors[k]) + y * (colors[k + 6] - colors[k]) + 2) >> 2;
      } else {
        if (mode === 0) {
          const sub = (d & 1 ? y : x) >= 2;
          const table = rgbModifiers[sub ? (d >> 2) & 7 : d >> 5];
          slot = sub ? 3 : 0;
          modifier = index & 2 ? -table[index & 1] : table[index & 1];
        } else if (mode === 1) {
          slot = index ? 3 : 0;
          modifier = index === 1 ? distance : index === 3 ? -distance : 0;
        } else {
          slot = index & 2 ? 3 : 0;
          modifier = index & 1 ? -distance : distance;
        }
        dst[out] = colors[slot] + modifier;
        dst[out + 1] = colors[slot + 1] + modifier;
        dst[out + 2] = colors[slot + 2] + modifier;
      }
      dst[out + 3] = hasAlpha ? src[off] + scale * alpha[((i < 8 ? al : ah) >> (21 - (i & 7) * 3)) & 7] : 255;
    }
  }
  return dst;
}
