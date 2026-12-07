// Included in the partition containing the AArch64 four-weight position/normal leaf.
#include <wasm_simd128.h>

static int skin4_overlap(const unsigned char *a, uint32_t an,
                         const unsigned char *b, uint32_t bn) {
    uint64_t ap = (uintptr_t)a, bp = (uintptr_t)b;
    return ap < bp + bn && bp < ap + an;
}

#define SKIN4_SIMD __attribute__((target("simd128")))

static inline SKIN4_SIMD v128_t skin4_fma_needs_scalar(v128_t sum) {
    v128_t mag = wasm_v128_and(sum, wasm_i64x2_splat(INT64_MAX));
    v128_t midpoint = wasm_i64x2_eq(wasm_v128_and(mag, wasm_i64x2_splat(0x1fffffff)),
                                   wasm_i64x2_splat(0x10000000));
    // Below FLT_MIN, the midpoint bit depends on the exponent. Zero is exact.
    v128_t tiny = wasm_v128_and(wasm_i64x2_lt(mag, wasm_i64x2_splat(INT64_C(0x3810000000000000))),
                                wasm_i64x2_ne(mag, wasm_i64x2_splat(0)));
    return wasm_v128_or(midpoint, tiny);
}

static inline SKIN4_SIMD v128_t skin4_fma(v128_t a, v128_t b, v128_t c) {
#pragma clang fp contract(off)
    // A binary32 product is exact in binary64. Only a binary32 midpoint in
    // the rounded binary64 sum can make the final narrowing double-round.
    v128_t b64 = wasm_f64x2_promote_low_f32x4(b);
    v128_t lo = wasm_f64x2_add(wasm_f64x2_mul(wasm_f64x2_promote_low_f32x4(a), b64),
                              wasm_f64x2_promote_low_f32x4(c));
    v128_t hi = wasm_f64x2_add(wasm_f64x2_mul(wasm_f64x2_promote_low_f32x4(
                                  wasm_i64x2_shuffle(a, a, 1, 1)), b64),
                              wasm_f64x2_promote_low_f32x4(wasm_i64x2_shuffle(c, c, 1, 1)));
    if (wasm_v128_any_true(wasm_v128_or(skin4_fma_needs_scalar(lo), skin4_fma_needs_scalar(hi)))) {
        float w = wasm_f32x4_extract_lane(b, 0);
        return wasm_f32x4_make(fp_fmaf(wasm_f32x4_extract_lane(a, 0), w, wasm_f32x4_extract_lane(c, 0)),
                               fp_fmaf(wasm_f32x4_extract_lane(a, 1), w, wasm_f32x4_extract_lane(c, 1)),
                               fp_fmaf(wasm_f32x4_extract_lane(a, 2), w, wasm_f32x4_extract_lane(c, 2)),
                               fp_fmaf(wasm_f32x4_extract_lane(a, 3), w, wasm_f32x4_extract_lane(c, 3)));
    }
    return wasm_i64x2_shuffle(wasm_f32x4_demote_f64x2_zero(lo), wasm_f32x4_demote_f64x2_zero(hi), 0, 2);
}

static inline SKIN4_SIMD v128_t skin4_column(const unsigned char *m0, const unsigned char *m1,
                                             const unsigned char *m2, const unsigned char *m3,
                                             v128_t w0, v128_t w1, v128_t w2, v128_t w3) {
    v128_t col = wasm_f32x4_mul(wasm_v128_load(m0), w0);
    col = skin4_fma(wasm_v128_load(m1), w1, col);
    col = skin4_fma(wasm_v128_load(m2), w2, col);
    return skin4_fma(wasm_v128_load(m3), w3, col);
}

// 2 means a prefix was applied; the caller runs the final iteration up to
// the original checkpoint with its original live registers.
static SKIN4_SIMD int skin4_position_normal(Cpu *cpu, uint64_t weight_base) {
#pragma clang fp contract(off)
    uint64_t start = cpu->x[1], end = cpu->x[2], length = end - start;
    if (end <= start || length % 24u || length / 24u > UINT32_MAX / 32u) return 0;
    uint32_t total = length / 24u, count = total;
#if SIGNAL_POLL
    if (cpu->poll >= 1024u || (cpu->poll == 1023u && count > 1u)) return 0;
    if (count - 1u >= 1024u - cpu->poll) count = 1023u - cpu->poll;
#endif
    int prefix = count < total;
    uint32_t vertex_bytes = count * 24u, weight_bytes = count * 32u;
    uint32_t out_bytes = vertex_bytes + (prefix ? 4u : 0u);
    uint64_t dst = cpu->x[4], weight_end = weight_base + total * 32u;
    if (dst > UINT64_MAX - length || weight_end < weight_base ||
        (dst < end && start < dst + length) || (dst < weight_end && weight_base < dst + length)) return 0;
    const unsigned char *vertices = guest_contiguous_span(start, vertex_bytes);
    const unsigned char *weights = guest_contiguous_span(weight_base, weight_bytes);
    unsigned char *out = guest_contiguous_span(dst, out_bytes);
    if (!vertices || !weights || !out || skin4_overlap(out, out_bytes, vertices, vertex_bytes) ||
        skin4_overlap(out, out_bytes, weights, weight_bytes)) return 0;

    // Check the full referenced palette envelope once, before the first store.
    // A gap in sparse backing falls back rather than probing with address().
    v128_t lo = wasm_i32x4_splat(-1), hi = wasm_i32x4_splat(0);
    for (uint32_t i = 0; i < count; ++i) {
        v128_t indices = wasm_v128_load(weights + 32u * i + 16u);
        lo = wasm_u32x4_min(lo, indices);
        hi = wasm_u32x4_max(hi, indices);
    }
    lo = wasm_u32x4_min(lo, wasm_i32x4_shuffle(lo, lo, 2, 3, 0, 1));
    lo = wasm_u32x4_min(lo, wasm_i32x4_shuffle(lo, lo, 1, 0, 3, 2));
    hi = wasm_u32x4_max(hi, wasm_i32x4_shuffle(hi, hi, 2, 3, 0, 1));
    hi = wasm_u32x4_max(hi, wasm_i32x4_shuffle(hi, hi, 1, 0, 3, 2));
    uint32_t first = wasm_i32x4_extract_lane(lo, 0), last = wasm_i32x4_extract_lane(hi, 0);
    uint64_t offset = (uint64_t)first * 64u, palette_bytes = ((uint64_t)last - first + 1u) * 64u;
    if (palette_bytes > UINT32_MAX || cpu->x[0] > UINT64_MAX - offset - palette_bytes) return 0;
    const unsigned char *palette = guest_contiguous_span(cpu->x[0] + offset, (uint32_t)palette_bytes);
    if (!palette || skin4_overlap(out, out_bytes, palette, (uint32_t)palette_bytes)) return 0;

    for (uint32_t i = 0; i < count; ++i, vertices += 24, weights += 32, out += 24) {
        v128_t w = wasm_v128_load(weights);
        v128_t w0 = wasm_i32x4_shuffle(w, w, 0, 0, 0, 0), w1 = wasm_i32x4_shuffle(w, w, 1, 1, 1, 1);
        v128_t w2 = wasm_i32x4_shuffle(w, w, 2, 2, 2, 2), w3 = wasm_i32x4_shuffle(w, w, 3, 3, 3, 3);
        const unsigned char *m0 = palette + 64u * (raw_load4(weights + 16) - first);
        const unsigned char *m1 = palette + 64u * (raw_load4(weights + 20) - first);
        const unsigned char *m2 = palette + 64u * (raw_load4(weights + 24) - first);
        const unsigned char *m3 = palette + 64u * (raw_load4(weights + 28) - first);
        v128_t x = skin4_column(m0, m1, m2, m3, w0, w1, w2, w3);
        v128_t y = skin4_column(m0 + 16, m1 + 16, m2 + 16, m3 + 16, w0, w1, w2, w3);
        v128_t z = skin4_column(m0 + 32, m1 + 32, m2 + 32, m3 + 32, w0, w1, w2, w3);
        v128_t t = skin4_column(m0 + 48, m1 + 48, m2 + 48, m3 + 48, w0, w1, w2, w3);
        v128_t v = wasm_v128_load(vertices), tail = wasm_v128_load64_zero(vertices + 16);
        v128_t p = wasm_f32x4_mul(x, wasm_i32x4_shuffle(v, v, 0, 0, 0, 0));
        p = skin4_fma(y, wasm_i32x4_shuffle(v, v, 1, 1, 1, 1), p);
        p = skin4_fma(z, wasm_i32x4_shuffle(v, v, 2, 2, 2, 2), p);
        p = wasm_f32x4_add(p, t);
        v128_t n = wasm_f32x4_mul(x, wasm_i32x4_shuffle(v, v, 3, 3, 3, 3));
        n = skin4_fma(y, wasm_i32x4_shuffle(tail, tail, 0, 0, 0, 0), n);
        n = skin4_fma(z, wasm_i32x4_shuffle(tail, tail, 1, 1, 1, 1), n);
        // The lifted stores overlap their W lanes; only the last normal
        // omits W. The checked spans cover even the intermediate stores.
        wasm_v128_store(out, p);
        if (prefix || i + 1u < count) wasm_v128_store(out + 12, n);
        else {
            wasm_v128_store64_lane(out + 12, n, 0);
            wasm_v128_store32_lane(out + 20, n, 2);
        }
    }
#if SIGNAL_POLL
    cpu->poll += count - (unsigned)!prefix;
#endif
    if (!prefix) return 1;
    cpu->x[1] = start + vertex_bytes;
    cpu->x[3] = weight_base + weight_bytes;
    cpu->x[4] = dst + vertex_bytes;
    return 2;
}

#undef SKIN4_SIMD
