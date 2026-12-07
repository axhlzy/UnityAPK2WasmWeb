// Included after the lifter runtime for box_d and unbox_d.
// AArch64 default FP mode: nearest-even, gradual underflow, NaN payloads.
typedef struct {
    uint64_t hi, lo;
} FpFmaWide;

// Return a nonzero finite magnitude as a 53-bit significand and the
// unbiased exponent of its leading bit (also for subnormal inputs).
static uint64_t fp_fma_unpack(uint64_t bits, int *exponent) {
    const uint64_t hidden = UINT64_C(1) << 52;
    uint64_t fraction = bits & (hidden - 1);
    unsigned biased = (unsigned)(bits >> 52);
    if (biased) {
        *exponent = (int)biased - 1023;
        return hidden | fraction;
    }
    int shift = __builtin_clzll(fraction) - 11;
    *exponent = -1022 - shift;
    return fraction << shift;
}

static FpFmaWide fp_fma_mul53(uint64_t a, uint64_t b) {
    uint64_t al = (uint32_t)a, ah = a >> 32;
    uint64_t bl = (uint32_t)b, bh = b >> 32;
    uint64_t bottom = al * bl;
    uint64_t middle = al * bh + ah * bl; // At most 54 bits.
    uint64_t lo = bottom + (middle << 32);
    return (FpFmaWide){ah * bh + (middle >> 32) + (lo < bottom), lo};
}

// Shift right, setting bit 0 if any discarded bit was nonzero.
static FpFmaWide fp_fma_shr_jam(FpFmaWide x, unsigned shift) {
    if (shift == 0) return x;
    if (shift < 64) {
        unsigned left = 64 - shift;
        return (FpFmaWide){x.hi >> shift,
                           (x.hi << left) | (x.lo >> shift) | ((x.lo << left) != 0)};
    }
    if (shift == 64) return (FpFmaWide){0, x.hi | (x.lo != 0)};
    if (shift < 128)
        return (FpFmaWide){0, (x.hi >> (shift - 64)) | ((x.lo | (x.hi << (128 - shift))) != 0)};
    return (FpFmaWide){0, (x.hi | x.lo) != 0};
}

static double fp_fma(double a, double b, double c) {
    const uint64_t sign_bit = UINT64_C(1) << 63;
    const uint64_t inf = UINT64_C(0x7ff0000000000000);
    const uint64_t quiet = UINT64_C(1) << 51;
    uint64_t ua = box_d(a), ub = box_d(b), uc = box_d(c);
    uint64_t ax = ua & ~sign_bit, bx = ub & ~sign_bit, cx = uc & ~sign_bit;
    uint64_t sign = (ua ^ ub) & sign_bit, csign = uc & sign_bit;
    if (ax >= inf || bx >= inf || cx >= inf) {
        // Arm selects signaling NaNs before quiet NaNs, in addend-first order.
        if (cx > inf && !(cx & quiet)) return unbox_d(uc | quiet);
        if (ax > inf && !(ax & quiet)) return unbox_d(ua | quiet);
        if (bx > inf && !(bx & quiet)) return unbox_d(ub | quiet);
        // Infinity times zero is invalid even with a quiet NaN addend.
        if ((ax == inf && !bx) || (bx == inf && !ax)) return unbox_d(inf | quiet);
        if (cx > inf) return c;
        if (ax > inf) return a;
        if (bx > inf) return b;
        if (ax == inf || bx == inf)
            return unbox_d(cx == inf && sign != csign ? inf | quiet : inf | sign);
        return c; // Infinite addend with a finite product.
    }
    if (!ax || !bx) return cx ? c : unbox_d(sign & csign);

    int ae, be;
    uint64_t as = fp_fma_unpack(ax, &ae), bs = fp_fma_unpack(bx, &be);
    FpFmaWide sum = fp_fma_mul53(as, bs);
    // Normalize the exact 105- or 106-bit product to bit 126, leaving
    // room for an addition carry at bit 127. The low 21+ bits are zero.
    int left = (sum.hi >> 41) ? 21 : 22;
    int scale = ae + be + (22 - left);
    sum = (FpFmaWide){(sum.hi << left) | (sum.lo >> (64 - left)), sum.lo << left};

    if (cx) {
        int ce;
        uint64_t cs = fp_fma_unpack(cx, &ce);
        FpFmaWide addend = {cs << 10, 0}; // 53 bits with leading bit at 126.
        // Significant cancellation needs a shift of at most one, which
        // loses no bits. If alignment loses bits, the result is rounded to
        // odd at bit 0: it is less than one unit from the exact magnitude
        // and cannot cross a binary64 rounding boundary at this scale.
        if (ce > scale) {
            sum = fp_fma_shr_jam(sum, (unsigned)(ce - scale));
            scale = ce;
        } else {
            addend = fp_fma_shr_jam(addend, (unsigned)(scale - ce));
        }
        if (sign == csign) {
            uint64_t lo = sum.lo + addend.lo;
            sum = (FpFmaWide){sum.hi + addend.hi + (lo < sum.lo), lo};
        } else {
            if (sum.hi < addend.hi || (sum.hi == addend.hi && sum.lo < addend.lo)) {
                FpFmaWide smaller = sum;
                sum = addend;
                addend = smaller;
                sign = csign;
            }
            sum = (FpFmaWide){sum.hi - addend.hi - (sum.lo < addend.lo), sum.lo - addend.lo};
        }
    }
    if (!(sum.hi | sum.lo)) return 0.0; // Exact cancellation.

    int top = sum.hi ? 127 - __builtin_clzll(sum.hi) : 63 - __builtin_clzll(sum.lo);
    int exponent = scale + top - 126;
    if (exponent > 1023) return unbox_d(sign | inf);
    if (exponent < -1075) return unbox_d(sign);
    int target = exponent < -1022 ? -1022 : exponent;
    int shift = top - 52 + (target - exponent);
    uint64_t significand;
    if (shift > 1) {
        // Keep the guard in bit 1 and all lower bits as sticky in bit 0.
        // Round up if guard is set and either sticky or retained bit 0 is set.
        uint64_t tail = fp_fma_shr_jam(sum, (unsigned)(shift - 2)).lo;
        significand = (tail >> 2) + ((tail & 2) && (tail & 5));
    } else if (shift == 1) {
        significand = (sum.lo >> 1) + ((sum.lo & 3) == 3);
    } else {
        significand = sum.lo << -shift;
    }
    // The implicit significand bit contributes one to the encoded exponent.
    // Addition also handles a rounded carry into the next exponent or infinity.
    return unbox_d(sign | (((uint64_t)(target + 1022) << 52) + significand));
}
