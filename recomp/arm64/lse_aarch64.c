/* LSE atomics share the guest's sequentially consistent atomic model. */
#define LSE_SELECT(cmp, sign) (((old ^ (sign)) cmp (value ^ (sign))) ? old : value)
#if GUEST_SHARED
#define LSE_CAS(n, type) \
static type atomic_lse_cas##n(uint64_t a, type expected, type value) { \
    volatile type *p = atomic_slot##n(a); \
    (void)ATOMIC_REPLACE(p, expected, value); \
    return expected; \
}
#define LSE_RMW(n, type, name, builtin, operand, replacement) \
static type atomic_lse_##name##n(uint64_t a, type value) { \
    return __atomic_##builtin(atomic_slot##n(a), operand, __ATOMIC_SEQ_CST); \
}
#define LSE_MINMAX(n, type, name, cmp, sign) \
static type atomic_lse_##name##n(uint64_t a, type value) { \
    volatile type *p = atomic_slot##n(a); \
    type observed = ATOMIC_READ(p), old; \
    do { \
        old = observed; \
    } while (!ATOMIC_REPLACE(p, observed, LSE_SELECT(cmp, sign))); \
    return old; \
}
#else
#define LSE_CAS(n, type) \
static type atomic_lse_cas##n(uint64_t a, type expected, type value) { \
    volatile type *p = atomic_slot##n(a); \
    type old = ATOMIC_READ(p); \
    if (old == expected) ATOMIC_WRITE(p, value); \
    return old; \
}
#define LSE_RMW(n, type, name, builtin, operand, replacement) \
static type atomic_lse_##name##n(uint64_t a, type value) { \
    volatile type *p = atomic_slot##n(a); \
    type old = ATOMIC_READ(p); \
    ATOMIC_WRITE(p, replacement); \
    return old; \
}
#define LSE_MINMAX(n, type, name, cmp, sign) \
    LSE_RMW(n, type, name, unused, unused, LSE_SELECT(cmp, sign))
#endif

/* Flipping the sign bit orders two's-complement values as unsigned. */
#define LSE_SIGN(n, type) ((type)(UINT64_C(1) << (8 * (n) - 1)))
#define LSE_WIDTH(n, type) \
    LSE_CAS(n, type) \
    LSE_RMW(n, type, swp, exchange_n, value, value) \
    LSE_RMW(n, type, ldadd, fetch_add, value, old + value) \
    LSE_RMW(n, type, ldclr, fetch_and, (type)~value, old & ~value) \
    LSE_RMW(n, type, ldeor, fetch_xor, value, old ^ value) \
    LSE_RMW(n, type, ldset, fetch_or, value, old | value) \
    LSE_MINMAX(n, type, ldsmin, <, LSE_SIGN(n, type)) \
    LSE_MINMAX(n, type, ldsmax, >, LSE_SIGN(n, type)) \
    LSE_MINMAX(n, type, ldumin, <, 0) \
    LSE_MINMAX(n, type, ldumax, >, 0)
LSE_WIDTH(1, uint8_t)
LSE_WIDTH(2, uint16_t)
LSE_WIDTH(4, uint32_t)
LSE_WIDTH(8, uint64_t)
#undef LSE_WIDTH
#undef LSE_SIGN
#undef LSE_MINMAX
#undef LSE_RMW
#undef LSE_CAS
#undef LSE_SELECT

static uint64_t atomic_lse_casp4(uint64_t a, uint32_t expected_lo, uint32_t expected_hi,
                                 uint32_t value_lo, uint32_t value_hi) {
    return atomic_lse_cas8(a, (uint64_t)expected_hi << 32 | expected_lo,
                          (uint64_t)value_hi << 32 | value_lo);
}

static void atomic_lse_casp8(uint64_t a, uint64_t expected_lo, uint64_t expected_hi,
                              uint64_t value_lo, uint64_t value_hi,
                              uint64_t *out_lo, uint64_t *out_hi) {
    if (a & 15u) __builtin_trap();
    volatile uint64_t *p = (volatile uint64_t *)address(a, 16);
    /* Serialize with the existing 128-bit exclusive pair operations. */
#if GUEST_SHARED
    uint32_t *lock = lock_pair(a);
#endif
    uint64_t old_lo = ATOMIC_READ(p), old_hi = ATOMIC_READ(p + 1);
    if (old_lo == expected_lo && old_hi == expected_hi) {
        ATOMIC_WRITE(p, value_lo);
        ATOMIC_WRITE(p + 1, value_hi);
    }
#if GUEST_SHARED
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
#endif
    *out_lo = old_lo;
    if (out_hi) *out_hi = old_hi;
}
