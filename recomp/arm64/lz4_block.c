/* Raw LZ4 blocks. Noncanonical and malformed inputs go back to the guest decoder. */
static int lz4_length(const uint8_t **cursor, const uint8_t *end, uint32_t *length) {
    unsigned extra;
    do {
        if (*cursor == end) return 0;
        extra = *(*cursor)++;
        if (*length > UINT32_MAX - extra) return 0;
        *length += extra;
    } while (extra == 255);
    return 1;
}

static void lz4_copy(uint8_t *out, const uint8_t *in, uint32_t length, uint32_t distance) {
    if (distance >= 8) {
        while (length >= 8) {
            uint64_t word;
            __builtin_memcpy(&word, in, 8);
            __builtin_memcpy(out, &word, 8);
            in += 8;
            out += 8;
            length -= 8;
        }
    } else if (distance == 1) {
        const uint64_t word = UINT64_C(0x0101010101010101) * *in;
        while (length >= 8) {
            __builtin_memcpy(out, &word, 8);
            out += 8;
            length -= 8;
        }
    }
    while (length--) *out++ = *in++;
}
static __attribute__((noinline)) int lz4_block(const uint8_t *in, uint8_t *out,
                                              uint32_t input_size, uint32_t capacity, int write) {
    const uint8_t *in_end = in + input_size;
    uint8_t *const dst = out, *const out_end = out + capacity;
    uint8_t *last_match = 0;
    while (in < in_end) {
        const unsigned token = *in++;
        uint32_t literals = token >> 4;
        if (literals == 15 && !lz4_length(&in, in_end, &literals)) return -1;
        if (literals > (uint32_t)(in_end - in) || literals > (uint32_t)(out_end - out)) return -1;
        if (write) lz4_copy(out, in, literals, 8);
        out += literals;
        in += literals;
        if (in == in_end) {
            if (last_match && (literals < 5 || out - last_match < 12)) return -1;
            return (int)(out - dst);
        }
        if (in_end - in < 2) return -1;
        const uint32_t offset = in[0] | (uint32_t)in[1] << 8;
        in += 2;
        if (!offset || offset > (uint32_t)(out - dst)) return -1;
        uint32_t match = (token & 15u) + 4u;
        if (match == 19 && !lz4_length(&in, in_end, &match)) return -1;
        if (match > (uint32_t)(out_end - out)) return -1;
        if (write) lz4_copy(out, out - offset, match, offset);
        last_match = out;
        out += match;
    }
    return -1;
}
