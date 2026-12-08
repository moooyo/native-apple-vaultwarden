/*
 * Self-contained C99 implementation of RFC 9106 Argon2id (version 0x13)
 * and RFC 7693 BLAKE2b for OpenVault.
 */

#define __STDC_WANT_LIB_EXT1__ 1

#include "argon2.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define OV_ARGON2_BLOCK_SIZE 1024U
#define OV_ARGON2_QWORDS_IN_BLOCK 128U
#define OV_ARGON2_ADDRESSES_IN_BLOCK 128U
#define OV_ARGON2_PREHASH_DIGEST_LENGTH 64U
#define OV_ARGON2_PREHASH_SEED_LENGTH 72U
#define OV_ARGON2_SYNC_POINTS 4U
#define OV_ARGON2_VERSION 0x13U
#define OV_ARGON2_TYPE_ID 2U

#define OV_BLAKE2B_BLOCKBYTES 128U
#define OV_BLAKE2B_OUTBYTES 64U

void ov_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
#if defined(__STDC_LIB_EXT1__) || defined(__APPLE__)
    (void)memset_s(ptr, len, 0, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
#endif
}

static inline uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64U - n));
}

static inline uint64_t load64_le(const uint8_t *src) {
    return ((uint64_t)src[0]) |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static inline void store32_le(uint8_t *dst, uint32_t w) {
    dst[0] = (uint8_t)(w);
    dst[1] = (uint8_t)(w >> 8);
    dst[2] = (uint8_t)(w >> 16);
    dst[3] = (uint8_t)(w >> 24);
}

static inline void store64_le(uint8_t *dst, uint64_t w) {
    dst[0] = (uint8_t)(w);
    dst[1] = (uint8_t)(w >> 8);
    dst[2] = (uint8_t)(w >> 16);
    dst[3] = (uint8_t)(w >> 24);
    dst[4] = (uint8_t)(w >> 32);
    dst[5] = (uint8_t)(w >> 40);
    dst[6] = (uint8_t)(w >> 48);
    dst[7] = (uint8_t)(w >> 56);
}

/* ========================================================================= */
/* RFC 7693 BLAKE2b (unkeyed)                                                */
/* ========================================================================= */

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint64_t f[2];
    uint8_t buf[OV_BLAKE2B_BLOCKBYTES];
    size_t buflen;
    size_t outlen;
} ov_blake2b_state;

static const uint64_t ov_blake2b_iv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t ov_blake2b_sigma[12][16] = {
    { 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15},
    {14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3},
    {11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4},
    { 7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8},
    { 9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13},
    { 2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9},
    {12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11},
    {13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10},
    { 6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5},
    {10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0},
    { 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15},
    {14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3}
};

#define BLAKE2B_G(r, i, a, b, c, d)                         \
    do {                                                    \
        a = a + b + m[ov_blake2b_sigma[(r)][2 * (i) + 0]];  \
        d = rotr64(d ^ a, 32);                              \
        c = c + d;                                          \
        b = rotr64(b ^ c, 24);                              \
        a = a + b + m[ov_blake2b_sigma[(r)][2 * (i) + 1]];  \
        d = rotr64(d ^ a, 16);                              \
        c = c + d;                                          \
        b = rotr64(b ^ c, 63);                              \
    } while (0)

#define BLAKE2B_ROUND(r)                             \
    do {                                             \
        BLAKE2B_G(r, 0, v[0], v[4], v[ 8], v[12]);   \
        BLAKE2B_G(r, 1, v[1], v[5], v[ 9], v[13]);   \
        BLAKE2B_G(r, 2, v[2], v[6], v[10], v[14]);   \
        BLAKE2B_G(r, 3, v[3], v[7], v[11], v[15]);   \
        BLAKE2B_G(r, 4, v[0], v[5], v[10], v[15]);   \
        BLAKE2B_G(r, 5, v[1], v[6], v[11], v[12]);   \
        BLAKE2B_G(r, 6, v[2], v[7], v[ 8], v[13]);   \
        BLAKE2B_G(r, 7, v[3], v[4], v[ 9], v[14]);   \
    } while (0)

static void blake2b_increment_counter(ov_blake2b_state *S, uint64_t inc) {
    S->t[0] += inc;
    S->t[1] += (S->t[0] < inc) ? 1ULL : 0ULL;
}

static void blake2b_compress(ov_blake2b_state *S, const uint8_t block[OV_BLAKE2B_BLOCKBYTES]) {
    uint64_t m[16];
    uint64_t v[16];

    for (size_t i = 0; i < 16; ++i) {
        m[i] = load64_le(block + i * sizeof(uint64_t));
    }

    for (size_t i = 0; i < 8; ++i) {
        v[i] = S->h[i];
        v[i + 8] = ov_blake2b_iv[i];
    }

    v[12] ^= S->t[0];
    v[13] ^= S->t[1];
    v[14] ^= S->f[0];
    v[15] ^= S->f[1];

    BLAKE2B_ROUND(0);
    BLAKE2B_ROUND(1);
    BLAKE2B_ROUND(2);
    BLAKE2B_ROUND(3);
    BLAKE2B_ROUND(4);
    BLAKE2B_ROUND(5);
    BLAKE2B_ROUND(6);
    BLAKE2B_ROUND(7);
    BLAKE2B_ROUND(8);
    BLAKE2B_ROUND(9);
    BLAKE2B_ROUND(10);
    BLAKE2B_ROUND(11);

    for (size_t i = 0; i < 8; ++i) {
        S->h[i] ^= v[i] ^ v[i + 8];
    }

    ov_secure_zero(m, sizeof(m));
    ov_secure_zero(v, sizeof(v));
}

static void blake2b_init(ov_blake2b_state *S, size_t outlen) {
    memset(S, 0, sizeof(*S));
    for (size_t i = 0; i < 8; ++i) {
        S->h[i] = ov_blake2b_iv[i];
    }
    S->h[0] ^= 0x01010000ULL ^ (uint64_t)outlen;
    S->outlen = outlen;
}

static void blake2b_update(ov_blake2b_state *S, const void *pin, size_t inlen) {
    const uint8_t *in = (const uint8_t *)pin;
    if (inlen == 0) {
        return;
    }

    size_t left = S->buflen;
    size_t fill = OV_BLAKE2B_BLOCKBYTES - left;

    if (inlen > fill) {
        S->buflen = 0;
        memcpy(S->buf + left, in, fill);
        blake2b_increment_counter(S, OV_BLAKE2B_BLOCKBYTES);
        blake2b_compress(S, S->buf);
        in += fill;
        inlen -= fill;

        while (inlen > OV_BLAKE2B_BLOCKBYTES) {
            blake2b_increment_counter(S, OV_BLAKE2B_BLOCKBYTES);
            blake2b_compress(S, in);
            in += OV_BLAKE2B_BLOCKBYTES;
            inlen -= OV_BLAKE2B_BLOCKBYTES;
        }
    }

    memcpy(S->buf + S->buflen, in, inlen);
    S->buflen += inlen;
}

static void blake2b_final(ov_blake2b_state *S, uint8_t *out, size_t outlen) {
    uint8_t buffer[OV_BLAKE2B_OUTBYTES];

    blake2b_increment_counter(S, (uint64_t)S->buflen);
    S->f[0] = ~0ULL;
    memset(S->buf + S->buflen, 0, OV_BLAKE2B_BLOCKBYTES - S->buflen);
    blake2b_compress(S, S->buf);

    for (size_t i = 0; i < 8; ++i) {
        store64_le(buffer + i * sizeof(uint64_t), S->h[i]);
    }

    memcpy(out, buffer, outlen);
    ov_secure_zero(buffer, sizeof(buffer));
    ov_secure_zero(S, sizeof(*S));
}

static void blake2b_oneshot(uint8_t *out, size_t outlen, const void *in, size_t inlen) {
    ov_blake2b_state S;
    blake2b_init(&S, outlen);
    blake2b_update(&S, in, inlen);
    blake2b_final(&S, out, outlen);
}

/* RFC 9106 Section 3.3 variable-length hash function H' */
static void blake2b_long(uint8_t *out, size_t outlen, const void *in, size_t inlen) {
    uint8_t outlen_le[4];
    store32_le(outlen_le, (uint32_t)outlen);

    if (outlen <= OV_BLAKE2B_OUTBYTES) {
        ov_blake2b_state S;
        blake2b_init(&S, outlen);
        blake2b_update(&S, outlen_le, sizeof(outlen_le));
        blake2b_update(&S, in, inlen);
        blake2b_final(&S, out, outlen);
        return;
    }

    uint8_t out_buffer[OV_BLAKE2B_OUTBYTES];
    uint8_t in_buffer[OV_BLAKE2B_OUTBYTES];
    ov_blake2b_state S;

    blake2b_init(&S, OV_BLAKE2B_OUTBYTES);
    blake2b_update(&S, outlen_le, sizeof(outlen_le));
    blake2b_update(&S, in, inlen);
    blake2b_final(&S, out_buffer, OV_BLAKE2B_OUTBYTES);

    memcpy(out, out_buffer, OV_BLAKE2B_OUTBYTES / 2);
    out += OV_BLAKE2B_OUTBYTES / 2;

    size_t toproduce = outlen - (OV_BLAKE2B_OUTBYTES / 2);
    while (toproduce > OV_BLAKE2B_OUTBYTES) {
        memcpy(in_buffer, out_buffer, OV_BLAKE2B_OUTBYTES);
        blake2b_oneshot(out_buffer, OV_BLAKE2B_OUTBYTES, in_buffer, OV_BLAKE2B_OUTBYTES);
        memcpy(out, out_buffer, OV_BLAKE2B_OUTBYTES / 2);
        out += OV_BLAKE2B_OUTBYTES / 2;
        toproduce -= OV_BLAKE2B_OUTBYTES / 2;
    }

    memcpy(in_buffer, out_buffer, OV_BLAKE2B_OUTBYTES);
    blake2b_oneshot(out, toproduce, in_buffer, OV_BLAKE2B_OUTBYTES);

    ov_secure_zero(out_buffer, sizeof(out_buffer));
    ov_secure_zero(in_buffer, sizeof(in_buffer));
}

/* ========================================================================= */
/* RFC 9106 Argon2id core                                                    */
/* ========================================================================= */

typedef struct {
    uint64_t v[OV_ARGON2_QWORDS_IN_BLOCK];
} ov_block;

typedef struct {
    ov_block block_r;
    ov_block block_tmp;
} ov_fill_scratch;

static inline uint64_t fbla_mka(uint64_t x, uint64_t y) {
    const uint64_t m = 0xFFFFFFFFULL;
    const uint64_t xy = (x & m) * (y & m);
    return x + y + 2ULL * xy;
}

#define ARGON2_GB(a, b, c, d)     \
    do {                          \
        a = fbla_mka(a, b);       \
        d = rotr64(d ^ a, 32);    \
        c = fbla_mka(c, d);       \
        b = rotr64(b ^ c, 24);    \
        a = fbla_mka(a, b);       \
        d = rotr64(d ^ a, 16);    \
        c = fbla_mka(c, d);       \
        b = rotr64(b ^ c, 63);    \
    } while (0)

#define ARGON2_P(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15) \
    do {                                                                               \
        ARGON2_GB(v0, v4, v8, v12);                                                    \
        ARGON2_GB(v1, v5, v9, v13);                                                    \
        ARGON2_GB(v2, v6, v10, v14);                                                   \
        ARGON2_GB(v3, v7, v11, v15);                                                   \
        ARGON2_GB(v0, v5, v10, v15);                                                   \
        ARGON2_GB(v1, v6, v11, v12);                                                   \
        ARGON2_GB(v2, v7, v8, v13);                                                    \
        ARGON2_GB(v3, v4, v9, v14);                                                    \
    } while (0)

static void load_block(ov_block *dst, const uint8_t src[OV_ARGON2_BLOCK_SIZE]) {
    for (size_t i = 0; i < OV_ARGON2_QWORDS_IN_BLOCK; ++i) {
        dst->v[i] = load64_le(src + i * sizeof(uint64_t));
    }
}

static void store_block(uint8_t dst[OV_ARGON2_BLOCK_SIZE], const ov_block *src) {
    for (size_t i = 0; i < OV_ARGON2_QWORDS_IN_BLOCK; ++i) {
        store64_le(dst + i * sizeof(uint64_t), src->v[i]);
    }
}

static void fill_block(const ov_block *prev_block, const ov_block *ref_block,
                       ov_block *next_block, int with_xor, ov_fill_scratch *scratch) {
    ov_block *block_r = &scratch->block_r;
    ov_block *block_tmp = &scratch->block_tmp;

    for (size_t i = 0; i < OV_ARGON2_QWORDS_IN_BLOCK; ++i) {
        block_r->v[i] = ref_block->v[i] ^ prev_block->v[i];
    }

    *block_tmp = *block_r;

    if (with_xor) {
        for (size_t i = 0; i < OV_ARGON2_QWORDS_IN_BLOCK; ++i) {
            block_tmp->v[i] ^= next_block->v[i];
        }
    }

    /* Row-wise permutation P */
    for (size_t i = 0; i < 8; ++i) {
        ARGON2_P(
            block_r->v[16 * i + 0],  block_r->v[16 * i + 1],
            block_r->v[16 * i + 2],  block_r->v[16 * i + 3],
            block_r->v[16 * i + 4],  block_r->v[16 * i + 5],
            block_r->v[16 * i + 6],  block_r->v[16 * i + 7],
            block_r->v[16 * i + 8],  block_r->v[16 * i + 9],
            block_r->v[16 * i + 10], block_r->v[16 * i + 11],
            block_r->v[16 * i + 12], block_r->v[16 * i + 13],
            block_r->v[16 * i + 14], block_r->v[16 * i + 15]
        );
    }

    /* Column-wise permutation P */
    for (size_t i = 0; i < 8; ++i) {
        ARGON2_P(
            block_r->v[2 * i + 0],   block_r->v[2 * i + 1],
            block_r->v[2 * i + 16],  block_r->v[2 * i + 17],
            block_r->v[2 * i + 32],  block_r->v[2 * i + 33],
            block_r->v[2 * i + 48],  block_r->v[2 * i + 49],
            block_r->v[2 * i + 64],  block_r->v[2 * i + 65],
            block_r->v[2 * i + 80],  block_r->v[2 * i + 81],
            block_r->v[2 * i + 96],  block_r->v[2 * i + 97],
            block_r->v[2 * i + 112], block_r->v[2 * i + 113]
        );
    }

    for (size_t i = 0; i < OV_ARGON2_QWORDS_IN_BLOCK; ++i) {
        next_block->v[i] = block_tmp->v[i] ^ block_r->v[i];
    }
}

static void next_addresses(ov_block *address_block, ov_block *input_block,
                           const ov_block *zero_block, ov_fill_scratch *scratch) {
    input_block->v[6]++;
    fill_block(zero_block, input_block, address_block, 0, scratch);
    fill_block(zero_block, address_block, address_block, 0, scratch);
}

static uint32_t index_alpha(uint32_t pass, uint32_t slice, uint32_t index,
                            uint32_t lane_length, uint32_t segment_length,
                            uint32_t pseudo_rand, int same_lane) {
    uint32_t reference_area_size;
    if (pass == 0) {
        if (slice == 0) {
            reference_area_size = index - 1U;
        } else if (same_lane) {
            reference_area_size = slice * segment_length + index - 1U;
        } else {
            reference_area_size = slice * segment_length + ((index == 0U) ? (uint32_t)(-1) : 0U);
        }
    } else {
        if (same_lane) {
            reference_area_size = lane_length - segment_length + index - 1U;
        } else {
            reference_area_size = lane_length - segment_length + ((index == 0U) ? (uint32_t)(-1) : 0U);
        }
    }

    uint64_t relative_position = pseudo_rand;
    relative_position = (relative_position * relative_position) >> 32;
    relative_position = (uint64_t)reference_area_size - 1ULL -
                        (((uint64_t)reference_area_size * relative_position) >> 32);

    uint32_t start_position = 0U;
    if (pass != 0U) {
        start_position = (slice == OV_ARGON2_SYNC_POINTS - 1U) ? 0U : (slice + 1U) * segment_length;
    }

    return (uint32_t)(((uint64_t)start_position + relative_position) % lane_length);
}

static void fill_segment(ov_block *memory, uint32_t memory_blocks, uint32_t passes,
                         uint32_t lanes, uint32_t lane_length, uint32_t segment_length,
                         uint32_t pass, uint32_t lane, uint32_t slice,
                         ov_fill_scratch *scratch) {
    const int data_independent = (pass == 0U && slice < (OV_ARGON2_SYNC_POINTS / 2U));
    ov_block address_block;
    ov_block input_block;
    ov_block zero_block;

    if (data_independent) {
        memset(&zero_block, 0, sizeof(zero_block));
        memset(&input_block, 0, sizeof(input_block));
        input_block.v[0] = pass;
        input_block.v[1] = lane;
        input_block.v[2] = slice;
        input_block.v[3] = memory_blocks;
        input_block.v[4] = passes;
        input_block.v[5] = OV_ARGON2_TYPE_ID;
    }

    uint32_t starting_index = 0U;
    if (pass == 0U && slice == 0U) {
        starting_index = 2U;
        if (data_independent) {
            next_addresses(&address_block, &input_block, &zero_block, scratch);
        }
    }

    uint32_t curr_offset = lane * lane_length + slice * segment_length + starting_index;
    uint32_t prev_offset;
    if (curr_offset % lane_length == 0U) {
        prev_offset = curr_offset + lane_length - 1U;
    } else {
        prev_offset = curr_offset - 1U;
    }

    for (uint32_t i = starting_index; i < segment_length; ++i, ++curr_offset, ++prev_offset) {
        if (curr_offset % lane_length == 1U) {
            prev_offset = curr_offset - 1U;
        }

        uint64_t pseudo_rand;
        if (data_independent) {
            if (i % OV_ARGON2_ADDRESSES_IN_BLOCK == 0U) {
                next_addresses(&address_block, &input_block, &zero_block, scratch);
            }
            pseudo_rand = address_block.v[i % OV_ARGON2_ADDRESSES_IN_BLOCK];
        } else {
            pseudo_rand = memory[prev_offset].v[0];
        }

        uint32_t ref_lane = (uint32_t)((pseudo_rand >> 32) % lanes);
        if (pass == 0U && slice == 0U) {
            ref_lane = lane;
        }

        uint32_t ref_index = index_alpha(
            pass, slice, i, lane_length, segment_length,
            (uint32_t)(pseudo_rand & 0xFFFFFFFFULL),
            (ref_lane == lane) ? 1 : 0
        );

        const ov_block *ref_block = &memory[ref_lane * lane_length + ref_index];
        const ov_block *prev_block = &memory[prev_offset];
        ov_block *curr_block = &memory[curr_offset];

        fill_block(prev_block, ref_block, curr_block, (pass != 0U) ? 1 : 0, scratch);
    }

    if (data_independent) {
        ov_secure_zero(&address_block, sizeof(address_block));
        ov_secure_zero(&input_block, sizeof(input_block));
    }
}

int ov_argon2id_hash_raw_ext(
    uint32_t t_cost,
    uint32_t m_cost_kib,
    uint32_t parallelism,
    const void *pwd,
    size_t pwdlen,
    const void *salt,
    size_t saltlen,
    const void *secret,
    size_t secretlen,
    const void *ad,
    size_t adlen,
    void *hash,
    size_t hashlen
) {
    if (t_cost == 0U || parallelism == 0U || parallelism > 0xFFFFFFU) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if (hash == NULL || hashlen < 4U || hashlen > UINT32_MAX) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if ((pwd == NULL && pwdlen > 0U) || pwdlen > UINT32_MAX) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if (salt == NULL || saltlen < 8U || saltlen > UINT32_MAX) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if ((secret == NULL && secretlen > 0U) || secretlen > UINT32_MAX) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if ((ad == NULL && adlen > 0U) || adlen > UINT32_MAX) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if ((uint64_t)m_cost_kib < 8ULL * (uint64_t)parallelism) {
        return OV_ARGON2_INVALID_PARAM;
    }

    uint32_t segment_length = m_cost_kib / (OV_ARGON2_SYNC_POINTS * parallelism);
    uint32_t lane_length = segment_length * OV_ARGON2_SYNC_POINTS;
    uint32_t memory_blocks = lane_length * parallelism;

    if (segment_length < 2U || (size_t)memory_blocks > SIZE_MAX / sizeof(ov_block)) {
        return OV_ARGON2_INVALID_PARAM;
    }

    ov_block *memory = (ov_block *)calloc(memory_blocks, sizeof(ov_block));
    if (memory == NULL) {
        return OV_ARGON2_MEMORY_ALLOC_ERROR;
    }

    /* Step 1: Compute initial 64-byte hash H_0 */
    uint8_t blockhash[OV_ARGON2_PREHASH_SEED_LENGTH];
    uint8_t blockhash_bytes[OV_ARGON2_BLOCK_SIZE];
    uint8_t le32[4];
    ov_blake2b_state blake;

    blake2b_init(&blake, OV_ARGON2_PREHASH_DIGEST_LENGTH);

    store32_le(le32, parallelism);
    blake2b_update(&blake, le32, 4);
    store32_le(le32, (uint32_t)hashlen);
    blake2b_update(&blake, le32, 4);
    store32_le(le32, m_cost_kib);
    blake2b_update(&blake, le32, 4);
    store32_le(le32, t_cost);
    blake2b_update(&blake, le32, 4);
    store32_le(le32, OV_ARGON2_VERSION);
    blake2b_update(&blake, le32, 4);
    store32_le(le32, OV_ARGON2_TYPE_ID);
    blake2b_update(&blake, le32, 4);

    store32_le(le32, (uint32_t)pwdlen);
    blake2b_update(&blake, le32, 4);
    if (pwdlen > 0U) {
        blake2b_update(&blake, pwd, pwdlen);
    }

    store32_le(le32, (uint32_t)saltlen);
    blake2b_update(&blake, le32, 4);
    blake2b_update(&blake, salt, saltlen);

    store32_le(le32, (uint32_t)secretlen);
    blake2b_update(&blake, le32, 4);
    if (secretlen > 0U) {
        blake2b_update(&blake, secret, secretlen);
    }

    store32_le(le32, (uint32_t)adlen);
    blake2b_update(&blake, le32, 4);
    if (adlen > 0U) {
        blake2b_update(&blake, ad, adlen);
    }

    blake2b_final(&blake, blockhash, OV_ARGON2_PREHASH_DIGEST_LENGTH);

    /* Step 2: Fill first two blocks of each lane */
    for (uint32_t lane = 0U; lane < parallelism; ++lane) {
        store32_le(blockhash + OV_ARGON2_PREHASH_DIGEST_LENGTH, 0U);
        store32_le(blockhash + OV_ARGON2_PREHASH_DIGEST_LENGTH + 4U, lane);
        blake2b_long(blockhash_bytes, OV_ARGON2_BLOCK_SIZE, blockhash, OV_ARGON2_PREHASH_SEED_LENGTH);
        load_block(&memory[lane * lane_length + 0U], blockhash_bytes);

        store32_le(blockhash + OV_ARGON2_PREHASH_DIGEST_LENGTH, 1U);
        blake2b_long(blockhash_bytes, OV_ARGON2_BLOCK_SIZE, blockhash, OV_ARGON2_PREHASH_SEED_LENGTH);
        load_block(&memory[lane * lane_length + 1U], blockhash_bytes);
    }

    ov_secure_zero(blockhash, sizeof(blockhash));
    ov_secure_zero(blockhash_bytes, sizeof(blockhash_bytes));

    /* Step 3: Fill remaining memory blocks over t_cost passes */
    ov_fill_scratch scratch;
    for (uint32_t pass = 0U; pass < t_cost; ++pass) {
        for (uint32_t slice = 0U; slice < OV_ARGON2_SYNC_POINTS; ++slice) {
            for (uint32_t lane = 0U; lane < parallelism; ++lane) {
                fill_segment(
                    memory, memory_blocks, t_cost, parallelism,
                    lane_length, segment_length, pass, lane, slice, &scratch
                );
            }
        }
    }
    ov_secure_zero(&scratch, sizeof(scratch));

    /* Step 4: Finalize by XORing last column across all lanes */
    ov_block final_block = memory[lane_length - 1U];
    for (uint32_t lane = 1U; lane < parallelism; ++lane) {
        const ov_block *last_in_lane = &memory[lane * lane_length + (lane_length - 1U)];
        for (size_t i = 0; i < OV_ARGON2_QWORDS_IN_BLOCK; ++i) {
            final_block.v[i] ^= last_in_lane->v[i];
        }
    }

    store_block(blockhash_bytes, &final_block);
    blake2b_long((uint8_t *)hash, hashlen, blockhash_bytes, OV_ARGON2_BLOCK_SIZE);

    /* Step 5: Wipe all sensitive working memory before freeing */
    ov_secure_zero(&final_block, sizeof(final_block));
    ov_secure_zero(blockhash_bytes, sizeof(blockhash_bytes));
    ov_secure_zero(memory, (size_t)memory_blocks * sizeof(ov_block));
    free(memory);

    return OV_ARGON2_OK;
}

int ov_argon2id_hash_raw(
    uint32_t t_cost,
    uint32_t m_cost_kib,
    uint32_t parallelism,
    const void *pwd,
    size_t pwdlen,
    const void *salt,
    size_t saltlen,
    void *hash,
    size_t hashlen
) {
    return ov_argon2id_hash_raw_ext(
        t_cost, m_cost_kib, parallelism,
        pwd, pwdlen, salt, saltlen,
        NULL, 0U, NULL, 0U,
        hash, hashlen
    );
}
