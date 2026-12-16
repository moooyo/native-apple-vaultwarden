/*
 * OpenVault Argon2 block compression with ARM64 NEON SIMD acceleration.
 *
 * Implements the same `fill_segment` contract as upstream `phc-winner-argon2/src/ref.c`
 * (RFC 9106 Section 3.5), accelerating the 1024-byte Blake2b/fBlaMka permutation using
 * 128-bit `uint64x2_t` NEON vectors on Apple Silicon (`__aarch64__`) and falling back
 * to scalar `blamka-round-ref.h` on other architectures.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "argon2.h"
#include "core.h"
#include "blake2/blake2-impl.h"
#include "blake2/blake2.h"

static inline void ov_wipe_stack(void *ptr, size_t len) {
#if defined(__APPLE__)
    (void)memset_s(ptr, len, 0, len);
#else
    secure_wipe_memory(ptr, len);
#endif
}

#if defined(__aarch64__)
#include <arm_neon.h>

typedef struct {
    uint64x2_t state[ARGON2_QWORDS_IN_BLOCK / 2];
    uint64x2_t block_tmp[ARGON2_QWORDS_IN_BLOCK / 2];
} ov_fill_scratch_t;

static inline uint64x2_t fBlaMka_neon(uint64x2_t x, uint64x2_t y) {
    uint32x2_t xl = vmovn_u64(x);
    uint32x2_t yl = vmovn_u64(y);
    uint64x2_t xy = vmull_u32(xl, yl);
    return vaddq_u64(vaddq_u64(x, y), vshlq_n_u64(xy, 1));
}

static inline uint64x2_t rotr64_32_neon(uint64x2_t x) {
    return vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(x)));
}

static inline uint64x2_t rotr64_24_neon(uint64x2_t x) {
    return vsriq_n_u64(vshlq_n_u64(x, 40), x, 24);
}

static inline uint64x2_t rotr64_16_neon(uint64x2_t x) {
    return vsriq_n_u64(vshlq_n_u64(x, 48), x, 16);
}

static inline uint64x2_t rotr64_63_neon(uint64x2_t x) {
    return vsriq_n_u64(vshlq_n_u64(x, 1), x, 63);
}

#define G_NEON(a, b, c, d)                                                     \
    do {                                                                       \
        a = fBlaMka_neon(a, b);                                                \
        d = rotr64_32_neon(veorq_u64(d, a));                                   \
        c = fBlaMka_neon(c, d);                                                \
        b = rotr64_24_neon(veorq_u64(b, c));                                   \
        a = fBlaMka_neon(a, b);                                                \
        d = rotr64_16_neon(veorq_u64(d, a));                                   \
        c = fBlaMka_neon(c, d);                                                \
        b = rotr64_63_neon(veorq_u64(b, c));                                   \
    } while ((void)0, 0)

#define BLAKE2_ROUND_NEON(A0, A1, B0, B1, C0, C1, D0, D1)                      \
    do {                                                                       \
        G_NEON(A0, B0, C0, D0);                                                \
        G_NEON(A1, B1, C1, D1);                                                \
        uint64x2_t tB0 = vextq_u64(B0, B1, 1);                                 \
        uint64x2_t tB1 = vextq_u64(B1, B0, 1);                                 \
        uint64x2_t tC0 = C1;                                                   \
        uint64x2_t tC1 = C0;                                                   \
        uint64x2_t tD0 = vextq_u64(D1, D0, 1);                                 \
        uint64x2_t tD1 = vextq_u64(D0, D1, 1);                                 \
        G_NEON(A0, tB0, tC0, tD0);                                             \
        G_NEON(A1, tB1, tC1, tD1);                                             \
        B0 = vextq_u64(tB1, tB0, 1);                                           \
        B1 = vextq_u64(tB0, tB1, 1);                                           \
        C0 = tC1;                                                              \
        C1 = tC0;                                                              \
        D0 = vextq_u64(tD0, tD1, 1);                                           \
        D1 = vextq_u64(tD1, tD0, 1);                                           \
    } while ((void)0, 0)

static void fill_block(const block *prev_block, const block *ref_block,
                       block *next_block, int with_xor,
                       ov_fill_scratch_t *scratch) {
    uint64x2_t *state = scratch->state;
    uint64x2_t *block_tmp = scratch->block_tmp;
    const uint64_t *prev_u64 = prev_block->v;
    const uint64_t *ref_u64 = ref_block->v;
    uint64_t *next_u64 = next_block->v;

    for (unsigned i = 0; i < ARGON2_QWORDS_IN_BLOCK / 2; ++i) {
        uint64x2_t r = veorq_u64(vld1q_u64(ref_u64 + 2 * i),
                                 vld1q_u64(prev_u64 + 2 * i));
        state[i] = r;
        block_tmp[i] = with_xor ? veorq_u64(r, vld1q_u64(next_u64 + 2 * i)) : r;
    }

    /* Columns: (0..15), (16..31), ..., (112..127) */
    for (unsigned i = 0; i < 8; ++i) {
        BLAKE2_ROUND_NEON(
            state[8 * i + 0], state[8 * i + 1],
            state[8 * i + 2], state[8 * i + 3],
            state[8 * i + 4], state[8 * i + 5],
            state[8 * i + 6], state[8 * i + 7]);
    }

    /* Rows: (0,1,16,17,...,112,113), ..., (14,15,30,31,...,126,127) */
    for (unsigned i = 0; i < 8; ++i) {
        BLAKE2_ROUND_NEON(
            state[i +  0], state[i +  8],
            state[i + 16], state[i + 24],
            state[i + 32], state[i + 40],
            state[i + 48], state[i + 56]);
    }

    for (unsigned i = 0; i < ARGON2_QWORDS_IN_BLOCK / 2; ++i) {
        vst1q_u64(next_u64 + 2 * i, veorq_u64(block_tmp[i], state[i]));
    }
}

#else
#include "blake2/blamka-round-ref.h"

typedef struct {
    block blockR;
    block block_tmp;
} ov_fill_scratch_t;

static void fill_block(const block *prev_block, const block *ref_block,
                       block *next_block, int with_xor,
                       ov_fill_scratch_t *scratch) {
    block *blockR = &scratch->blockR;
    block *block_tmp = &scratch->block_tmp;
    unsigned i;

    copy_block(blockR, ref_block);
    xor_block(blockR, prev_block);
    copy_block(block_tmp, blockR);
    if (with_xor) {
        xor_block(block_tmp, next_block);
    }

    for (i = 0; i < 8; ++i) {
        BLAKE2_ROUND_NOMSG(
            blockR->v[16 * i], blockR->v[16 * i + 1], blockR->v[16 * i + 2],
            blockR->v[16 * i + 3], blockR->v[16 * i + 4], blockR->v[16 * i + 5],
            blockR->v[16 * i + 6], blockR->v[16 * i + 7], blockR->v[16 * i + 8],
            blockR->v[16 * i + 9], blockR->v[16 * i + 10], blockR->v[16 * i + 11],
            blockR->v[16 * i + 12], blockR->v[16 * i + 13], blockR->v[16 * i + 14],
            blockR->v[16 * i + 15]);
    }

    for (i = 0; i < 8; ++i) {
        BLAKE2_ROUND_NOMSG(
            blockR->v[2 * i], blockR->v[2 * i + 1], blockR->v[2 * i + 16],
            blockR->v[2 * i + 17], blockR->v[2 * i + 32], blockR->v[2 * i + 33],
            blockR->v[2 * i + 48], blockR->v[2 * i + 49], blockR->v[2 * i + 64],
            blockR->v[2 * i + 65], blockR->v[2 * i + 80], blockR->v[2 * i + 81],
            blockR->v[2 * i + 96], blockR->v[2 * i + 97], blockR->v[2 * i + 112],
            blockR->v[2 * i + 113]);
    }

    copy_block(next_block, block_tmp);
    xor_block(next_block, blockR);
}
#endif

static void next_addresses(block *address_block, block *input_block,
                           const block *zero_block,
                           ov_fill_scratch_t *scratch) {
    input_block->v[6]++;
    fill_block(zero_block, input_block, address_block, 0, scratch);
    fill_block(zero_block, address_block, address_block, 0, scratch);
}

void fill_segment(const argon2_instance_t *instance,
                  argon2_position_t position) {
    block *ref_block = NULL, *curr_block = NULL;
    block address_block, input_block, zero_block;
    ov_fill_scratch_t scratch;
    uint64_t pseudo_rand, ref_index, ref_lane;
    uint32_t prev_offset, curr_offset;
    uint32_t starting_index;
    uint32_t i;
    int data_independent_addressing;

    if (instance == NULL) {
        return;
    }

    data_independent_addressing =
        (instance->type == Argon2_i) ||
        (instance->type == Argon2_id && (position.pass == 0) &&
         (position.slice < ARGON2_SYNC_POINTS / 2));

    if (data_independent_addressing) {
        init_block_value(&zero_block, 0);
        init_block_value(&input_block, 0);

        input_block.v[0] = position.pass;
        input_block.v[1] = position.lane;
        input_block.v[2] = position.slice;
        input_block.v[3] = instance->memory_blocks;
        input_block.v[4] = instance->passes;
        input_block.v[5] = instance->type;
    }

    starting_index = 0;

    if ((0 == position.pass) && (0 == position.slice)) {
        starting_index = 2;

        if (data_independent_addressing) {
            next_addresses(&address_block, &input_block, &zero_block, &scratch);
        }
    }

    curr_offset = position.lane * instance->lane_length +
                  position.slice * instance->segment_length + starting_index;

    if (0 == curr_offset % instance->lane_length) {
        prev_offset = curr_offset + instance->lane_length - 1;
    } else {
        prev_offset = curr_offset - 1;
    }

    for (i = starting_index; i < instance->segment_length;
         ++i, ++curr_offset, ++prev_offset) {
        if (curr_offset % instance->lane_length == 1) {
            prev_offset = curr_offset - 1;
        }

        if (data_independent_addressing) {
            if (i % ARGON2_ADDRESSES_IN_BLOCK == 0) {
                next_addresses(&address_block, &input_block, &zero_block, &scratch);
            }
            pseudo_rand = address_block.v[i % ARGON2_ADDRESSES_IN_BLOCK];
        } else {
            pseudo_rand = instance->memory[prev_offset].v[0];
        }

        ref_lane = ((pseudo_rand >> 32)) % instance->lanes;

        if ((position.pass == 0) && (position.slice == 0)) {
            ref_lane = position.lane;
        }

        position.index = i;
        ref_index = index_alpha(instance, &position, pseudo_rand & 0xFFFFFFFF,
                                ref_lane == position.lane);

        ref_block =
            instance->memory + instance->lane_length * ref_lane + ref_index;
        curr_block = instance->memory + curr_offset;
        if (ARGON2_VERSION_10 == instance->version) {
            fill_block(instance->memory + prev_offset, ref_block, curr_block, 0, &scratch);
        } else {
            fill_block(instance->memory + prev_offset, ref_block, curr_block,
                       position.pass == 0 ? 0 : 1, &scratch);
        }
    }

    ov_wipe_stack(&scratch, sizeof(scratch));
    if (data_independent_addressing) {
        ov_wipe_stack(&address_block, sizeof(address_block));
        ov_wipe_stack(&input_block, sizeof(input_block));
    }
}
