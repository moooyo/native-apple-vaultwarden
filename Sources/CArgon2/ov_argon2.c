#include "ov_argon2.h"
#include "argon2.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static uint32_t ov_capped_threads(uint32_t parallelism) {
    long online = sysconf(_SC_NPROCESSORS_ONLN);
    if (online <= 1) {
        return 1;
    }
    uint32_t cores = online > (long)UINT32_MAX ? UINT32_MAX : (uint32_t)online;
    return parallelism < cores ? parallelism : cores;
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
    if (hash == NULL || hashlen < ARGON2_MIN_OUTLEN || hashlen > UINT32_MAX) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if (salt == NULL || saltlen < ARGON2_MIN_SALT_LENGTH || saltlen > UINT32_MAX) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if (pwdlen > UINT32_MAX || (pwdlen > 0 && pwd == NULL)) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if (secretlen > UINT32_MAX || (secretlen > 0 && secret == NULL)) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if (adlen > UINT32_MAX || (adlen > 0 && ad == NULL)) {
        return OV_ARGON2_INVALID_PARAM;
    }
    if (t_cost == 0 || parallelism == 0 || m_cost_kib < 8U * parallelism) {
        return OV_ARGON2_INVALID_PARAM;
    }

    argon2_context ctx;
    memset(&ctx, 0, sizeof(ctx));

    ctx.out = (uint8_t *)hash;
    ctx.outlen = (uint32_t)hashlen;
    ctx.pwd = pwdlen > 0 ? (uint8_t *)pwd : NULL;
    ctx.pwdlen = (uint32_t)pwdlen;
    ctx.salt = (uint8_t *)salt;
    ctx.saltlen = (uint32_t)saltlen;
    ctx.secret = secretlen > 0 ? (uint8_t *)secret : NULL;
    ctx.secretlen = (uint32_t)secretlen;
    ctx.ad = adlen > 0 ? (uint8_t *)ad : NULL;
    ctx.adlen = (uint32_t)adlen;
    ctx.t_cost = t_cost;
    ctx.m_cost = m_cost_kib;
    ctx.lanes = parallelism;
    ctx.threads = ov_capped_threads(parallelism);
    ctx.version = ARGON2_VERSION_13;
    /* Upstream `FLAG_clear_internal_memory = 1` always wipes working memory before free;
     * caller owns and erases pwd/secret buffers. */
    ctx.flags = ARGON2_DEFAULT_FLAGS;

    int rc = argon2_ctx(&ctx, Argon2_id);
    if (rc == ARGON2_OK) {
        return OV_ARGON2_OK;
    }
    if (rc == ARGON2_MEMORY_ALLOCATION_ERROR) {
        return OV_ARGON2_MEMORY_ALLOC_ERROR;
    }
    return OV_ARGON2_INVALID_PARAM;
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
        t_cost,
        m_cost_kib,
        parallelism,
        pwd,
        pwdlen,
        salt,
        saltlen,
        NULL,
        0,
        NULL,
        0,
        hash,
        hashlen
    );
}
