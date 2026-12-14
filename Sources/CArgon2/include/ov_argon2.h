#ifndef OV_ARGON2_H
#define OV_ARGON2_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OV_ARGON2_OK 0
#define OV_ARGON2_INVALID_PARAM (-1)
#define OV_ARGON2_MEMORY_ALLOC_ERROR (-2)

/*
 * Computes an RFC 9106 Argon2id (version 0x13) raw tag via audited upstream phc-winner-argon2.
 *
 * Returns OV_ARGON2_OK (0) on success, or a negative error code on failure.
 */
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
);

/*
 * Extended RFC 9106 Argon2id (version 0x13) raw tag supporting optional
 * secret key (K) and associated data (X), including RFC 9106 Section 5.3
 * test vector verification.
 */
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
);

/*
 * Securely zeros a memory region without compiler dead-store elimination.
 */
void ov_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* OV_ARGON2_H */
