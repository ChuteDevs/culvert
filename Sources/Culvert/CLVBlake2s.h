/*
 * BLAKE2s reference implementation - RFC 7693
 *
 * Original: https://github.com/BLAKE2/BLAKE2 (CC0 / OpenSSL / Apache-2.0)
 * The names have a prefix here so that they cannot clash with another copy.
 *
 * SPDX-License-Identifier: CC0-1.0
 */

#ifndef CLV_BLAKE2S_H
#define CLV_BLAKE2S_H

#include <stddef.h>
#include <stdint.h>

#define CLV_BLAKE2S_BLOCKBYTES  64
#define CLV_BLAKE2S_OUTBYTES    32
#define CLV_BLAKE2S_KEYBYTES    32
#define CLV_BLAKE2S_SALTBYTES   8
#define CLV_BLAKE2S_PERSONALBYTES 8

typedef struct {
    uint32_t h[8];
    uint32_t t[2];
    uint32_t f[2];
    uint8_t  buf[CLV_BLAKE2S_BLOCKBYTES];
    size_t   buflen;
    uint8_t  outlen;
} clv_blake2s_state;

int clv_blake2s_init(clv_blake2s_state *S, size_t outlen);
int clv_blake2s_init_key(clv_blake2s_state *S, size_t outlen, const void *key, size_t keylen);
int clv_blake2s_update(clv_blake2s_state *S, const void *in, size_t inlen);
int clv_blake2s_final(clv_blake2s_state *S, void *out, size_t outlen);

/* One-shot: clv_blake2s(out, outlen, in, inlen, key, keylen)
   key may be NULL if keylen == 0. */
int clv_blake2s(void *out, size_t outlen,
            const void *in, size_t inlen,
            const void *key, size_t keylen);

#endif /* CLV_BLAKE2S_H */
