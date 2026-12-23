// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVCrypto.h"
#import "CLVBlake2s.h"
#import "CLVBytes.h"
#import <Culvert/Culvert.h>

#if __has_include(<Clibsodium/sodium.h>)
#import <Clibsodium/sodium.h>
#else
#import <sodium.h>
#endif

void CLVCryptoInit(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (sodium_init() < 0) {
            [NSException raise:NSInternalInconsistencyException format:@"libsodium could not be initialized"];
        }
    });
}

void CLVRandomBytes(void *out, size_t length) {
    randombytes_buf(out, length);
}

uint32_t CLVRandomUniform(uint32_t bound) {
    return randombytes_uniform(bound);
}

void CLVWipe(void *bytes, size_t length) {
    sodium_memzero(bytes, length);
}

BOOL CLVEqual(const void *a, const void *b, size_t length) {
    return sodium_memcmp(a, b, length) == 0;
}

#pragma mark - Keys

BOOL CLVSharedSecret(uint8_t out[32], const uint8_t privateKey[32], const uint8_t publicKey[32]) {
    return crypto_scalarmult(out, privateKey, publicKey) == 0;
}

void culvert_generate_private_key(uint8_t private_key[32]) {
    CLVCryptoInit();
    randombytes_buf(private_key, 32);
    private_key[0] &= 248;
    private_key[31] = (private_key[31] & 127) | 64;
}

void culvert_derive_public_key(const uint8_t private_key[32], uint8_t public_key[32]) {
    CLVCryptoInit();
    crypto_scalarmult_base(public_key, private_key);
}

#pragma mark - BLAKE2s

void CLVHash(uint8_t out[32], const void *a, size_t aLength, const void *b, size_t bLength) {
    clv_blake2s_state state;
    clv_blake2s_init(&state, 32);
    clv_blake2s_update(&state, a, aLength);
    clv_blake2s_update(&state, b, bLength);
    clv_blake2s_final(&state, out, 32);
}

void CLVMAC(uint8_t out[16], const void *key, size_t keyLength, const void *data, size_t length) {
    clv_blake2s(out, 16, data, length, key, keyLength);
}

void CLVHMAC(uint8_t out[32], const uint8_t key[32], const void *data, size_t length) {
    uint8_t pad[CLV_BLAKE2S_BLOCKBYTES];
    uint8_t inner[32];

    memset(pad, 0x36, sizeof(pad));
    for (size_t i = 0; i < 32; i++) {
        pad[i] ^= key[i];
    }
    CLVHash(inner, pad, sizeof(pad), data, length);

    memset(pad, 0x5c, sizeof(pad));
    for (size_t i = 0; i < 32; i++) {
        pad[i] ^= key[i];
    }
    CLVHash(out, pad, sizeof(pad), inner, sizeof(inner));

    CLVWipe(pad, sizeof(pad));
    CLVWipe(inner, sizeof(inner));
}

void CLVDeriveKeys(const uint8_t key[32], const void *data, size_t length,
                   uint8_t *out1, uint8_t *out2, uint8_t *out3) {
    uint8_t secret[32];
    uint8_t input[33];
    CLVHMAC(secret, key, data, length);

    input[0] = 1;
    CLVHMAC(out1, secret, input, 1);
    if (out2) {
        memcpy(input, out1, 32);
        input[32] = 2;
        CLVHMAC(out2, secret, input, 33);
    }
    if (out2 && out3) {
        memcpy(input, out2, 32);
        input[32] = 3;
        CLVHMAC(out3, secret, input, 33);
    }

    CLVWipe(secret, sizeof(secret));
    CLVWipe(input, sizeof(input));
}

#pragma mark - Encryption

static void MakeNonce(uint8_t nonce[12], uint64_t counter) {
    memset(nonce, 0, 4);
    CLVWriteUInt64(nonce + 4, counter);
}

void CLVSeal(uint8_t *out, const uint8_t key[32], uint64_t counter,
             const void *plaintext, size_t length,
             const void *additional, size_t additionalLength) {
    uint8_t nonce[12];
    MakeNonce(nonce, counter);
    crypto_aead_chacha20poly1305_ietf_encrypt(out, NULL, plaintext, length,
                                              additional, additionalLength, NULL, nonce, key);
}

BOOL CLVOpen(uint8_t *out, const uint8_t key[32], uint64_t counter,
             const uint8_t *ciphertext, size_t length,
             const void *additional, size_t additionalLength) {
    uint8_t nonce[12];
    MakeNonce(nonce, counter);
    return crypto_aead_chacha20poly1305_ietf_decrypt(out, NULL, NULL, ciphertext, length,
                                                     additional, additionalLength, nonce, key) == 0;
}

void CLVSealCookie(uint8_t out[32], const uint8_t key[32], const uint8_t nonce[24],
                   const uint8_t cookie[16], const uint8_t mac1[16]) {
    crypto_aead_xchacha20poly1305_ietf_encrypt(out, NULL, cookie, 16, mac1, 16, NULL, nonce, key);
}

BOOL CLVOpenCookie(uint8_t cookie[16], const uint8_t key[32], const uint8_t nonce[24],
                   const uint8_t sealed[32], const uint8_t mac1[16]) {
    return crypto_aead_xchacha20poly1305_ietf_decrypt(cookie, NULL, NULL, sealed, 32, mac1, 16, nonce, key) == 0;
}
