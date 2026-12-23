// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Prepare libsodium. Call before anything else in this file.
void CLVCryptoInit(void);

void CLVRandomBytes(void *out, size_t length);
/// A random number in 0 ..< `bound`.
uint32_t CLVRandomUniform(uint32_t bound);
void CLVWipe(void *bytes, size_t length);
BOOL CLVEqual(const void *a, const void *b, size_t length);

/// NO if the result is all zero, which means that the public key is not usable.
BOOL CLVSharedSecret(uint8_t out[_Nonnull 32], const uint8_t privateKey[_Nonnull 32],
                     const uint8_t publicKey[_Nonnull 32]);

/// BLAKE2s-256 of `a` followed by `b`.
void CLVHash(uint8_t out[_Nonnull 32], const void *a, size_t aLength, const void *b, size_t bLength);

/// Keyed BLAKE2s-128.
void CLVMAC(uint8_t out[_Nonnull 16], const void *key, size_t keyLength, const void *data, size_t length);

/// HMAC-BLAKE2s-256.
void CLVHMAC(uint8_t out[_Nonnull 32], const uint8_t key[_Nonnull 32], const void *_Nullable data, size_t length);

/// HKDF with one to three outputs. `out1` may be the same buffer as `key`.
void CLVDeriveKeys(const uint8_t key[_Nonnull 32], const void *_Nullable data, size_t length,
                   uint8_t *out1, uint8_t *_Nullable out2, uint8_t *_Nullable out3);

/// ChaCha20-Poly1305. Writes `length` + 16 bytes.
void CLVSeal(uint8_t *out, const uint8_t key[_Nonnull 32], uint64_t counter,
             const void *_Nullable plaintext, size_t length,
             const void *_Nullable additional, size_t additionalLength);

/// Writes `length` - 16 bytes. NO if the data is not authentic.
BOOL CLVOpen(uint8_t *_Nullable out, const uint8_t key[_Nonnull 32], uint64_t counter,
             const uint8_t *ciphertext, size_t length,
             const void *_Nullable additional, size_t additionalLength);

/// XChaCha20-Poly1305 for the 16 bytes of a cookie.
void CLVSealCookie(uint8_t out[_Nonnull 32], const uint8_t key[_Nonnull 32], const uint8_t nonce[_Nonnull 24],
                   const uint8_t cookie[_Nonnull 16], const uint8_t mac1[_Nonnull 16]);
BOOL CLVOpenCookie(uint8_t cookie[_Nonnull 16], const uint8_t key[_Nonnull 32], const uint8_t nonce[_Nonnull 24],
                   const uint8_t sealed[_Nonnull 32], const uint8_t mac1[_Nonnull 16]);

NS_ASSUME_NONNULL_END
