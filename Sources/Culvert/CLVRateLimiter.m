// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVRateLimiter.h"
#import "CLVBytes.h"
#import "CLVClock.h"
#import "CLVCrypto.h"
#import "CLVProtocol.h"
#import <os/lock.h>

/// Handshake messages per second before a cookie is required.
static const NSUInteger kTotalLimit = 100;
static const NSUInteger kSourceLimit = 10;
/// The most that one source gets, even with a cookie. A peer needs far less.
static const NSUInteger kSourceLimitWithCookie = 20;

/// A cookie only proves that the sender receives what we send to its address.
/// All tunnels make the same one: with a common socket and private key, the sender
/// cannot tell which tunnel has answered, and it keeps only the last cookie.
static void MakeCookie(uint8_t cookie[CLV_MAC_SIZE], NSData *source) {
    static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
    static uint8_t secret[32];
    static double createdAt = -INFINITY;

    double now = CLVNow();
    os_unfair_lock_lock(&lock);
    // The clock goes back only when a test replaces it.
    if (now < createdAt || now - createdAt >= CLV_COOKIE_LIFETIME) {
        CLVRandomBytes(secret, sizeof(secret));
        createdAt = now;
    }
    CLVMAC(cookie, secret, sizeof(secret), source.bytes, source.length);
    os_unfair_lock_unlock(&lock);
}

@implementation CLVRateLimiter {
    uint8_t _mac1Key[32];
    uint8_t _cookieKey[32];

    double _periodStartedAt;
    NSUInteger _count;
    NSMutableDictionary<NSData *, NSNumber *> *_countBySource;
}

- (instancetype)initWithPublicKey:(const uint8_t *)publicKey {
    self = [super init];
    if (self) {
        CLVHash(_mac1Key, "mac1----", 8, publicKey, 32);
        CLVHash(_cookieKey, "cookie--", 8, publicKey, 32);
        _periodStartedAt = CLVNow();
        _countBySource = [NSMutableDictionary dictionary];
    }
    return self;
}

- (CLVVerdict)checkMessage:(const uint8_t *)message
                    length:(size_t)length
                    source:(NSData *)source
               cookieReply:(uint8_t *)cookieReply {
    const uint8_t *mac1 = message + length - 32;
    const uint8_t *mac2 = message + length - 16;
    uint8_t expected[CLV_MAC_SIZE];

    CLVMAC(expected, _mac1Key, sizeof(_mac1Key), message, length - 32);
    if (!CLVEqual(expected, mac1, sizeof(expected))) {
        return CLVVerdictReject;
    }

    if ([self isUnderLoadFrom:source]) {
        if (!source) {
            return CLVVerdictLimit;
        }
        // mac2 proves that the sender receives what we send to this address.
        uint8_t cookie[CLV_MAC_SIZE];
        MakeCookie(cookie, source);
        CLVMAC(expected, cookie, sizeof(cookie), message, length - 16);
        if (!CLVEqual(expected, mac2, sizeof(expected))) {
            CLVWriteUInt32(cookieReply, CLVMessageCookieReply);
            memcpy(cookieReply + 4, message + 4, 4);
            CLVRandomBytes(cookieReply + 8, 24);
            CLVSealCookie(cookieReply + 32, _cookieKey, cookieReply + 8, cookie, mac1);
            return CLVVerdictReplyWithCookie;
        }
        if (_countBySource[source].unsignedIntegerValue >= kSourceLimitWithCookie) {
            return CLVVerdictLimit;
        }
    }

    _count++;
    if (source) {
        _countBySource[source] = @(_countBySource[source].unsignedIntegerValue + 1);
    }
    return CLVVerdictAccept;
}

- (BOOL)isUnderLoadFrom:(NSData *)source {
    double now = CLVNow();
    if (now - _periodStartedAt >= 1.0) {
        _periodStartedAt = now;
        _count = 0;
        [_countBySource removeAllObjects];
    }
    return _count >= kTotalLimit || (source && _countBySource[source].unsignedIntegerValue >= kSourceLimit);
}

@end
