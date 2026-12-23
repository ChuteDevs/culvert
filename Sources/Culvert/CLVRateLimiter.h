// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, CLVVerdict) {
    CLVVerdictAccept,
    /// mac1 is wrong: the sender does not know our public key.
    CLVVerdictReject,
    /// Under load. Send the cookie reply instead of doing the handshake.
    CLVVerdictReplyWithCookie,
    /// Too many from this source even with a cookie, or under load without a
    /// source to make a cookie for.
    CLVVerdictLimit,
};

/// Limits how many handshake messages per second lead to public key operations.
@interface CLVRateLimiter : NSObject

- (instancetype)initWithPublicKey:(const uint8_t *)publicKey NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// Check an initiation or a response. `cookieReply` receives
/// CLV_COOKIE_REPLY_SIZE bytes for CLVVerdictReplyWithCookie.
- (CLVVerdict)checkMessage:(const uint8_t *)message
                    length:(size_t)length
                    source:(nullable NSData *)source
               cookieReply:(uint8_t *)cookieReply;

@end

NS_ASSUME_NONNULL_END
