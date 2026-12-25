// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

@class CLVObfuscation;
@class CLVSession;

NS_ASSUME_NONNULL_BEGIN

/// Write the current time as TAI64N, or one nanosecond after `last` if the clock
/// has not moved past it. Peers ignore an initiation that is not newer than the
/// one before.
void CLVNextTimestamp(uint8_t timestamp[_Nonnull 12], const uint8_t last[_Nonnull 12]);

/// Noise_IKpsk2 with one peer. All messages have exactly the size that
/// CLVProtocol.h gives for them; the caller checks that.
@interface CLVHandshake : NSObject

/// We have sent an initiation and are waiting for the response.
@property (nonatomic, readonly) BOOL isInProgress;

/// nil if the two keys cannot be used together.
- (nullable instancetype)initWithPrivateKey:(const uint8_t *)privateKey
                              peerPublicKey:(const uint8_t *)peerPublicKey
                               presharedKey:(nullable const uint8_t *)presharedKey
                                obfuscation:(nullable CLVObfuscation *)obfuscation NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// The peer stays the same, so its old initiations must stay invalid.
- (void)continueTimestampsOf:(CLVHandshake *)other;

/// Whether a response to `localIndex` may still arrive.
- (BOOL)isWaitingWithLocalIndex:(uint32_t)localIndex;

- (void)writeInitiation:(uint8_t *)message localIndex:(uint32_t)localIndex;

/// Check an initiation and write the response to it. nil if it is not authentic
/// or is a replay. `makeLocalIndex` is called only when it is neither.
- (nullable CLVSession *)respondToInitiation:(const uint8_t *)initiation
                                        with:(uint8_t *)response
                                  localIndex:(uint32_t (^)(void))makeLocalIndex;

/// nil if this does not answer one of our last two initiations, or comes too
/// late. `roundTripTime` is set on success.
- (nullable CLVSession *)readResponse:(const uint8_t *)message roundTripTime:(double *)roundTripTime;

/// Keep the cookie for our next messages. NO if it does not answer our last one.
- (BOOL)readCookieReply:(const uint8_t *)message;

/// Stop waiting for a response.
- (void)cancel;

/// Drop keys of an unanswered initiation that is too old to be answered.
- (void)discardOldInitiation;

@end

NS_ASSUME_NONNULL_END
