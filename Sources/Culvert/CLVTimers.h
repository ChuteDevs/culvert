// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, CLVTimerEvent) {
    CLVTimerEventNone,
    CLVTimerEventSendInitiation,
    CLVTimerEventSendKeepalive,
    /// The peer has not answered any initiation for CLV_REKEY_ATTEMPT_TIME.
    CLVTimerEventGiveUp,
};

/// Decides when to send a handshake initiation or a keepalive.
///
/// This tracks time only. The tunnel reports what happens and asks for the next
/// event on every tick. Rekeying is up to CLVSession.
@interface CLVTimers : NSObject

/// Seconds, or 0 for none.
@property (nonatomic) uint16_t persistentKeepalive;

/// `isRetry` if the handshake was already in progress.
- (void)initiationSentAsRetry:(BOOL)isRetry;
/// Any other message was sent. `hasData` unless it is a keepalive or a response.
- (void)messageSentWithData:(BOOL)hasData;
/// An authentic message has arrived.
- (void)messageReceivedWithData:(BOOL)hasData;

- (CLVTimerEvent)nextEventWithSession:(BOOL)hasSession handshakeInProgress:(BOOL)isInProgress;

/// Forget everything except the persistent keepalive.
- (void)reset;

@end

NS_ASSUME_NONNULL_END
