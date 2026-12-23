// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, CLVTimerEvent) {
    CLVTimerEventNone,
    CLVTimerEventSendInitiation,
    CLVTimerEventSendKeepalive,
    /// Our initiations had no answer for CLV_REKEY_ATTEMPT_TIME, and nothing else
    /// has come from the peer either.
    CLVTimerEventGiveUp,
};

/// Decides when to send a handshake initiation or a keepalive.
///
/// This tracks time only. The tunnel reports what happens and asks for the next
/// event on every tick. Rekeying is up to CLVSession.
@interface CLVTimers : NSObject

/// Seconds, or 0 for none.
@property (nonatomic) uint16_t persistentKeepalive;

/// NO for CLV_REKEY_TIMEOUT after an initiation or a response. Otherwise two
/// peers that rekey at the same moment keep replacing each other's handshake.
@property (nonatomic, readonly) BOOL canStartHandshake;

/// The time to give up counts from here.
- (void)handshakeStarted;
- (void)initiationSent;
- (void)responseSent;
/// A transport message was sent. `hasData` unless it is a keepalive.
- (void)messageSentWithData:(BOOL)hasData;
/// An authentic message has arrived.
- (void)messageReceivedWithData:(BOOL)hasData;

- (CLVTimerEvent)nextEventWithSession:(BOOL)hasSession handshakeInProgress:(BOOL)isInProgress;

/// Forget everything except the persistent keepalive.
- (void)reset;

@end

NS_ASSUME_NONNULL_END
