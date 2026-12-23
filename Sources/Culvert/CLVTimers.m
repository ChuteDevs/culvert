// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVTimers.h"
#import "CLVClock.h"
#import "CLVCrypto.h"
#import "CLVProtocol.h"

/// A time that has not come yet, for "this has not happened".
static const double kNever = INFINITY;

@implementation CLVTimers {
    double _giveUpAt;
    double _nextRetryAt;
    double _nextHandshakeAt;
    /// First data that we sent since the peer's last message.
    double _unansweredSince;
    /// First data that we received since our last message.
    double _keepaliveOwedSince;
    double _nextPersistentKeepaliveAt;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        [self reset];
        _nextPersistentKeepaliveAt = -INFINITY;
    }
    return self;
}

- (void)reset {
    _giveUpAt = kNever;
    _nextRetryAt = kNever;
    _nextHandshakeAt = -INFINITY;
    _unansweredSince = kNever;
    _keepaliveOwedSince = kNever;
    _nextPersistentKeepaliveAt = CLVNow() + _persistentKeepalive;
}

- (void)setPersistentKeepalive:(uint16_t)seconds {
    _persistentKeepalive = seconds;
    _nextPersistentKeepaliveAt = -INFINITY;
}

- (BOOL)canStartHandshake {
    return CLVNow() >= _nextHandshakeAt;
}

- (void)handshakeStarted {
    _giveUpAt = CLVNow() + CLV_REKEY_ATTEMPT_TIME;
}

- (void)initiationSent {
    double now = CLVNow();
    _nextHandshakeAt = now + CLV_REKEY_TIMEOUT;
    // Up to 333 ms of jitter, so that two peers do not keep retrying in step.
    _nextRetryAt = now + CLV_REKEY_TIMEOUT + CLVRandomUniform(334) / 1000.0;
    _keepaliveOwedSince = kNever;
}

- (void)responseSent {
    _nextHandshakeAt = CLVNow() + CLV_REKEY_TIMEOUT;
    _keepaliveOwedSince = kNever;
}

- (void)messageSentWithData:(BOOL)hasData {
    _keepaliveOwedSince = kNever;
    if (hasData) {
        _unansweredSince = MIN(_unansweredSince, CLVNow());
    }
}

- (void)messageReceivedWithData:(BOOL)hasData {
    _unansweredSince = kNever;
    _giveUpAt = CLVNow() + CLV_REKEY_ATTEMPT_TIME;
    if (hasData) {
        _keepaliveOwedSince = MIN(_keepaliveOwedSince, CLVNow());
    }
}

- (CLVTimerEvent)nextEventWithSession:(BOOL)hasSession handshakeInProgress:(BOOL)isInProgress {
    double now = CLVNow();

    if (isInProgress) {
        if (now >= _giveUpAt) {
            return CLVTimerEventGiveUp;
        }
        return now >= _nextRetryAt ? CLVTimerEventSendInitiation : CLVTimerEventNone;
    }

    BOOL canStart = self.canStartHandshake;
    if (canStart && now >= _unansweredSince + CLV_KEEPALIVE_TIMEOUT + CLV_REKEY_TIMEOUT) {
        _unansweredSince = kNever;
        return CLVTimerEventSendInitiation;
    }

    if (_persistentKeepalive > 0 && now >= _nextPersistentKeepaliveAt && (hasSession || canStart)) {
        _nextPersistentKeepaliveAt = now + _persistentKeepalive;
        // Without a session this has to bring one up. Otherwise an idle tunnel
        // would go silent for good once its session ends.
        return hasSession ? CLVTimerEventSendKeepalive : CLVTimerEventSendInitiation;
    }

    if (now >= _keepaliveOwedSince + CLV_KEEPALIVE_TIMEOUT) {
        _keepaliveOwedSince = kNever;
        return hasSession ? CLVTimerEventSendKeepalive : CLVTimerEventNone;
    }

    return CLVTimerEventNone;
}

@end
