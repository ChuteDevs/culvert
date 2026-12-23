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
    /// First initiation of the handshake in progress.
    double _handshakeStartedAt;
    double _nextRetryAt;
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
    _handshakeStartedAt = kNever;
    _nextRetryAt = kNever;
    _unansweredSince = kNever;
    _keepaliveOwedSince = kNever;
    _nextPersistentKeepaliveAt = CLVNow() + _persistentKeepalive;
}

- (void)setPersistentKeepalive:(uint16_t)seconds {
    _persistentKeepalive = seconds;
    _nextPersistentKeepaliveAt = -INFINITY;
}

- (void)initiationSentAsRetry:(BOOL)isRetry {
    double now = CLVNow();
    if (!isRetry) {
        _handshakeStartedAt = now;
    }
    // Up to 333 ms of jitter, so that two peers do not keep retrying in step.
    _nextRetryAt = now + CLV_REKEY_TIMEOUT + CLVRandomUniform(334) / 1000.0;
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
    if (hasData) {
        _keepaliveOwedSince = MIN(_keepaliveOwedSince, CLVNow());
    }
}

- (CLVTimerEvent)nextEventWithSession:(BOOL)hasSession handshakeInProgress:(BOOL)isInProgress {
    double now = CLVNow();

    if (isInProgress) {
        if (now >= _handshakeStartedAt + CLV_REKEY_ATTEMPT_TIME) {
            return CLVTimerEventGiveUp;
        }
        return now >= _nextRetryAt ? CLVTimerEventSendInitiation : CLVTimerEventNone;
    }

    if (now >= _unansweredSince + CLV_KEEPALIVE_TIMEOUT + CLV_REKEY_TIMEOUT) {
        _unansweredSince = kNever;
        return CLVTimerEventSendInitiation;
    }

    if (_persistentKeepalive > 0 && now >= _nextPersistentKeepaliveAt) {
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
