// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVSession.h"
#import "CLVBytes.h"
#import "CLVClock.h"
#import "CLVCrypto.h"
#import "CLVProtocol.h"
#import "CLVReplayWindow.h"

@implementation CLVSession {
    uint8_t _sendKey[CLV_KEY_SIZE];
    uint8_t _receiveKey[CLV_KEY_SIZE];
    uint32_t _peerIndex;
    uint64_t _sendCounter;
    CLVReplayWindow _window;

    BOOL _hasSentData;
    BOOL _hasReceivedData;
    BOOL _hasSentWhenDueForRekey;
}

- (instancetype)initWithSendKey:(const uint8_t *)sendKey
                     receiveKey:(const uint8_t *)receiveKey
                     localIndex:(uint32_t)localIndex
                      peerIndex:(uint32_t)peerIndex
                    isInitiator:(BOOL)isInitiator {
    self = [super init];
    if (self) {
        memcpy(_sendKey, sendKey, sizeof(_sendKey));
        memcpy(_receiveKey, receiveKey, sizeof(_receiveKey));
        _localIndex = localIndex;
        _peerIndex = peerIndex;
        _isInitiator = isInitiator;
        _createdAt = CLVNow();
    }
    return self;
}

- (void)dealloc {
    CLVWipe(_sendKey, sizeof(_sendKey));
    CLVWipe(_receiveKey, sizeof(_receiveKey));
}

- (double)age {
    return CLVNow() - _createdAt;
}

- (BOOL)isUsable {
    return self.age < CLV_REJECT_AFTER_TIME && _sendCounter < CLV_REJECT_AFTER_MESSAGES;
}

- (BOOL)shouldRekey {
    if (!_isInitiator) {
        return NO;
    }
    double age = self.age;
    // Keepalives count only when they are sent after the session has become old.
    // Otherwise the one that confirms the handshake would keep an idle tunnel
    // rekeying forever.
    if (age >= CLV_REKEY_AFTER_TIME && (_hasSentData || _hasSentWhenDueForRekey)) {
        return YES;
    }
    return age >= CLV_REJECT_AFTER_TIME - CLV_KEEPALIVE_TIMEOUT - CLV_REKEY_TIMEOUT && _hasReceivedData;
}

- (uint64_t)expectedPackets {
    return _window.next;
}

- (uint64_t)receivedPackets {
    return _window.received;
}

- (void)encrypt:(const uint8_t *)packet length:(size_t)length type:(uint32_t)type into:(uint8_t *)message {
    uint64_t counter = _sendCounter++;
    CLVWriteUInt32(message, type);
    CLVWriteUInt32(message + 4, _peerIndex);
    CLVWriteUInt64(message + 8, counter);
    CLVSeal(message + CLV_TRANSPORT_HEADER_SIZE, _sendKey, counter, packet, length, NULL, 0);

    _hasSentData |= (length > 0);
    _hasSentWhenDueForRekey |= (self.age >= CLV_REKEY_AFTER_TIME);
}

- (BOOL)decrypt:(const uint8_t *)message length:(size_t)length into:(uint8_t *)packet {
    uint64_t counter = CLVReadUInt64(message + 8);
    if (counter >= CLV_REJECT_AFTER_MESSAGES || self.age >= CLV_REJECT_AFTER_TIME) {
        return NO;
    }
    // Checked first because it is much cheaper than decrypting.
    if (!CLVReplayWindowAccepts(&_window, counter)) {
        return NO;
    }
    if (!CLVOpen(packet, _receiveKey, counter, message + CLV_TRANSPORT_HEADER_SIZE,
                 length - CLV_TRANSPORT_HEADER_SIZE, NULL, 0)) {
        return NO;
    }
    CLVReplayWindowInsert(&_window, counter);
    _hasReceivedData |= (length > CLV_TRANSPORT_OVERHEAD);
    return YES;
}

@end
