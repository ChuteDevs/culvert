// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVTunnel.h"
#import "CLVBytes.h"
#import "CLVClock.h"
#import "CLVCrypto.h"
#import "CLVHandshake.h"
#import "CLVLog.h"
#import "CLVObfuscation.h"
#import "CLVProtocol.h"
#import "CLVRateLimiter.h"
#import "CLVSession.h"
#import "CLVTimers.h"

@implementation CLVTunnel {
    uint32_t _index;
    uint8_t _handshakeCounter;
    uint8_t _peerPublicKey[CLV_KEY_SIZE];
    CLVObfuscation *_obfuscation;

    CLVHandshake *_handshake;
    CLVRateLimiter *_rateLimiter;
    CLVTimers *_timers;

    /// The last sessions, all of which can still receive.
    CLVSession *_sessions[CLV_SESSION_COUNT];
    NSUInteger _nextSlot;
    /// The session that we send with. One that the peer started becomes current
    /// when the peer has used it: until then our response may have been lost.
    CLVSession *_current;

    NSMutableArray<NSData *> *_queue;
    NSUInteger _preludeIndex;
    NSData *_prelude;
    double _lastHandshakeAt;
}

- (instancetype)initWithPrivateKey:(const uint8_t *)privateKey
                     peerPublicKey:(const uint8_t *)peerPublicKey
                      presharedKey:(const uint8_t *)presharedKey
               persistentKeepalive:(uint16_t)persistentKeepalive
                             index:(uint32_t)index
                       obfuscation:(CLVObfuscation *)obfuscation {
    self = [super init];
    if (self) {
        CLVCryptoInit();
        _index = index;
        memcpy(_peerPublicKey, peerPublicKey, sizeof(_peerPublicKey));
        _obfuscation = obfuscation.isEnabled ? obfuscation : nil;
        _preludeIndex = _obfuscation.preludeCount;
        _queue = [NSMutableArray array];
        _timers = [[CLVTimers alloc] init];
        _timers.persistentKeepalive = persistentKeepalive;
        _lastHandshakeAt = NAN;
        _lastRoundTripTime = -1;
        if (![self setPrivateKey:privateKey presharedKey:presharedKey]) {
            return nil;
        }
    }
    return self;
}

- (BOOL)setPrivateKey:(const uint8_t *)privateKey presharedKey:(const uint8_t *)presharedKey {
    CLVHandshake *handshake = [[CLVHandshake alloc] initWithPrivateKey:privateKey
                                                         peerPublicKey:_peerPublicKey
                                                          presharedKey:presharedKey
                                                           obfuscation:_obfuscation];
    if (!handshake) {
        return NO;
    }
    uint8_t publicKey[CLV_KEY_SIZE];
    culvert_derive_public_key(privateKey, publicKey);
    if (_handshake) {
        [self forgetEverything];
        [handshake continueTimestampsOf:_handshake];
    }
    _handshake = handshake;
    _rateLimiter = [[CLVRateLimiter alloc] initWithPublicKey:publicKey];
    return YES;
}

- (void)forgetEverything {
    for (NSUInteger i = 0; i < CLV_SESSION_COUNT; i++) {
        _sessions[i] = nil;
    }
    [self stopSending];
}

/// Drop what is waiting, and send nothing until there is a reason again. The
/// sessions can still receive: maybe the peer could not reach us either, and
/// then it still has them. The one that it uses becomes current again.
- (void)stopSending {
    _current = nil;
    [_queue removeAllObjects];
    _preludeIndex = _obfuscation.preludeCount;
    _prelude = nil;
    [_handshake cancel];
    [_timers reset];
}

#pragma mark - Properties

- (uint16_t)persistentKeepalive {
    return _timers.persistentKeepalive;
}

- (void)setPersistentKeepalive:(uint16_t)seconds {
    _timers.persistentKeepalive = seconds;
}

- (double)timeSinceLastHandshake {
    return isnan(_lastHandshakeAt) ? -1 : CLVNow() - _lastHandshakeAt;
}

/// Newer sessions count more: each one has three times the weight of the one
/// before it.
- (float)estimatedLoss {
    float weight = 9, sum = 0, totalWeight = 0;
    for (NSUInteger i = 1; i <= CLV_SESSION_COUNT; i++) {
        CLVSession *session = _sessions[(_nextSlot + CLV_SESSION_COUNT - i) % CLV_SESSION_COUNT];
        if (session.expectedPackets == 0) {
            continue;
        }
        sum += weight * (1 - (float)session.receivedPackets / (float)session.expectedPackets);
        totalWeight += weight;
        weight /= 3;
    }
    return totalWeight == 0 ? 0 : sum / totalWeight;
}

#pragma mark - Buffers

- (size_t)bufferSizeForPacketLength:(size_t)length {
    return MAX(self.minimumCapacity, [self datagramLengthForPacketLength:length]);
}

/// Enough for every message without an IP packet.
- (size_t)minimumCapacity {
    size_t initiation = [_obfuscation prefixLengthForType:CLVMessageInitiation] + CLV_INITIATION_SIZE;
    size_t response = [_obfuscation prefixLengthForType:CLVMessageResponse] + CLV_RESPONSE_SIZE;
    size_t cookieReply = [_obfuscation prefixLengthForType:CLVMessageCookieReply] + CLV_COOKIE_REPLY_SIZE;
    size_t keepalive = [self datagramLengthForPacketLength:0];
    return MAX(MAX(initiation, response), MAX(cookieReply, keepalive));
}

#pragma mark - Sending

- (int)writePacket:(const uint8_t *)packet
            length:(size_t)length
              into:(uint8_t *)buffer
          capacity:(size_t)capacity
              type:(int *)type {
    if (length > CLV_MAX_PACKET_SIZE) {
        return CULVERT_ERR_ARGUMENT;
    }
    if (capacity < [self bufferSizeForPacketLength:length]) {
        return CULVERT_ERR_BUFFER;
    }
    if (_current.isUsable) {
        return [self encrypt:packet length:length into:buffer type:type];
    }

    if (length > 0) {
        if (_queue.count < CLV_QUEUE_LIMIT) {
            [_queue addObject:[NSData dataWithBytes:packet length:length]];
        } else {
            CLVLog(CULVERT_LOG_DEBUG, @"[%u] queue is full, packet dropped", _index);
        }
    }
    if (!self.canStartHandshake) {
        return CULVERT_OK;
    }
    return [self startHandshakeInto:buffer type:type];
}

- (int)drainInto:(uint8_t *)buffer capacity:(size_t)capacity type:(int *)type {
    NSData *packet = _queue.firstObject;
    if (!packet || !_current.isUsable) {
        return CULVERT_OK;
    }
    if (capacity < [self datagramLengthForPacketLength:packet.length]) {
        return CULVERT_ERR_BUFFER;
    }
    [_queue removeObjectAtIndex:0];
    return [self encrypt:packet.bytes length:packet.length into:buffer type:type];
}

- (size_t)datagramLengthForPacketLength:(size_t)length {
    return [_obfuscation prefixLengthForType:CLVMessageTransport] + CLV_TRANSPORT_OVERHEAD + length;
}

/// The current session must be usable and the buffer large enough.
- (int)encrypt:(const uint8_t *)packet length:(size_t)length into:(uint8_t *)buffer type:(int *)type {
    uint8_t *message = [self writePrefixForType:CLVMessageTransport into:buffer];
    [_current encrypt:packet
               length:length
                 type:CLVHeaderForType(_obfuscation, CLVMessageTransport)
                 into:message];
    [_timers messageSentWithData:length > 0];
    _sentBytes += length;
    *type = CULVERT_PACKET_NETWORK;
    return (int)[self datagramLengthForPacketLength:length];
}

/// Fill the random prefix of a message. Returns where the message starts.
- (uint8_t *)writePrefixForType:(CLVMessageType)type into:(uint8_t *)buffer {
    size_t length = [_obfuscation prefixLengthForType:type];
    CLVRandomBytes(buffer, length);
    return buffer + length;
}

#pragma mark - Handshake

- (int)forceHandshakeInto:(uint8_t *)buffer capacity:(size_t)capacity type:(int *)type {
    if (capacity < self.minimumCapacity) {
        return CULVERT_ERR_BUFFER;
    }
    [_timers handshakeStarted];
    return [self startHandshakeInto:buffer type:type];
}

/// Whether we may start one that nobody asked for explicitly.
- (BOOL)canStartHandshake {
    return !_handshake.isInProgress && _timers.canStartHandshake;
}

/// Start a handshake, or send another initiation for the one in progress. The
/// buffer must have the minimum capacity.
- (int)startHandshakeInto:(uint8_t *)buffer type:(int *)type {
    if (!_handshake.isInProgress) {
        [_timers handshakeStarted];
    }
    uint8_t *message = [self writePrefixForType:CLVMessageInitiation into:buffer];
    [_handshake writeInitiation:message localIndex:[self nextLocalIndex]];
    [_timers initiationSent];
    _handshakeAttempts++;

    // Replaces what is left from an earlier initiation.
    _preludeIndex = 0;
    _prelude = nil;

    CLVLog(CULVERT_LOG_DEBUG, @"[%u] handshake initiation sent", _index);
    *type = CULVERT_PACKET_NETWORK;
    return (int)(message - buffer) + CLV_INITIATION_SIZE;
}

/// Different for each handshake, so that a late message finds its own session.
- (uint32_t)nextLocalIndex {
    uint32_t localIndex;
    do {
        _handshakeCounter++;
        localIndex = (_index << 8) | _handshakeCounter;
    } while ([self sessionWithLocalIndex:localIndex] || [_handshake isWaitingWithLocalIndex:localIndex]);
    return localIndex;
}

- (NSData *)nextPrelude {
    // Made one at a time, because the parameters can ask for a lot of them.
    if (!_prelude && _preludeIndex < _obfuscation.preludeCount) {
        _prelude = [_obfuscation makePreludeAtIndex:_preludeIndex];
    }
    return _prelude;
}

- (void)removeNextPrelude {
    _preludeIndex++;
    _prelude = nil;
}

- (void)addSession:(CLVSession *)session {
    if (_current && _sessions[_nextSlot] == _current) {
        _nextSlot = (_nextSlot + 1) % CLV_SESSION_COUNT;
    }
    _sessions[_nextSlot] = session;
    _nextSlot = (_nextSlot + 1) % CLV_SESSION_COUNT;
    _lastHandshakeAt = CLVNow();
    CLVLog(CULVERT_LOG_INFO, @"[%u] handshake complete, %@", _index,
           session.isInitiator ? @"started by us" : @"started by the peer");
}

- (nullable CLVSession *)sessionWithLocalIndex:(uint32_t)localIndex {
    for (NSUInteger i = 0; i < CLV_SESSION_COUNT; i++) {
        if (_sessions[i] && _sessions[i].localIndex == localIndex) {
            return _sessions[i];
        }
    }
    return nil;
}

#pragma mark - Receiving

- (int)readDatagram:(const uint8_t *)datagram
             length:(size_t)length
             source:(NSData *)source
               into:(uint8_t *)buffer
           capacity:(size_t)capacity
               type:(int *)type
        isAuthentic:(BOOL *)isAuthentic {
    if (capacity < self.minimumCapacity) {
        return CULVERT_ERR_BUFFER;
    }
    if (length > [self datagramLengthForPacketLength:CLV_MAX_PACKET_SIZE]) {
        return CULVERT_ERR_PACKET;
    }
    int result = CULVERT_ERR_PACKET;
    for (CLVMessageType messageType = CLVMessageInitiation; messageType <= CLVMessageTransport; messageType++) {
        if (!CLVDatagramMatchesType(_obfuscation, datagram, length, messageType)) {
            continue;
        }
        size_t prefixLength = [_obfuscation prefixLengthForType:messageType];
        result = [self readMessage:datagram + prefixLength
                            length:length - prefixLength
                       messageType:messageType
                            source:source
                              into:buffer
                          capacity:capacity
                              type:type
                       isAuthentic:isAuthentic];
        // Otherwise it may still be another type. Data can look like a handshake
        // message if H1 to H3 are ranges.
        if (*isAuthentic || result != CULVERT_ERR_PACKET) {
            break;
        }
    }
    return result;
}

- (int)readMessage:(const uint8_t *)message
            length:(size_t)length
       messageType:(CLVMessageType)messageType
            source:(NSData *)source
              into:(uint8_t *)buffer
          capacity:(size_t)capacity
              type:(int *)type
       isAuthentic:(BOOL *)isAuthentic {
    switch (messageType) {
        case CLVMessageInitiation:
        case CLVMessageResponse: {
            uint8_t reply[CLV_COOKIE_REPLY_SIZE];
            switch ([_rateLimiter checkMessage:message length:length source:source cookieReply:reply]) {
                case CLVVerdictAccept:
                    break;
                case CLVVerdictReject:
                    return CULVERT_ERR_PACKET;
                case CLVVerdictLimit:
                    return CULVERT_ERR_RATE_LIMITED;
                case CLVVerdictReplyWithCookie: {
                    CLVWriteUInt32(reply, CLVHeaderForType(_obfuscation, CLVMessageCookieReply));
                    uint8_t *start = [self writePrefixForType:CLVMessageCookieReply into:buffer];
                    memcpy(start, reply, sizeof(reply));
                    *type = CULVERT_PACKET_COOKIE;
                    return (int)(start - buffer) + CLV_COOKIE_REPLY_SIZE;
                }
            }
            return messageType == CLVMessageInitiation
                ? [self handleInitiation:message into:buffer type:type isAuthentic:isAuthentic]
                : [self handleResponse:message into:buffer capacity:capacity type:type isAuthentic:isAuthentic];
        }

        case CLVMessageCookieReply:
            // Anyone who sees our initiation and knows the peer's public key can
            // make one, so this is never authentic.
            if (![_handshake readCookieReply:message]) {
                return CULVERT_ERR_PACKET;
            }
            CLVLog(CULVERT_LOG_DEBUG, @"[%u] the peer is under load, using its cookie from now on", _index);
            return CULVERT_OK;

        case CLVMessageTransport:
            return [self handleTransport:message
                                  length:length
                                    into:buffer
                                capacity:capacity
                                    type:type
                             isAuthentic:isAuthentic];
    }
}

- (int)handleInitiation:(const uint8_t *)message
                   into:(uint8_t *)buffer
                   type:(int *)type
            isAuthentic:(BOOL *)isAuthentic {
    uint8_t *response = [self writePrefixForType:CLVMessageResponse into:buffer];
    CLVSession *session = [_handshake respondToInitiation:message with:response localIndex:^{
        return [self nextLocalIndex];
    }];
    if (!session) {
        CLVLog(CULVERT_LOG_DEBUG, @"[%u] handshake initiation rejected", _index);
        return CULVERT_ERR_HANDSHAKE;
    }
    *isAuthentic = YES;
    [self addSession:session];
    [_timers messageReceivedWithData:NO];
    [_timers responseSent];
    *type = CULVERT_PACKET_NETWORK;
    return (int)(response - buffer) + CLV_RESPONSE_SIZE;
}

- (int)handleResponse:(const uint8_t *)message
                 into:(uint8_t *)buffer
             capacity:(size_t)capacity
                 type:(int *)type
          isAuthentic:(BOOL *)isAuthentic {
    double roundTripTime = 0;
    CLVSession *session = [_handshake readResponse:message roundTripTime:&roundTripTime];
    if (!session) {
        CLVLog(CULVERT_LOG_DEBUG, @"[%u] handshake response rejected", _index);
        return CULVERT_ERR_HANDSHAKE;
    }
    *isAuthentic = YES;
    [self addSession:session];
    _current = session;
    _lastRoundTripTime = roundTripTime;
    [_timers messageReceivedWithData:NO];

    // The peer cannot use the session before it has received something in it.
    if (_queue.count > 0) {
        int written = [self drainInto:buffer capacity:capacity type:type];
        if (written > 0) {
            return written;
        }
    }
    return [self encrypt:NULL length:0 into:buffer type:type];
}

- (int)handleTransport:(const uint8_t *)message
                length:(size_t)length
                  into:(uint8_t *)buffer
              capacity:(size_t)capacity
                  type:(int *)type
           isAuthentic:(BOOL *)isAuthentic {
    CLVSession *session = [self sessionWithLocalIndex:CLVReadUInt32(message + 4)];
    if (!session) {
        return CULVERT_ERR_PACKET;
    }
    size_t packetLength = length - CLV_TRANSPORT_OVERHEAD;
    if (packetLength > capacity) {
        return CULVERT_ERR_BUFFER;
    }
    if (![session decrypt:message length:length into:buffer]) {
        return CULVERT_ERR_PACKET;
    }

    *isAuthentic = YES;
    if (!_current || session.createdAt > _current.createdAt) {
        _current = session;
    }
    [_timers messageReceivedWithData:packetLength > 0];
    if (packetLength == 0) {
        return CULVERT_OK;
    }

    // Peers may pad packets. The IP header has the real length.
    size_t realLength = 0;
    uint8_t version = buffer[0] >> 4;
    if (version == 4 && packetLength >= 20) {
        realLength = (size_t)buffer[2] << 8 | buffer[3];
        if (realLength < 20) {
            return CULVERT_ERR_PACKET;
        }
    } else if (version == 6 && packetLength >= 40) {
        realLength = 40 + ((size_t)buffer[4] << 8 | buffer[5]);
    } else {
        return CULVERT_ERR_PACKET;
    }
    if (realLength > packetLength) {
        return CULVERT_ERR_PACKET;
    }
    _receivedBytes += realLength;
    *type = (version == 4) ? CULVERT_PACKET_IPV4 : CULVERT_PACKET_IPV6;
    return (int)realLength;
}

#pragma mark - Timers

- (int)tickInto:(uint8_t *)buffer capacity:(size_t)capacity type:(int *)type {
    if (capacity < self.minimumCapacity) {
        return CULVERT_ERR_BUFFER;
    }
    [self discardOldKeys];

    // Packets can still be waiting here when the peer has never used a session
    // that it had started.
    BOOL isStuck = !_current && _queue.count > 0;
    if (self.canStartHandshake && (isStuck || _current.shouldRekey)) {
        return [self startHandshakeInto:buffer type:type];
    }

    switch ([_timers nextEventWithSession:_current != nil handshakeInProgress:_handshake.isInProgress]) {
        case CLVTimerEventGiveUp:
            [self stopSending];
            CLVLog(CULVERT_LOG_INFO, @"[%u] the peer does not answer, giving up", _index);
            return CULVERT_ERR_EXPIRED;

        case CLVTimerEventSendInitiation:
            return [self startHandshakeInto:buffer type:type];

        case CLVTimerEventSendKeepalive:
            return [self encrypt:NULL length:0 into:buffer type:type];

        case CLVTimerEventNone:
            return CULVERT_OK;
    }
}

- (void)discardOldKeys {
    for (NSUInteger i = 0; i < CLV_SESSION_COUNT; i++) {
        if (_sessions[i] && _sessions[i].age >= CLV_REJECT_AFTER_TIME) {
            _sessions[i] = nil;
        }
    }
    if (_current && !_current.isUsable) {
        _current = nil;
    }
    [_handshake discardOldInitiation];
}

@end
