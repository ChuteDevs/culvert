// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVHandshake.h"
#import "CLVBytes.h"
#import "CLVClock.h"
#import "CLVCrypto.h"
#import "CLVObfuscation.h"
#import "CLVProtocol.h"
#import "CLVSession.h"
#import <time.h>

#pragma mark - Noise state

/// The running chaining key and transcript hash.
typedef struct {
    uint8_t chainingKey[32];
    uint8_t hash[32];
} NoiseState;

static NoiseState NoiseStart(const uint8_t responderPublicKey[32]) {
    static NoiseState initial;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        static const char construction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
        static const char identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
        CLVHash(initial.chainingKey, construction, sizeof(construction) - 1, "", 0);
        CLVHash(initial.hash, initial.chainingKey, 32, identifier, sizeof(identifier) - 1);
    });
    NoiseState state = initial;
    CLVHash(state.hash, state.hash, 32, responderPublicKey, 32);
    return state;
}

static void NoiseMixHash(NoiseState *state, const void *data, size_t length) {
    CLVHash(state->hash, state->hash, 32, data, length);
}

static void NoiseMixKey(NoiseState *state, const uint8_t secret[32], uint8_t *_Nullable key) {
    CLVDeriveKeys(state->chainingKey, secret, 32, state->chainingKey, key, NULL);
}

static void NoiseMixEphemeral(NoiseState *state, const uint8_t publicKey[32]) {
    NoiseMixHash(state, publicKey, 32);
    NoiseMixKey(state, publicKey, NULL);
}

static BOOL NoiseMixSharedSecret(NoiseState *state, const uint8_t privateKey[32],
                                 const uint8_t publicKey[32], uint8_t *_Nullable key) {
    uint8_t secret[32];
    BOOL valid = CLVSharedSecret(secret, privateKey, publicKey);
    if (valid) {
        NoiseMixKey(state, secret, key);
    }
    CLVWipe(secret, sizeof(secret));
    return valid;
}

static void NoiseMixPresharedKey(NoiseState *state, const uint8_t presharedKey[32], uint8_t key[32]) {
    uint8_t temporary[32];
    CLVDeriveKeys(state->chainingKey, presharedKey, 32, state->chainingKey, temporary, key);
    NoiseMixHash(state, temporary, 32);
    CLVWipe(temporary, sizeof(temporary));
}

static void NoiseSeal(NoiseState *state, uint8_t *out, const uint8_t key[32],
                      const void *_Nullable plaintext, size_t length) {
    CLVSeal(out, key, 0, plaintext, length, state->hash, 32);
    NoiseMixHash(state, out, length + CLV_TAG_SIZE);
}

static BOOL NoiseOpen(NoiseState *state, uint8_t *_Nullable out, const uint8_t key[32],
                      const uint8_t *ciphertext, size_t length) {
    if (!CLVOpen(out, key, 0, ciphertext, length, state->hash, 32)) {
        return NO;
    }
    NoiseMixHash(state, ciphertext, length);
    return YES;
}

#pragma mark - Message layout

// Initiation: type 4, sender 4, ephemeral 32, static 32+16, timestamp 12+16, macs 32
enum { kInitiationEphemeral = 8, kInitiationStatic = 40, kInitiationTimestamp = 88 };
// Response: type 4, sender 4, receiver 4, ephemeral 32, empty 0+16, macs 32
enum { kResponseEphemeral = 12, kResponseEmpty = 44 };
// Cookie reply: type 4, receiver 4, nonce 24, cookie 16+16
enum { kCookieNonce = 8, kCookieSealed = 32 };

#pragma mark - Timestamp

static void WriteTimestamp(uint8_t timestamp[12], uint64_t seconds, uint32_t nanoseconds) {
    seconds = CFSwapInt64HostToBig(seconds);
    nanoseconds = CFSwapInt32HostToBig(nanoseconds);
    memcpy(timestamp, &seconds, 8);
    memcpy(timestamp + 8, &nanoseconds, 4);
}

void CLVNextTimestamp(uint8_t timestamp[12], const uint8_t last[12]) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);

    // `timestamp` may be the same buffer as `last`, so it is written at the end.
    uint8_t next[CLV_TIMESTAMP_SIZE];
    WriteTimestamp(next, (uint64_t)now.tv_sec + 0x400000000000000aULL, (uint32_t)now.tv_nsec);

    // Big-endian, so the byte order is also the time order.
    if (memcmp(next, last, CLV_TIMESTAMP_SIZE) <= 0) {
        uint64_t seconds;
        uint32_t nanoseconds;
        memcpy(&seconds, last, 8);
        memcpy(&nanoseconds, last + 8, 4);
        seconds = CFSwapInt64BigToHost(seconds);
        nanoseconds = CFSwapInt32BigToHost(nanoseconds) + 1;
        if (nanoseconds >= NSEC_PER_SEC) {
            nanoseconds = 0;
            seconds++;
        }
        WriteTimestamp(next, seconds, nanoseconds);
    }
    memcpy(timestamp, next, CLV_TIMESTAMP_SIZE);
}

#pragma mark - Initiation that waits for a response

/// How long the response may take once we no longer repeat an initiation. While
/// we repeat it, an initiation is one of the last two for at least this long.
static const double kLateResponseTime = 2 * CLV_REKEY_TIMEOUT;

@interface CLVPendingInitiation : NSObject {
@public
    uint32_t _localIndex;
    uint8_t _ephemeralPrivateKey[CLV_KEY_SIZE];
    NoiseState _state;
    double _sentAt;
    /// A response that arrives later is not accepted.
    double _answerBy;
}
@end

@implementation CLVPendingInitiation

- (void)dealloc {
    CLVWipe(_ephemeralPrivateKey, sizeof(_ephemeralPrivateKey));
    CLVWipe(&_state, sizeof(_state));
}

@end

#pragma mark -

@implementation CLVHandshake {
    CLVObfuscation *_obfuscation;
    uint8_t _privateKey[CLV_KEY_SIZE];
    uint8_t _publicKey[CLV_KEY_SIZE];
    uint8_t _peerPublicKey[CLV_KEY_SIZE];
    uint8_t _presharedKey[CLV_KEY_SIZE];
    /// Of our private key and the peer's public key.
    uint8_t _staticSecret[CLV_KEY_SIZE];
    uint8_t _mac1Key[CLV_KEY_SIZE];
    uint8_t _cookieKey[CLV_KEY_SIZE];

    CLVPendingInitiation *_current;
    /// The one before. Its response may still arrive on a slow network.
    CLVPendingInitiation *_previous;

    uint8_t _lastSentTimestamp[CLV_TIMESTAMP_SIZE];
    uint8_t _lastReceivedTimestamp[CLV_TIMESTAMP_SIZE];

    uint32_t _lastSentIndex;
    uint8_t _lastSentMAC1[CLV_MAC_SIZE];
    BOOL _hasSentMAC1;
    uint8_t _cookie[CLV_MAC_SIZE];
    BOOL _hasCookie;
    double _cookieReceivedAt;
}

- (instancetype)initWithPrivateKey:(const uint8_t *)privateKey
                     peerPublicKey:(const uint8_t *)peerPublicKey
                      presharedKey:(const uint8_t *)presharedKey
                       obfuscation:(CLVObfuscation *)obfuscation {
    self = [super init];
    if (self) {
        _obfuscation = obfuscation;
        memcpy(_privateKey, privateKey, sizeof(_privateKey));
        memcpy(_peerPublicKey, peerPublicKey, sizeof(_peerPublicKey));
        if (presharedKey) {
            memcpy(_presharedKey, presharedKey, sizeof(_presharedKey));
        }
        culvert_derive_public_key(_privateKey, _publicKey);
        if (!CLVSharedSecret(_staticSecret, _privateKey, _peerPublicKey)) {
            return nil;
        }
        CLVHash(_mac1Key, "mac1----", 8, _peerPublicKey, 32);
        CLVHash(_cookieKey, "cookie--", 8, _peerPublicKey, 32);
    }
    return self;
}

- (void)dealloc {
    CLVWipe(_privateKey, sizeof(_privateKey));
    CLVWipe(_presharedKey, sizeof(_presharedKey));
    CLVWipe(_staticSecret, sizeof(_staticSecret));
    CLVWipe(_cookie, sizeof(_cookie));
}

- (BOOL)isInProgress {
    return _current != nil;
}

- (void)cancel {
    _current = nil;
    _previous = nil;
}

- (void)continueTimestampsOf:(CLVHandshake *)other {
    memcpy(_lastSentTimestamp, other->_lastSentTimestamp, sizeof(_lastSentTimestamp));
    memcpy(_lastReceivedTimestamp, other->_lastReceivedTimestamp, sizeof(_lastReceivedTimestamp));
}

- (BOOL)isWaitingWithLocalIndex:(uint32_t)localIndex {
    return (_current && _current->_localIndex == localIndex) || (_previous && _previous->_localIndex == localIndex);
}

- (void)discardOldInitiation {
    if (_previous && CLVNow() >= _previous->_answerBy) {
        _previous = nil;
    }
}

#pragma mark - Initiator

- (void)writeInitiation:(uint8_t *)message localIndex:(uint32_t)localIndex {
    CLVPendingInitiation *pending = [[CLVPendingInitiation alloc] init];
    pending->_localIndex = localIndex;
    pending->_sentAt = CLVNow();
    pending->_answerBy = pending->_sentAt + CLV_REKEY_ATTEMPT_TIME;
    culvert_generate_private_key(pending->_ephemeralPrivateKey);

    NoiseState state = NoiseStart(_peerPublicKey);
    uint8_t key[32];

    // The type may be a magic header. mac1 covers it, so it has to be in place
    // before the macs are computed.
    CLVWriteUInt32(message, CLVHeaderForType(_obfuscation, CLVMessageInitiation));
    CLVWriteUInt32(message + 4, localIndex);

    uint8_t *ephemeral = message + kInitiationEphemeral;
    culvert_derive_public_key(pending->_ephemeralPrivateKey, ephemeral);
    NoiseMixEphemeral(&state, ephemeral);

    // Cannot fail: the initializer has checked the peer's public key.
    (void)NoiseMixSharedSecret(&state, pending->_ephemeralPrivateKey, _peerPublicKey, key);
    NoiseSeal(&state, message + kInitiationStatic, key, _publicKey, 32);

    NoiseMixKey(&state, _staticSecret, key);
    CLVNextTimestamp(_lastSentTimestamp, _lastSentTimestamp);
    NoiseSeal(&state, message + kInitiationTimestamp, key, _lastSentTimestamp, CLV_TIMESTAMP_SIZE);

    [self appendMACsTo:message length:CLV_INITIATION_SIZE localIndex:localIndex];

    pending->_state = state;
    // Without a current one, the previous one may still get its response: see
    // -respondToInitiation:with:localIndex:.
    if (_current) {
        _previous = _current;
    }
    _current = pending;

    CLVWipe(key, sizeof(key));
    CLVWipe(&state, sizeof(state));
}

- (CLVSession *)readResponse:(const uint8_t *)message roundTripTime:(double *)roundTripTime {
    uint32_t peerIndex = CLVReadUInt32(message + 4);
    uint32_t localIndex = CLVReadUInt32(message + 8);
    CLVPendingInitiation *pending = nil;
    if (_current && _current->_localIndex == localIndex) {
        pending = _current;
    } else if (_previous && _previous->_localIndex == localIndex) {
        pending = _previous;
    } else {
        return nil;
    }
    // Held back and delivered later, a response would start a session that the
    // peer may no longer have, and everything we send would be lost in it.
    if (CLVNow() >= pending->_answerBy) {
        return nil;
    }

    const uint8_t *ephemeral = message + kResponseEphemeral;
    NoiseState state = pending->_state;
    uint8_t key[32];
    CLVSession *session = nil;

    NoiseMixEphemeral(&state, ephemeral);
    if (NoiseMixSharedSecret(&state, pending->_ephemeralPrivateKey, ephemeral, NULL) &&
        NoiseMixSharedSecret(&state, _privateKey, ephemeral, NULL)) {
        NoiseMixPresharedKey(&state, _presharedKey, key);
        if (NoiseOpen(&state, NULL, key, message + kResponseEmpty, CLV_TAG_SIZE)) {
            session = [self sessionFromState:&state localIndex:localIndex peerIndex:peerIndex isInitiator:YES];
        }
    }
    CLVWipe(key, sizeof(key));
    CLVWipe(&state, sizeof(state));

    if (session) {
        *roundTripTime = CLVNow() - pending->_sentAt;
        // If this was for the previous one, go on with the current one: the peer
        // may have it by now, and then it no longer uses this session.
        if (pending == _current) {
            _current = nil;
        }
        _previous = nil;
    }
    return session;
}

#pragma mark - Responder

- (CLVSession *)respondToInitiation:(const uint8_t *)initiation
                               with:(uint8_t *)response
                         localIndex:(uint32_t (^)(void))makeLocalIndex {
    NoiseState state = NoiseStart(_publicKey);
    uint8_t key[32];
    CLVSession *session = nil;
    if ([self readInitiation:initiation state:&state key:key]) {
        session = [self writeResponse:response
                                state:&state
                                  key:key
                        peerEphemeral:initiation + kInitiationEphemeral
                            peerIndex:CLVReadUInt32(initiation + 4)
                           localIndex:makeLocalIndex()];
    }
    CLVWipe(key, sizeof(key));
    CLVWipe(&state, sizeof(state));

    if (session && _current) {
        // Both sides have started a handshake. Stop repeating ours, but accept
        // the response to it for a while: the peer may already be using that
        // session.
        _current->_answerBy = MIN(_current->_answerBy, _current->_sentAt + kLateResponseTime);
        _previous = _current;
        _current = nil;
    }
    return session;
}

- (BOOL)readInitiation:(const uint8_t *)message state:(NoiseState *)state key:(uint8_t *)key {
    const uint8_t *ephemeral = message + kInitiationEphemeral;
    uint8_t publicKey[32];
    uint8_t timestamp[CLV_TIMESTAMP_SIZE];

    NoiseMixEphemeral(state, ephemeral);
    if (!NoiseMixSharedSecret(state, _privateKey, ephemeral, key) ||
        !NoiseOpen(state, publicKey, key, message + kInitiationStatic, 32 + CLV_TAG_SIZE) ||
        !CLVEqual(publicKey, _peerPublicKey, 32)) {
        return NO;
    }
    NoiseMixKey(state, _staticSecret, key);
    if (!NoiseOpen(state, timestamp, key, message + kInitiationTimestamp, sizeof(timestamp) + CLV_TAG_SIZE)) {
        return NO;
    }
    if (memcmp(timestamp, _lastReceivedTimestamp, sizeof(timestamp)) <= 0) {
        return NO;
    }
    memcpy(_lastReceivedTimestamp, timestamp, sizeof(timestamp));
    return YES;
}

- (nullable CLVSession *)writeResponse:(uint8_t *)message
                                 state:(NoiseState *)state
                                   key:(uint8_t *)key
                         peerEphemeral:(const uint8_t *)peerEphemeral
                             peerIndex:(uint32_t)peerIndex
                            localIndex:(uint32_t)localIndex {
    uint8_t ephemeralPrivateKey[32];
    culvert_generate_private_key(ephemeralPrivateKey);

    CLVWriteUInt32(message, CLVHeaderForType(_obfuscation, CLVMessageResponse));
    CLVWriteUInt32(message + 4, localIndex);
    CLVWriteUInt32(message + 8, peerIndex);

    uint8_t *ephemeral = message + kResponseEphemeral;
    culvert_derive_public_key(ephemeralPrivateKey, ephemeral);
    NoiseMixEphemeral(state, ephemeral);

    BOOL valid = NoiseMixSharedSecret(state, ephemeralPrivateKey, peerEphemeral, NULL) &&
                 NoiseMixSharedSecret(state, ephemeralPrivateKey, _peerPublicKey, NULL);
    CLVWipe(ephemeralPrivateKey, sizeof(ephemeralPrivateKey));
    if (!valid) {
        return nil;
    }

    NoiseMixPresharedKey(state, _presharedKey, key);
    NoiseSeal(state, message + kResponseEmpty, key, NULL, 0);
    [self appendMACsTo:message length:CLV_RESPONSE_SIZE localIndex:localIndex];
    return [self sessionFromState:state localIndex:localIndex peerIndex:peerIndex isInitiator:NO];
}

- (CLVSession *)sessionFromState:(const NoiseState *)state
                      localIndex:(uint32_t)localIndex
                       peerIndex:(uint32_t)peerIndex
                     isInitiator:(BOOL)isInitiator {
    uint8_t initiatorKey[32], responderKey[32];
    CLVDeriveKeys(state->chainingKey, NULL, 0, initiatorKey, responderKey, NULL);
    CLVSession *session = [[CLVSession alloc] initWithSendKey:isInitiator ? initiatorKey : responderKey
                                                   receiveKey:isInitiator ? responderKey : initiatorKey
                                                   localIndex:localIndex
                                                    peerIndex:peerIndex
                                                  isInitiator:isInitiator];
    CLVWipe(initiatorKey, sizeof(initiatorKey));
    CLVWipe(responderKey, sizeof(responderKey));
    return session;
}

#pragma mark - Macs and cookies

- (void)appendMACsTo:(uint8_t *)message length:(size_t)length localIndex:(uint32_t)localIndex {
    uint8_t *mac1 = message + length - 32;
    uint8_t *mac2 = message + length - 16;
    CLVMAC(mac1, _mac1Key, sizeof(_mac1Key), message, length - 32);
    if (_hasCookie && CLVNow() - _cookieReceivedAt < CLV_COOKIE_LIFETIME) {
        CLVMAC(mac2, _cookie, sizeof(_cookie), message, length - 16);
    } else {
        memset(mac2, 0, CLV_MAC_SIZE);
    }
    // A cookie reply refers to the message with these two.
    memcpy(_lastSentMAC1, mac1, sizeof(_lastSentMAC1));
    _lastSentIndex = localIndex;
    _hasSentMAC1 = YES;
}

- (BOOL)readCookieReply:(const uint8_t *)message {
    if (!_hasSentMAC1 || CLVReadUInt32(message + 4) != _lastSentIndex) {
        return NO;
    }
    uint8_t cookie[CLV_MAC_SIZE];
    if (!CLVOpenCookie(cookie, _cookieKey, message + kCookieNonce, message + kCookieSealed, _lastSentMAC1)) {
        return NO;
    }
    memcpy(_cookie, cookie, sizeof(_cookie));
    CLVWipe(cookie, sizeof(cookie));
    _hasCookie = YES;
    _cookieReceivedAt = CLVNow();
    return YES;
}

@end
