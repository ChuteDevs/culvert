// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "TestSupport.h"
#import "CLVBytes.h"
#import "CLVClock.h"
#import "CLVCrypto.h"

NSData *TestPacket(uint32_t tag, NSUInteger payloadLength) {
    NSCParameterAssert(payloadLength >= 4);
    NSMutableData *packet = [NSMutableData dataWithLength:28 + payloadLength];
    uint8_t *p = packet.mutableBytes;
    p[0] = 0x45;
    p[2] = (uint8_t)(packet.length >> 8);
    p[3] = (uint8_t)packet.length;
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, (uint8_t[]){192, 0, 2, 1, 192, 0, 2, 2}, 8);
    memcpy(p + 28, &tag, 4);
    return packet;
}

uint32_t TestPacketTag(NSData *packet) {
    uint32_t tag = UINT32_MAX;
    if (packet.length >= 32) {
        memcpy(&tag, (const uint8_t *)packet.bytes + 28, 4);
    }
    return tag;
}

uint32_t TestMessageType(NSData *datagram) {
    uint32_t type = 0;
    if (datagram.length >= 4) {
        memcpy(&type, datagram.bytes, 4);
    }
    return type;
}

NSData *TestHex(NSString *text) {
    NSMutableData *data = [NSMutableData data];
    for (NSUInteger i = 0; i < text.length; i += 2) {
        uint8_t byte = (uint8_t)strtoul([text substringWithRange:NSMakeRange(i, 2)].UTF8String, NULL, 16);
        [data appendBytes:&byte length:1];
    }
    return data;
}

NSData *TestForgedInitiation(const uint8_t *publicKey) {
    NSMutableData *message = [NSMutableData dataWithLength:148];
    uint8_t *m = message.mutableBytes;
    arc4random_buf(m, 116);
    CLVWriteUInt32(m, 1);
    TestRenewMAC(message, publicKey);
    return message;
}

void TestRenewMAC(NSMutableData *message, const uint8_t *publicKey) {
    uint8_t *m = message.mutableBytes;
    size_t length = message.length - 32;
    uint8_t key[32];
    CLVHash(key, "mac1----", 8, publicKey, 32);
    CLVMAC(m + length, key, sizeof(key), m, length);
}

@implementation TestOutput
@end

/// A datagram on its way.
@interface TestTransit : NSObject
@property (nonatomic) double arrivesAt;
@property (nonatomic) TestPeer *receiver;
@property (nonatomic) NSData *datagram;
@end

@implementation TestTransit
@end

@implementation TestPeer {
    uint8_t *_buffer;
    size_t _bufferSize;
}

+ (NSArray<TestPeer *> *)pair {
    return [self pairWithKeepalive:0 presharedKey:nil obfuscation:NULL];
}

+ (NSArray<TestPeer *> *)pairWithKeepalive:(uint16_t)keepalive
                              presharedKey:(NSData *)presharedKey
                               obfuscation:(const culvert_obfuscation *)obfuscation {
    uint8_t privateA[32], publicA[32], privateB[32], publicB[32];
    culvert_generate_private_key(privateA);
    culvert_generate_private_key(privateB);
    culvert_derive_public_key(privateA, publicA);
    culvert_derive_public_key(privateB, publicB);
    TestPeer *a = [[TestPeer alloc] initWithTunnel:culvert_new(privateA, publicB, presharedKey.bytes,
                                                              keepalive, 1, obfuscation)
                                        privateKey:privateA];
    TestPeer *b = [[TestPeer alloc] initWithTunnel:culvert_new(privateB, publicA, presharedKey.bytes,
                                                              0, 2, obfuscation)
                                        privateKey:privateB];
    return @[a, b];
}

- (instancetype)initWithTunnel:(culvert_tunnel *)tunnel privateKey:(const uint8_t *)privateKey {
    self = [super init];
    if (self) {
        NSAssert(tunnel != NULL, @"tunnel was not created");
        _tunnel = tunnel;
        _delivered = [NSMutableArray array];
        _sent = [NSMutableArray array];
        _bufferSize = culvert_buffer_size(tunnel, 65535);
        _buffer = malloc(_bufferSize);
        uint8_t publicKey[32];
        culvert_derive_public_key(privateKey, publicKey);
        _privateKey = [NSData dataWithBytes:privateKey length:32];
        _publicKey = [NSData dataWithBytes:publicKey length:32];
    }
    return self;
}

- (void)dealloc {
    culvert_free(_tunnel);
    free(_buffer);
}

- (TestOutput *)outputWithCode:(int)code type:(int)type {
    TestOutput *output = [[TestOutput alloc] init];
    output.code = code;
    output.type = type;
    if (code > 0) {
        output.data = [NSData dataWithBytes:_buffer length:(NSUInteger)code];
    }
    return output;
}

- (TestOutput *)write:(NSData *)packet {
    int type = 0;
    int code = culvert_write(_tunnel, packet.bytes, packet.length, _buffer, _bufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (TestOutput *)read:(NSData *)datagram {
    int type = 0;
    bool authenticated = true;
    int code = culvert_read(_tunnel, NULL, 0, datagram.bytes, datagram.length,
                            _buffer, _bufferSize, &type, &authenticated);
    TestOutput *output = [self outputWithCode:code type:type];
    output.isAuthenticated = authenticated;
    return output;
}

- (TestOutput *)drain {
    int type = 0;
    int code = culvert_drain(_tunnel, _buffer, _bufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (TestOutput *)tick {
    int type = 0;
    int code = culvert_tick(_tunnel, _buffer, _bufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (TestOutput *)forceHandshake {
    int type = 0;
    int code = culvert_force_handshake(_tunnel, _buffer, _bufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (NSArray<NSData *> *)takePreludes {
    NSMutableArray<NSData *> *preludes = [NSMutableArray array];
    size_t length;
    while ((length = culvert_prelude_length(_tunnel)) > 0) {
        NSMutableData *prelude = [NSMutableData dataWithLength:length];
        int written = culvert_take_prelude(_tunnel, prelude.mutableBytes, prelude.length);
        NSAssert(written == (int)length, @"prelude length %zu, got %d", length, written);
        [preludes addObject:prelude];
    }
    return preludes;
}

@end

@implementation TestLink

- (instancetype)initWithPeers:(NSArray<TestPeer *> *)peers {
    self = [super init];
    if (self) {
        _a = peers[0];
        _b = peers[1];
    }
    return self;
}

- (void)from:(TestPeer *)peer write:(NSData *)packet {
    [self from:peer send:[peer write:packet]];
}

- (void)from:(TestPeer *)peer send:(TestOutput *)output {
    if (output.type != CULVERT_PACKET_NETWORK || output.data == nil) {
        return;
    }
    for (NSData *prelude in [peer takePreludes]) {
        [peer.sent addObject:prelude];
        [self carry:prelude from:peer];
    }
    [peer.sent addObject:output.data];
    [self carry:output.data from:peer];
}

- (void)carry:(NSData *)datagram from:(TestPeer *)sender {
    if (sender == _a ? _dropFromA : _dropFromB) {
        return;
    }
    TestPeer *receiver = (sender == _a) ? _b : _a;
    TestOutput *output = [receiver read:datagram];
    if (output.type == CULVERT_PACKET_IPV4 || output.type == CULVERT_PACKET_IPV6) {
        [receiver.delivered addObject:output.data];
    }
    // Read everything out first: carrying an answer can make the other peer
    // call back into this one.
    NSMutableArray<TestOutput *> *outputs = [NSMutableArray arrayWithObject:output];
    TestOutput *queued;
    while ((queued = [receiver drain]).code > 0) {
        [outputs addObject:queued];
    }
    for (TestOutput *answer in outputs) {
        [self from:receiver send:answer];
    }
}

- (void)runForSeconds:(NSUInteger)seconds withDelay:(double)delay {
    NSMutableArray<TestTransit *> *network = [NSMutableArray array];
    void (^send)(TestPeer *, TestOutput *) = ^(TestPeer *sender, TestOutput *output) {
        if (output.type == CULVERT_PACKET_NETWORK && output.data) {
            [sender.sent addObject:output.data];
            TestTransit *transit = [[TestTransit alloc] init];
            transit.arrivesAt = CLVNow() + delay;
            transit.receiver = (sender == self.a) ? self.b : self.a;
            transit.datagram = output.data;
            [network addObject:transit];
        }
    };
    // Steps of 10 ms. The peers do not tick at the same moment.
    for (NSUInteger step = 0; step < seconds * 100; step++) {
        TestClockAdvance(0.01);
        while (network.count > 0 && network[0].arrivesAt <= CLVNow()) {
            TestTransit *transit = network[0];
            [network removeObjectAtIndex:0];
            TestPeer *receiver = transit.receiver;
            TestOutput *output = [receiver read:transit.datagram];
            if (output.type == CULVERT_PACKET_IPV4) {
                [receiver.delivered addObject:output.data];
            }
            send(receiver, output);
            while ((output = [receiver drain]).code > 0) {
                send(receiver, output);
            }
        }
        if (step % 100 == 50) {
            send(_a, [_a write:TestPacket((uint32_t)step, 64)]);
            send(_b, [_b write:TestPacket((uint32_t)step, 64)]);
        }
        if (step % 25 == 0) {
            send(_a, [_a tick]);
        }
        if (step % 25 == 10) {
            send(_b, [_b tick]);
        }
    }
}

- (void)runForSeconds:(NSUInteger)seconds {
    [self runForSeconds:seconds each:nil];
}

- (void)runForSeconds:(NSUInteger)seconds each:(void (^)(NSUInteger))block {
    for (NSUInteger second = 0; second < seconds; second++) {
        TestClockAdvance(1.0);
        [self from:_a send:[_a tick]];
        [self from:_b send:[_b tick]];
        if (block) {
            block(second);
        }
    }
}

- (void)connect {
    [self from:_a send:[_a forceHandshake]];
}

@end
