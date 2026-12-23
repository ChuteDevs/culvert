// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "TestSupport.h"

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

@implementation TestOutput
@end

@implementation TestPeer {
    uint8_t *_buffer;
}

static const size_t kBufferSize = 65535 + CULVERT_MAX_OVERHEAD;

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
                                                              keepalive, 1, obfuscation)];
    TestPeer *b = [[TestPeer alloc] initWithTunnel:culvert_new(privateB, publicA, presharedKey.bytes,
                                                              0, 2, obfuscation)];
    return @[a, b];
}

- (instancetype)initWithTunnel:(culvert_tunnel *)tunnel {
    self = [super init];
    if (self) {
        NSAssert(tunnel != NULL, @"tunnel was not created");
        _tunnel = tunnel;
        _delivered = [NSMutableArray array];
        _sent = [NSMutableArray array];
        _buffer = malloc(kBufferSize);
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
    int code = culvert_write(_tunnel, packet.bytes, packet.length, _buffer, kBufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (TestOutput *)read:(NSData *)datagram {
    int type = 0;
    int code = culvert_read(_tunnel, NULL, 0, datagram.bytes, datagram.length, _buffer, kBufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (TestOutput *)drain {
    int type = 0;
    int code = culvert_drain(_tunnel, _buffer, kBufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (TestOutput *)tick {
    int type = 0;
    int code = culvert_tick(_tunnel, _buffer, kBufferSize, &type);
    return [self outputWithCode:code type:type];
}

- (TestOutput *)forceHandshake {
    int type = 0;
    int code = culvert_force_handshake(_tunnel, _buffer, kBufferSize, &type);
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
