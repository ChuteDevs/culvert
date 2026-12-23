// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "TestSupport.h"

/// Edge cases of the C functions, load handling and hostile input.
@interface APITests : XCTestCase
@end

@implementation APITests

- (void)setUp {
    TestClockSet(1000.0);
}

- (void)tearDown {
    TestClockReset();
    culvert_set_log_handler(NULL, NULL);
}

- (int)deliver:(NSData *)datagram to:(TestPeer *)peer from:(NSString *)source reply:(NSData **)reply {
    uint8_t buffer[2048];
    int type = 0;
    int code = culvert_read(peer.tunnel, source.UTF8String, source.length, datagram.bytes, datagram.length,
                            buffer, sizeof(buffer), &type);
    if (reply) {
        *reply = code > 0 ? [NSData dataWithBytes:buffer length:(NSUInteger)code] : nil;
    }
    return code;
}

#pragma mark - Arguments

- (void)testMissingArguments {
    uint8_t key[32] = {1}, buffer[CULVERT_MIN_BUFFER];
    XCTAssertTrue(culvert_new(NULL, key, NULL, 0, 0, NULL) == NULL);
    XCTAssertTrue(culvert_new(key, NULL, NULL, 0, 0, NULL) == NULL);

    TestPeer *peer = [TestPeer pair][0];
    XCTAssertEqual(culvert_write(NULL, key, 1, buffer, sizeof(buffer), NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_write(peer.tunnel, NULL, 1, buffer, sizeof(buffer), NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_read(peer.tunnel, NULL, 0, NULL, 1, buffer, sizeof(buffer), NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_tick(peer.tunnel, NULL, 0, NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_drain(NULL, buffer, sizeof(buffer), NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_prelude_length(NULL), 0);
    culvert_get_stats(peer.tunnel, NULL);
    culvert_set_persistent_keepalive(NULL, 1);
    culvert_free(NULL);

    // out_type is optional.
    XCTAssertEqual(culvert_force_handshake(peer.tunnel, buffer, sizeof(buffer), NULL), 148);
}

static void CollectLog(int level, const char *message, void *context) {
    [(__bridge NSMutableArray *)context addObject:[NSString stringWithFormat:@"%d %s", level, message]];
}

- (void)testReasonsForNoTunnelAreLogged {
    NSMutableArray<NSString *> *log = [NSMutableArray array];
    culvert_set_log_handler(CollectLog, (__bridge void *)log);
    uint8_t privateKey[32], publicKey[32], zero[32] = {0};
    culvert_generate_private_key(privateKey);
    culvert_derive_public_key(privateKey, publicKey);

    XCTAssertTrue(culvert_new(privateKey, zero, NULL, 0, 0, NULL) == NULL);
    culvert_obfuscation parameters = {.h1 = "2"};
    XCTAssertTrue(culvert_new(privateKey, publicKey, NULL, 0, 0, &parameters) == NULL);
    XCTAssertEqualObjects(log, (@[
        @"0 the peer's public key is not valid",
        @"0 obfuscation parameters rejected: h1 must be greater than 4",
    ]));
}

#pragma mark - Buffers

- (void)testSmallBuffersConsumeNothing {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    uint8_t small[CULVERT_MIN_BUFFER - 1], buffer[2048];
    int type = 0;
    XCTAssertEqual(culvert_force_handshake(peers[0].tunnel, small, sizeof(small), &type), CULVERT_ERR_BUFFER);
    XCTAssertEqual(culvert_tick(peers[0].tunnel, small, sizeof(small), &type), CULVERT_ERR_BUFFER);

    NSData *packet = TestPacket(1, 1000);
    XCTAssertEqual(culvert_write(peers[0].tunnel, packet.bytes, packet.length, buffer, 1000, &type),
                   CULVERT_ERR_BUFFER);
    XCTAssertEqual([peers[0] drain].code, CULVERT_OK);

    NSData *initiation = [peers[0] write:packet].data;
    XCTAssertEqual(culvert_read(peers[1].tunnel, NULL, 0, initiation.bytes, initiation.length,
                                small, sizeof(small), &type),
                   CULVERT_ERR_BUFFER);
    NSData *response = [peers[1] read:initiation].data;
    XCTAssertEqual(response.length, 92);

    // The queued packet does not fit, so a keepalive confirms the session.
    int length = culvert_read(peers[0].tunnel, NULL, 0, response.bytes, response.length, buffer, 1000, &type);
    XCTAssertEqual(length, 32);
    XCTAssertEqual(culvert_drain(peers[0].tunnel, buffer, 1000, &type), CULVERT_ERR_BUFFER);
    length = culvert_drain(peers[0].tunnel, buffer, sizeof(buffer), &type);
    XCTAssertEqual(length, (int)packet.length + 32);

    NSData *datagram = [NSData dataWithBytes:buffer length:(NSUInteger)length];
    XCTAssertEqual(culvert_read(peers[1].tunnel, NULL, 0, datagram.bytes, datagram.length,
                                buffer, packet.length - 1, &type),
                   CULVERT_ERR_BUFFER);
    XCTAssertEqual(type, CULVERT_PACKET_NONE);
    XCTAssertEqualObjects([peers[1] read:datagram].data, packet);
}

- (void)testInputThatIsTooLong {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    XCTAssertEqual([link.a write:[NSMutableData dataWithLength:65536]].code, CULVERT_ERR_ARGUMENT);

    // Bigger than any buffer. The header is valid for the current session.
    NSMutableData *datagram = [[link.a write:TestPacket(1, 64)].data mutableCopy];
    datagram.length = 200000;
    XCTAssertEqual([link.b read:datagram].code, CULVERT_ERR_PACKET);
}

#pragma mark - Keys

- (void)testNewPrivateKey {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link.a write:TestPacket(1, 64)];

    uint8_t privateA[32], publicA[32], privateB[32], publicB[32];
    culvert_generate_private_key(privateA);
    culvert_derive_public_key(privateA, publicA);
    culvert_generate_private_key(privateB);
    culvert_derive_public_key(privateB, publicB);

    XCTAssertEqual(culvert_set_private_key(link.a.tunnel, privateA, NULL), CULVERT_OK);
    // The peer still has the old public key.
    NSData *initiation = [link.a write:TestPacket(2, 64)].data;
    XCTAssertEqual(initiation.length, 148);
    XCTAssertEqual([link.b read:initiation].code, CULVERT_ERR_HANDSHAKE);

    uint8_t buffer[CULVERT_MIN_BUFFER], presharedKey[32] = {7};
    int type = 0;
    culvert_tunnel *a = culvert_new(privateB, publicB, NULL, 0, 1, NULL);
    culvert_tunnel *b = culvert_new(privateB, publicA, presharedKey, 0, 2, NULL);
    XCTAssertEqual(culvert_set_private_key(a, privateA, presharedKey), CULVERT_OK);
    XCTAssertEqual(culvert_force_handshake(a, buffer, sizeof(buffer), &type), 148);
    uint8_t response[CULVERT_MIN_BUFFER];
    XCTAssertEqual(culvert_read(b, NULL, 0, buffer, 148, response, sizeof(response), &type), 92);
    XCTAssertEqual(culvert_read(a, NULL, 0, response, 92, buffer, sizeof(buffer), &type), 32);
    culvert_free(a);
    culvert_free(b);
}

#pragma mark - Load

- (void)testCookiesUnderLoad {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSData *reply = nil;
    for (int i = 0; i < 10; i++) {
        XCTAssertEqual([self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"192.0.2.1:1" reply:NULL], 92);
    }
    NSData *initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.1:1" reply:&reply], 64);
    XCTAssertEqual(TestMessageType(reply), 3);

    // Another source has its own limit.
    XCTAssertEqual([self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"192.0.2.9:1" reply:NULL], 92);

    // The reply answers `initiation`, and there was a newer message since.
    XCTAssertEqual([peers[0] read:reply].code, CULVERT_ERR_PACKET);
    initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.1:1" reply:&reply], 64);
    NSMutableData *changed = [reply mutableCopy];
    ((uint8_t *)changed.mutableBytes)[40] ^= 1;
    XCTAssertEqual([peers[0] read:changed].code, CULVERT_ERR_PACKET);
    XCTAssertEqual([peers[0] read:reply].code, CULVERT_OK);

    // With the cookie it goes through, but only from the same source.
    initiation = [peers[0] forceHandshake].data;
    for (int i = 0; i < 10; i++) {
        [self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"192.0.2.2:1" reply:NULL];
    }
    initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.2:1" reply:NULL], 64);
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.1:1" reply:NULL], 92);
}

- (void)testCookieExpires {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSData *reply = nil;
    for (int i = 0; i < 11; i++) {
        [self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"a" reply:&reply];
    }
    XCTAssertEqual([peers[0] read:reply].code, CULVERT_OK);
    static const uint8_t zero[16];
    NSData *initiation = [peers[0] forceHandshake].data;
    XCTAssertNotEqual(memcmp((const uint8_t *)initiation.bytes + 132, zero, 16), 0);
    TestClockAdvance(120.0);
    initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual(memcmp((const uint8_t *)initiation.bytes + 132, zero, 16), 0);
}

- (void)testLimitWithoutASource {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    for (int i = 0; i < 100; i++) {
        XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
    }
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, CULVERT_ERR_RATE_LIMITED);
    TestClockAdvance(1.0);
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
}

- (void)testMessagesWithoutAValidMACDoNotCount {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSMutableData *forged = [[peers[0] forceHandshake].data mutableCopy];
    ((uint8_t *)forged.mutableBytes)[120] ^= 1;
    for (int i = 0; i < 500; i++) {
        XCTAssertEqual([peers[1] read:forged].code, CULVERT_ERR_PACKET);
    }
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
}

#pragma mark - Hostile input

/// Nothing that was changed in transit may be delivered, and the tunnel must
/// still work afterwards. Run this with the address sanitizer.
- (void)testRandomChanges {
    culvert_obfuscation parameters = {.s1 = 10, .s4 = 5, .h1 = "50-60", .h4 = "70"};
    for (int round = 0; round < 2; round++) {
        TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:0
                                                                       presharedKey:nil
                                                                        obfuscation:round ? &parameters : NULL]];
        [link connect];
        NSArray<NSData *> *samples = @[
            [link.a write:TestPacket(1, 64)].data,
            [link.a write:TestPacket(2, 4)].data,
            [link.a forceHandshake].data,
            link.b.sent[0],
        ];
        for (int i = 0; i < 20000; i++) {
            NSMutableData *datagram = [samples[arc4random_uniform((uint32_t)samples.count)] mutableCopy];
            switch (arc4random_uniform(3)) {
                case 0:
                    datagram.length = arc4random_uniform((uint32_t)datagram.length);
                    break;
                case 1:
                    [datagram increaseLengthBy:1 + arc4random_uniform(100)];
                    break;
                default: {
                    // The random prefix is not authenticated, so a change there
                    // has no effect.
                    uint32_t start = round ? parameters.s4 : 0;
                    uint32_t index = start + arc4random_uniform((uint32_t)datagram.length - start);
                    ((uint8_t *)datagram.mutableBytes)[index] ^= (uint8_t)(1 + arc4random_uniform(255));
                }
            }
            if (datagram.length == 0) {
                datagram.length = 1;
            }
            TestOutput *output = [link.b read:datagram];
            XCTAssertNotEqual(output.type, CULVERT_PACKET_IPV4);
            XCTAssertNotEqual(output.type, CULVERT_PACKET_IPV6);
        }
        TestClockAdvance(1.0);
        [link from:link.a write:TestPacket(3, 64)];
        XCTAssertEqualObjects(link.b.delivered.lastObject, TestPacket(3, 64));
    }
}

@end
