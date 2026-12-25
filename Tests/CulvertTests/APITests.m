// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVBytes.h"
#import "CLVCrypto.h"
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
                            buffer, sizeof(buffer), &type, NULL);
    if (reply) {
        *reply = code > 0 ? [NSData dataWithBytes:buffer length:(NSUInteger)code] : nil;
    }
    return code;
}

#pragma mark - Arguments

- (void)testMissingArguments {
    uint8_t key[32] = {1}, buffer[148];
    XCTAssertTrue(culvert_new(NULL, key, NULL, 0, 0, NULL) == NULL);
    XCTAssertTrue(culvert_new(key, NULL, NULL, 0, 0, NULL) == NULL);

    TestPeer *peer = [TestPeer pair][0];
    XCTAssertEqual(culvert_write(NULL, key, 1, buffer, sizeof(buffer), NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_write(peer.tunnel, NULL, 1, buffer, sizeof(buffer), NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_read(peer.tunnel, NULL, 0, NULL, 1, buffer, sizeof(buffer), NULL, NULL),
                   CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_tick(peer.tunnel, NULL, 0, NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_drain(NULL, buffer, sizeof(buffer), NULL), CULVERT_ERR_ARGUMENT);
    XCTAssertEqual(culvert_prelude_length(NULL), 0);
    XCTAssertEqual(culvert_buffer_size(NULL, 1), 0);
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
    culvert_obfuscation parameters = {.h1 = "x"};
    XCTAssertTrue(culvert_new(privateKey, publicKey, NULL, 0, 0, &parameters) == NULL);
    XCTAssertEqualObjects(log, (@[
        @"0 the peer's public key is not valid",
        @"0 obfuscation parameters rejected: h1 must be a 32-bit number or a range such as 100-200",
    ]));
}

/// The upper 24 bits of the number that tells sessions apart are the index of
/// the tunnel.
- (void)testMessagesCarryTheIndex {
    uint8_t keyA[32], publicA[32], keyB[32], publicB[32];
    culvert_generate_private_key(keyA);
    culvert_derive_public_key(keyA, publicA);
    culvert_generate_private_key(keyB);
    culvert_derive_public_key(keyB, publicB);
    culvert_tunnel *a = culvert_new(keyA, publicB, NULL, 0, 0xabcdef, NULL);
    // Only the lower 24 bits count.
    culvert_tunnel *b = culvert_new(keyB, publicA, NULL, 0, 0xff123456, NULL);
    uint8_t initiation[148], response[148], keepalive[148], buffer[148];
    int type = 0;

    XCTAssertEqual(culvert_force_handshake(a, initiation, sizeof(initiation), &type), 148);
    XCTAssertEqual(culvert_read(b, NULL, 0, initiation, 148, response, sizeof(response), &type, NULL), 92);
    XCTAssertEqual(CLVReadUInt32(response + 8) >> 8, 0xabcdef);
    XCTAssertEqual(culvert_read(a, NULL, 0, response, 92, keepalive, sizeof(keepalive), &type, NULL), 32);
    XCTAssertEqual(CLVReadUInt32(keepalive + 4) >> 8, 0x123456);
    XCTAssertEqual(culvert_read(b, NULL, 0, keepalive, 32, buffer, sizeof(buffer), &type, NULL), CULVERT_OK);
    NSData *packet = TestPacket(1, 64);
    XCTAssertEqual(culvert_write(b, packet.bytes, packet.length, buffer, sizeof(buffer), &type), 124);
    XCTAssertEqual(CLVReadUInt32(buffer + 4) >> 8, 0xabcdef);

    for (int i = 0; i < 11; i++) {
        culvert_force_handshake(a, initiation, sizeof(initiation), &type);
        culvert_read(b, "a", 1, initiation, 148, buffer, sizeof(buffer), &type, NULL);
    }
    XCTAssertEqual(type, CULVERT_PACKET_COOKIE);
    XCTAssertEqual(CLVReadUInt32(buffer + 4) >> 8, 0xabcdef);
    culvert_free(a);
    culvert_free(b);
}

#pragma mark - Buffers

- (void)testSmallBuffersConsumeNothing {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    uint8_t small[147], buffer[2048];
    int type = 0;
    XCTAssertEqual(culvert_force_handshake(peers[0].tunnel, small, sizeof(small), &type), CULVERT_ERR_BUFFER);
    XCTAssertEqual(culvert_tick(peers[0].tunnel, small, sizeof(small), &type), CULVERT_ERR_BUFFER);

    NSData *packet = TestPacket(1, 1000);
    XCTAssertEqual(culvert_write(peers[0].tunnel, packet.bytes, packet.length, buffer, 1000, &type),
                   CULVERT_ERR_BUFFER);
    XCTAssertEqual([peers[0] drain].code, CULVERT_OK);

    NSData *initiation = [peers[0] write:packet].data;
    XCTAssertEqual(culvert_read(peers[1].tunnel, NULL, 0, initiation.bytes, initiation.length,
                                small, sizeof(small), &type, NULL),
                   CULVERT_ERR_BUFFER);
    NSData *response = [peers[1] read:initiation].data;
    XCTAssertEqual(response.length, 92);

    // The queued packet does not fit, so a keepalive confirms the session.
    int length = culvert_read(peers[0].tunnel, NULL, 0, response.bytes, response.length, buffer, 1000, &type, NULL);
    XCTAssertEqual(length, 32);
    XCTAssertEqual(culvert_drain(peers[0].tunnel, buffer, 1000, &type), CULVERT_ERR_BUFFER);
    length = culvert_drain(peers[0].tunnel, buffer, sizeof(buffer), &type);
    XCTAssertEqual(length, (int)packet.length + 32);

    NSData *datagram = [NSData dataWithBytes:buffer length:(NSUInteger)length];
    XCTAssertEqual(culvert_read(peers[1].tunnel, NULL, 0, datagram.bytes, datagram.length,
                                buffer, packet.length - 1, &type, NULL),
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

- (void)testDatagramsOfAnyLength {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    for (NSUInteger length = 0; length <= 200; length++) {
        for (uint32_t type = 0; type <= 5; type++) {
            NSMutableData *datagram = [NSMutableData dataWithLength:length];
            if (length >= 4) {
                CLVWriteUInt32(datagram.mutableBytes, type);
            }
            XCTAssertEqual([link.b read:datagram].code, CULVERT_ERR_PACKET, @"type %u, %lu bytes", type,
                           (unsigned long)length);
        }
    }
    XCTAssertEqual([link.b read:[link.a write:TestPacket(1, 64)].data].type, CULVERT_PACKET_IPV4);
}

/// A counter that nobody may use, or one far ahead, must not move the window.
- (void)testCountersThatAreTooHigh {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *datagram = [link.a write:TestPacket(1, 64)].data;
    const uint64_t counters[] = {UINT64_MAX, UINT64_MAX - ((uint64_t)1 << 13), (uint64_t)1 << 63, 5000};
    for (size_t i = 0; i < sizeof(counters) / sizeof(counters[0]); i++) {
        NSMutableData *changed = [datagram mutableCopy];
        CLVWriteUInt64((uint8_t *)changed.mutableBytes + 8, counters[i]);
        XCTAssertEqual([link.b read:changed].code, CULVERT_ERR_PACKET, @"%llu", counters[i]);
    }
    XCTAssertEqual([link.b read:datagram].type, CULVERT_PACKET_IPV4);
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

    uint8_t buffer[148], presharedKey[32] = {7};
    int type = 0;
    culvert_tunnel *a = culvert_new(privateB, publicB, NULL, 0, 1, NULL);
    culvert_tunnel *b = culvert_new(privateB, publicA, presharedKey, 0, 2, NULL);
    XCTAssertEqual(culvert_set_private_key(a, privateA, presharedKey), CULVERT_OK);
    XCTAssertEqual(culvert_force_handshake(a, buffer, sizeof(buffer), &type), 148);
    uint8_t response[148];
    XCTAssertEqual(culvert_read(b, NULL, 0, buffer, 148, response, sizeof(response), &type, NULL), 92);
    XCTAssertEqual(culvert_read(a, NULL, 0, response, 92, buffer, sizeof(buffer), &type, NULL), 32);
    culvert_free(a);
    culvert_free(b);
}

/// The peer is still the same, so what it sent before must not work again.
- (void)testNewPrivateKeyKeepsReplayProtection {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSData *initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual([peers[1] read:initiation].code, 92);
    XCTAssertEqual(culvert_set_private_key(peers[1].tunnel, peers[1].privateKey.bytes, NULL), CULVERT_OK);
    XCTAssertEqual([peers[1] read:initiation].code, CULVERT_ERR_HANDSHAKE);
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
}

- (void)testNewPrivateKeyEndsOldSessions {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *late = [link.a write:TestPacket(1, 64)].data;
    XCTAssertEqual(culvert_set_private_key(link.b.tunnel, link.b.privateKey.bytes, NULL), CULVERT_OK);
    XCTAssertEqual([link.b read:late].code, CULVERT_ERR_PACKET);
}

#pragma mark - Authentication

- (void)testOnlyMessagesFromThePeerAreAuthenticated {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSData *initiation = [peers[0] forceHandshake].data;
    TestOutput *response = [peers[1] read:initiation];
    XCTAssertTrue(response.isAuthenticated);
    XCTAssertFalse([peers[1] read:initiation].isAuthenticated);
    XCTAssertFalse([peers[1] read:TestForgedInitiation(peers[1].publicKey.bytes)].isAuthenticated);

    TestOutput *keepalive = [peers[0] read:response.data];
    XCTAssertTrue(keepalive.isAuthenticated);
    XCTAssertFalse([peers[0] read:response.data].isAuthenticated);
    XCTAssertTrue([peers[1] read:keepalive.data].isAuthenticated);
    XCTAssertFalse([peers[1] read:keepalive.data].isAuthenticated);

    NSMutableData *changed = [[peers[0] write:TestPacket(1, 64)].data mutableCopy];
    ((uint8_t *)changed.mutableBytes)[20] ^= 1;
    XCTAssertFalse([peers[1] read:changed].isAuthenticated);

    // From the peer, but not an IP packet.
    TestOutput *output = [peers[1] read:[peers[0] write:[NSMutableData dataWithLength:40]].data];
    XCTAssertEqual(output.code, CULVERT_ERR_PACKET);
    XCTAssertTrue(output.isAuthenticated);
}

- (void)testCookieReplyIsNotForThePeer {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    uint8_t buffer[148];
    int type = 0, length = 0;
    bool authenticated = true;
    for (int i = 0; i < 11; i++) {
        NSData *forged = TestForgedInitiation(peers[1].publicKey.bytes);
        length = culvert_read(peers[1].tunnel, "a", 1, forged.bytes, forged.length,
                              buffer, sizeof(buffer), &type, &authenticated);
        XCTAssertFalse(authenticated);
    }
    XCTAssertEqual(length, 64);
    XCTAssertEqual(type, CULVERT_PACKET_COOKIE);
}

#pragma mark - Load

/// Two peers of the same private key on one socket. The caller has to offer an
/// initiation to both tunnels, and the first one answers with the cookie.
- (void)testCookieWorksForAllTunnelsOnASocket {
    uint8_t serverKey[32], serverPublicKey[32], clientKey[32], clientPublicKey[32], buffer[148];
    culvert_generate_private_key(serverKey);
    culvert_derive_public_key(serverKey, serverPublicKey);
    culvert_generate_private_key(clientKey);
    culvert_derive_public_key(clientKey, clientPublicKey);
    culvert_tunnel *other = culvert_new(serverKey, serverPublicKey, NULL, 0, 1, NULL);
    culvert_tunnel *right = culvert_new(serverKey, clientPublicKey, NULL, 0, 2, NULL);
    culvert_tunnel *client = culvert_new(clientKey, serverPublicKey, NULL, 0, 3, NULL);
    int type = 0;
    for (int i = 0; i < 100; i++) {
        NSData *forged = TestForgedInitiation(serverPublicKey);
        NSString *source = [NSString stringWithFormat:@"%d", i];
        culvert_read(other, source.UTF8String, source.length, forged.bytes, forged.length,
                     buffer, sizeof(buffer), &type, NULL);
        culvert_read(right, source.UTF8String, source.length, forged.bytes, forged.length,
                     buffer, sizeof(buffer), &type, NULL);
    }
    uint8_t initiation[148];
    XCTAssertEqual(culvert_force_handshake(client, initiation, sizeof(initiation), &type), 148);
    XCTAssertEqual(culvert_read(other, "c", 1, initiation, 148, buffer, sizeof(buffer), &type, NULL), 64);
    XCTAssertEqual(type, CULVERT_PACKET_COOKIE);
    XCTAssertEqual(culvert_read(client, NULL, 0, buffer, 64, initiation, sizeof(initiation), &type, NULL), CULVERT_OK);

    XCTAssertEqual(culvert_force_handshake(client, initiation, sizeof(initiation), &type), 148);
    XCTAssertEqual(culvert_read(other, "c", 1, initiation, 148, buffer, sizeof(buffer), &type, NULL),
                   CULVERT_ERR_HANDSHAKE);
    XCTAssertEqual(culvert_read(right, "c", 1, initiation, 148, buffer, sizeof(buffer), &type, NULL), 92);
    culvert_free(other);
    culvert_free(right);
    culvert_free(client);
}

- (void)testLimitWithACookie {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSData *reply = nil;
    for (int i = 0; i < 11; i++) {
        [self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"a" reply:&reply];
    }
    XCTAssertEqual([peers[0] read:reply].code, CULVERT_OK);
    for (int i = 0; i < 10; i++) {
        XCTAssertEqual([self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"a" reply:NULL], 92);
    }
    XCTAssertEqual([self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"a" reply:NULL],
                   CULVERT_ERR_RATE_LIMITED);
    TestClockAdvance(1.0);
    XCTAssertEqual([self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"a" reply:NULL], 92);
}

- (void)testCookiesUnderLoad {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSData *reply = nil;
    for (int i = 0; i < 10; i++) {
        XCTAssertEqual([self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"192.0.2.1" reply:NULL], 92);
    }
    NSData *initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.1" reply:&reply], 64);
    XCTAssertEqual(TestMessageType(reply), 3);

    // Another source has its own limit.
    XCTAssertEqual([self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"192.0.2.9" reply:NULL], 92);

    // The reply answers `initiation`, and there was a newer message since.
    XCTAssertEqual([peers[0] read:reply].code, CULVERT_ERR_PACKET);
    initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.1" reply:&reply], 64);
    NSMutableData *changed = [reply mutableCopy];
    ((uint8_t *)changed.mutableBytes)[40] ^= 1;
    XCTAssertEqual([peers[0] read:changed].code, CULVERT_ERR_PACKET);
    XCTAssertEqual([peers[0] read:reply].code, CULVERT_OK);

    // With the cookie it goes through, but only from the same source.
    initiation = [peers[0] forceHandshake].data;
    for (int i = 0; i < 10; i++) {
        [self deliver:[peers[0] forceHandshake].data to:peers[1] from:@"192.0.2.2" reply:NULL];
    }
    initiation = [peers[0] forceHandshake].data;
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.2" reply:NULL], 64);
    XCTAssertEqual([self deliver:initiation to:peers[1] from:@"192.0.2.1" reply:NULL], 92);
}

/// B starts and is under load, so the response of A has to carry the cookie of B.
- (void)testCookieForAResponse {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestPeer *a = peers[0], *b = peers[1];
    for (int i = 0; i < 10; i++) {
        [self deliver:TestForgedInitiation(b.publicKey.bytes) to:b from:@"a" reply:NULL];
    }
    NSData *first = [a read:[b forceHandshake].data].data;
    NSData *reply = nil;
    XCTAssertEqual([self deliver:first to:b from:@"a" reply:&reply], 64);
    XCTAssertEqual(TestMessageType(reply), 3);
    XCTAssertEqual([a read:reply].code, CULVERT_OK);
    NSData *second = [a read:[b forceHandshake].data].data;
    XCTAssertEqual([self deliver:second to:b from:@"a" reply:NULL], 32);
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

/// The cookie that B makes for one source, taken out of its reply.
- (NSData *)cookieFrom:(TestPeer *)b for:(TestPeer *)a {
    NSData *initiation = nil, *reply = nil;
    for (int i = 0; i < 11; i++) {
        initiation = [a forceHandshake].data;
        [self deliver:initiation to:b from:@"a" reply:&reply];
    }
    const uint8_t *message = reply.bytes;
    uint8_t key[32], cookie[16];
    CLVHash(key, "cookie--", 8, b.publicKey.bytes, 32);
    XCTAssertEqual(reply.length, 64);
    XCTAssertTrue(CLVOpenCookie(cookie, key, message + 8, message + 32, (const uint8_t *)initiation.bytes + 116));
    return [NSData dataWithBytes:cookie length:sizeof(cookie)];
}

- (void)testCookieSecretChanges {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    // Another test may have made the current secret. After this it is a new one.
    [self cookieFrom:peers[1] for:peers[0]];
    TestClockAdvance(120.0);
    NSData *first = [self cookieFrom:peers[1] for:peers[0]];
    TestClockAdvance(119.0);
    XCTAssertEqualObjects([self cookieFrom:peers[1] for:peers[0]], first);
    TestClockAdvance(1.0);
    XCTAssertNotEqualObjects([self cookieFrom:peers[1] for:peers[0]], first);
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
