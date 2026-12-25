// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVObfuscation.h"
#import "CLVTemplate.h"
#import "TestSupport.h"

@interface ObfuscationTests : XCTestCase
@end

@implementation ObfuscationTests

/// The parameters that the tests with two tunnels use. Text fields point to
/// string literals.
static culvert_obfuscation Parameters(void) {
    return (culvert_obfuscation){
        .jc = 4, .jmin = 50, .jmax = 100,
        .s1 = 15, .s2 = 32, .s3 = 20, .s4 = 8,
        .h1 = "1234567", .h2 = "7654321", .h3 = "3456789", .h4 = "9876543-9876600",
        .i1 = "<b 0xc0ff><rc 8><t>", .i3 = "<r 24>",
    };
}

- (void)setUp {
    TestClockSet(1000.0);
}

- (void)tearDown {
    TestClockReset();
}

- (void)assertRejected:(culvert_obfuscation)parameters because:(NSString *)reason {
    NSError *error = nil;
    XCTAssertNil([[CLVObfuscation alloc] initWithParameters:&parameters error:&error]);
    XCTAssertTrue([error.localizedDescription containsString:reason], @"%@", error.localizedDescription);
}

#pragma mark - Parameters

- (void)testParametersThatCannotWork {
    [self assertRejected:(culvert_obfuscation){.h1 = "100", .h2 = "100"} because:@"h1 and h2 overlap"];
    [self assertRejected:(culvert_obfuscation){.h1 = "100-300", .h4 = "200-400"} because:@"h1 and h4 overlap"];
    [self assertRejected:(culvert_obfuscation){.h1 = "3"} because:@"h1 and h3 overlap"];
    [self assertRejected:(culvert_obfuscation){.h4 = "0-4294967295"} because:@"h1 and h4 overlap"];
    [self assertRejected:(culvert_obfuscation){.h2 = "200-100"} because:@"h2 ends before it starts"];
    [self assertRejected:(culvert_obfuscation){.h3 = "4294967296"} because:@"h3 must be a 32-bit number"];
    [self assertRejected:(culvert_obfuscation){.h4 = "0x10"} because:@"h4 must be a 32-bit number"];
    [self assertRejected:(culvert_obfuscation){.h4 = "-10"} because:@"h4 must be a 32-bit number"];
    [self assertRejected:(culvert_obfuscation){.h1 = "\xff\xfe"} because:@"h1 must be a 32-bit number"];
    [self assertRejected:(culvert_obfuscation){.s2 = 56} because:@"must not be equal"];
    [self assertRejected:(culvert_obfuscation){.s1 = 65360} because:@"s1 must not be greater than 65359"];
    [self assertRejected:(culvert_obfuscation){.s4 = 65500} because:@"s4 must not be greater than 65475"];
    [self assertRejected:(culvert_obfuscation){.jc = 3, .jmin = 100, .jmax = 50} because:@"jmax"];
    [self assertRejected:(culvert_obfuscation){.jc = 3} because:@"jmax must be set"];
    [self assertRejected:(culvert_obfuscation){.jc = 3, .jmax = 65508} because:@"jmax must not be greater"];
    [self assertRejected:(culvert_obfuscation){.i2 = "<x>"} because:@"i2: <x>"];
}

- (void)testDefaultsArePlainWireGuard {
    culvert_obfuscation parameters = {0};
    CLVObfuscation *obfuscation = [[CLVObfuscation alloc] initWithParameters:&parameters error:NULL];
    XCTAssertNotNil(obfuscation);
    XCTAssertFalse(obfuscation.isEnabled);
    XCTAssertEqual(CLVHeaderForType(obfuscation, CLVMessageInitiation), 1);
    XCTAssertEqual(CLVHeaderForType(nil, CLVMessageTransport), 4);
}

- (void)testHeadersOfWireGuardItself {
    culvert_obfuscation parameters = {.h1 = "1", .h2 = "2", .h3 = "3", .h4 = "4"};
    CLVObfuscation *obfuscation = [[CLVObfuscation alloc] initWithParameters:&parameters error:NULL];
    XCTAssertNotNil(obfuscation);
    XCTAssertFalse(obfuscation.isEnabled);
    parameters.h4 = "4-9";
    XCTAssertTrue([[CLVObfuscation alloc] initWithParameters:&parameters error:NULL].isEnabled);
}

- (void)testHeaderRange {
    culvert_obfuscation parameters = {.h1 = "100 - 200"};
    CLVObfuscation *obfuscation = [[CLVObfuscation alloc] initWithParameters:&parameters error:NULL];
    NSMutableSet<NSNumber *> *headers = [NSMutableSet set];
    for (int i = 0; i < 500; i++) {
        uint32_t header = CLVHeaderForType(obfuscation, CLVMessageInitiation);
        XCTAssertGreaterThanOrEqual(header, 100);
        XCTAssertLessThanOrEqual(header, 200);
        [headers addObject:@(header)];
    }
    XCTAssertGreaterThan(headers.count, 1);
}

- (void)testMessageTypes {
    culvert_obfuscation parameters = Parameters();
    CLVObfuscation *obfuscation = [[CLVObfuscation alloc] initWithParameters:&parameters error:NULL];
    uint8_t datagram[15 + 148] = {0};
    memcpy(datagram + 15, &(uint32_t){1234567}, 4);
    XCTAssertTrue(CLVDatagramMatchesType(obfuscation, datagram, sizeof(datagram), CLVMessageInitiation));
    XCTAssertFalse(CLVDatagramMatchesType(obfuscation, datagram, sizeof(datagram) - 1, CLVMessageInitiation));
    for (CLVMessageType type = CLVMessageResponse; type <= CLVMessageTransport; type++) {
        XCTAssertFalse(CLVDatagramMatchesType(obfuscation, datagram, sizeof(datagram), type));
    }
    memcpy(datagram + 15, &(uint32_t){1}, 4);
    XCTAssertFalse(CLVDatagramMatchesType(obfuscation, datagram, sizeof(datagram), CLVMessageInitiation));

    memcpy(datagram, &(uint32_t){1}, 4);
    XCTAssertTrue(CLVDatagramMatchesType(nil, datagram, 148, CLVMessageInitiation));
    XCTAssertFalse(CLVDatagramMatchesType(nil, datagram, 149, CLVMessageInitiation));
    XCTAssertFalse(CLVDatagramMatchesType(nil, datagram, 148, CLVMessageTransport));
}

#pragma mark - Templates

- (void)testTemplateWithFixedAndRandomBytes {
    NSString *reason = nil;
    CLVTemplate *template = [CLVTemplate templateWithSpec:@"<r 2> text between tags <b 0x85800001><B dead>"
                                                   reason:&reason];
    XCTAssertEqual(template.length, 8);
    NSData *first = [template makeDatagram];
    NSMutableSet<NSData *> *starts = [NSMutableSet set];
    for (int i = 0; i < 20; i++) {
        NSData *datagram = [template makeDatagram];
        XCTAssertEqual(datagram.length, 8);
        XCTAssertEqualObjects([datagram subdataWithRange:NSMakeRange(2, 6)],
                              [first subdataWithRange:NSMakeRange(2, 6)]);
        [starts addObject:[datagram subdataWithRange:NSMakeRange(0, 2)]];
    }
    XCTAssertGreaterThan(starts.count, 1);
}

- (void)testTemplateCharacters {
    NSString *reason = nil;
    NSData *digits = [[CLVTemplate templateWithSpec:@"<rd 200>" reason:&reason] makeDatagram];
    NSData *letters = [[CLVTemplate templateWithSpec:@"<rc 200>" reason:&reason] makeDatagram];
    for (NSUInteger i = 0; i < 200; i++) {
        XCTAssertTrue(isdigit(((const uint8_t *)digits.bytes)[i]));
        XCTAssertTrue(isalpha(((const uint8_t *)letters.bytes)[i]));
    }
}

- (void)testTemplateTime {
    NSString *reason = nil;
    NSData *datagram = [[CLVTemplate templateWithSpec:@"<t>" reason:&reason] makeDatagram];
    uint32_t value;
    [datagram getBytes:&value length:4];
    XCTAssertEqualWithAccuracy((double)CFSwapInt32BigToHost(value), (double)time(NULL), 2);
}

- (void)testTemplatesThatAreNotValid {
    for (NSString *spec in @[@"<z 4>", @"<d>", @"<ds 4>", @"<dz 4>", @"<b 0xABC>", @"<b 0xZZ>", @"<b>", @"<r 4",
                             @"<r>", @"<r 0>", @"<r -1>", @"<r 4x>", @"<r 99999999999999999999>",
                             @"<r 40000><r 40000>", @"<>", @"no tags"]) {
        NSString *reason = nil;
        XCTAssertNil([CLVTemplate templateWithSpec:spec reason:&reason], @"%@", spec);
        XCTAssertGreaterThan(reason.length, 0, @"%@", spec);
    }
}

#pragma mark - Tunnels

/// The ranges that the AmneziaWG documentation gives.
- (void)testLongPrefixes {
    const culvert_obfuscation sets[] = {
        {.s1 = 116, .s2 = 61},
        {.s1 = 150, .s2 = 149, .s3 = 150, .s4 = 150},
        {.s1 = 1132, .s2 = 1187, .s3 = 1216, .s4 = 40},
        {.jc = 2, .jmin = 0, .jmax = 1},
    };
    for (size_t i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:0
                                                                       presharedKey:nil
                                                                        obfuscation:&sets[i]]];
        [link from:link.a write:TestPacket(1, 1300)];
        [link from:link.b write:TestPacket(2, 65507)];
        XCTAssertEqualObjects(link.b.delivered, @[TestPacket(1, 1300)], @"%zu", i);
        XCTAssertEqualObjects(link.a.delivered, @[TestPacket(2, 65507)], @"%zu", i);
        for (NSData *datagram in link.a.sent) {
            XCTAssertGreaterThan(datagram.length, 0);
        }
    }
}

- (void)testBufferSize {
    culvert_obfuscation parameters = {.s1 = 10, .s2 = 1000, .s3 = 20, .s4 = 30};
    TestPeer *plain = [TestPeer pair][0];
    TestPeer *obfuscated = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&parameters][0];
    XCTAssertEqual(culvert_buffer_size(plain.tunnel, 0), 148);
    XCTAssertEqual(culvert_buffer_size(plain.tunnel, 1420), 1452);
    XCTAssertEqual(culvert_buffer_size(obfuscated.tunnel, 0), 1092);
    XCTAssertEqual(culvert_buffer_size(obfuscated.tunnel, 1420), 1482);
}

- (void)testManyLargePreludes {
    culvert_obfuscation parameters = {.jc = UINT16_MAX, .jmin = 65507, .jmax = 65507};
    TestPeer *peer = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&parameters][0];
    [peer forceHandshake];
    NSMutableData *buffer = [NSMutableData dataWithLength:65507];
    for (int i = 0; i < 3; i++) {
        XCTAssertEqual(culvert_take_prelude(peer.tunnel, buffer.mutableBytes, buffer.length), 65507);
    }
    XCTAssertEqual(culvert_prelude_length(peer.tunnel), 65507);
}

- (void)testEveryInitiationHasPreludes {
    culvert_obfuscation parameters = {.jc = 3, .jmin = 10, .jmax = 20, .i1 = "<r 5>"};
    TestPeer *peer = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&parameters][0];
    XCTAssertEqual([peer write:TestPacket(1, 64)].code, 148);
    XCTAssertEqual([peer takePreludes].count, 4);
    TestClockAdvance(6.0);
    XCTAssertEqual([peer tick].code, 148);
    XCTAssertEqual([peer takePreludes].count, 4);
    XCTAssertEqual([peer forceHandshake].code, 148);
    XCTAssertEqual([peer takePreludes].count, 4);
}

- (void)testJunkOrTemplatesAloneAreEnough {
    culvert_obfuscation junk = {.jc = 50, .jmin = 10, .jmax = 20};
    TestPeer *peer = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&junk][0];
    XCTAssertEqual([peer forceHandshake].code, 148);
    NSArray<NSData *> *preludes = [peer takePreludes];
    XCTAssertEqual(preludes.count, 50);
    XCTAssertGreaterThan([NSSet setWithArray:[preludes valueForKey:@"length"]].count, 1);

    culvert_obfuscation oneTemplate = {.i5 = "<r 5>"};
    peer = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&oneTemplate][0];
    XCTAssertEqual([peer forceHandshake].code, 148);
    XCTAssertEqual([peer takePreludes].count, 1);
}

/// A constant prefix would make the datagrams easy to recognize.
- (void)testPrefixesAndJunkAreRandom {
    culvert_obfuscation parameters = Parameters();
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:0
                                                                   presharedKey:nil
                                                                    obfuscation:&parameters]];
    [link connect];
    [link from:link.a write:TestPacket(1, 64)];
    [link connect];

    NSMutableSet<NSData *> *initiations = [NSMutableSet set], *responses = [NSMutableSet set];
    NSMutableSet<NSData *> *data = [NSMutableSet set], *junk = [NSMutableSet set];
    for (NSData *datagram in link.a.sent) {
        if (datagram.length == 15 + 148) {
            [initiations addObject:[datagram subdataWithRange:NSMakeRange(0, 15)]];
        } else if (datagram.length == 8 + 32 || datagram.length == 8 + 32 + TestPacket(1, 64).length) {
            [data addObject:[datagram subdataWithRange:NSMakeRange(0, 8)]];
        } else if (datagram.length >= 50 && datagram.length <= 100) {
            [junk addObject:[datagram subdataWithRange:NSMakeRange(0, 16)]];
        }
    }
    for (NSData *datagram in link.b.sent) {
        if (datagram.length == 32 + 92) {
            [responses addObject:[datagram subdataWithRange:NSMakeRange(0, 32)]];
        }
    }
    // Two handshakes with four junk datagrams each, two keepalives and a packet.
    XCTAssertEqual(initiations.count, 2);
    XCTAssertEqual(responses.count, 2);
    XCTAssertEqual(data.count, 3);
    XCTAssertEqual(junk.count, 8);

    NSMutableArray<NSData *> *replies = [NSMutableArray array];
    for (int i = 0; i < 13; i++) {
        NSData *initiation = [link.a forceHandshake].data;
        uint8_t buffer[256];
        int type = 0;
        int length = culvert_read(link.b.tunnel, "source", 6, initiation.bytes, initiation.length,
                                  buffer, sizeof(buffer), &type, NULL);
        if (type == CULVERT_PACKET_COOKIE) {
            XCTAssertEqual(length, 20 + 64);
            [replies addObject:[NSData dataWithBytes:buffer length:20]];
        }
    }
    XCTAssertGreaterThan(replies.count, 1);
    XCTAssertEqual([NSSet setWithArray:replies].count, replies.count);
}

- (void)testObfuscatedTunnel {
    culvert_obfuscation parameters = Parameters();
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:0
                                                                   presharedKey:nil
                                                                    obfuscation:&parameters]];
    [link from:link.a write:TestPacket(1, 64)];
    [link from:link.b write:TestPacket(2, 64)];
    XCTAssertEqualObjects(link.b.delivered, @[TestPacket(1, 64)]);
    XCTAssertEqualObjects(link.a.delivered, @[TestPacket(2, 64)]);

    // i1, i3, four junk datagrams, the initiation, then the packet.
    NSArray<NSData *> *sent = link.a.sent;
    XCTAssertEqual(sent.count, 8);
    XCTAssertEqual(sent[0].length, 14);
    XCTAssertEqual(((const uint8_t *)sent[0].bytes)[0], 0xc0);
    XCTAssertEqual(sent[1].length, 24);
    for (NSUInteger i = 2; i < 6; i++) {
        XCTAssertGreaterThanOrEqual(sent[i].length, 50);
        XCTAssertLessThanOrEqual(sent[i].length, 100);
    }
    XCTAssertEqual(sent[6].length, 15 + 148);
    XCTAssertEqual(sent[7].length, 8 + 32 + TestPacket(1, 64).length);
    XCTAssertEqual(link.b.sent[0].length, 32 + 92);

    uint32_t header;
    [sent[7] getBytes:&header range:NSMakeRange(8, 4)];
    XCTAssertGreaterThanOrEqual(header, 9876543);
    XCTAssertLessThanOrEqual(header, 9876600);
}

/// With these header ranges, almost any data looks like a handshake message if
/// it has the right length. It must arrive all the same.
- (void)testDataThatLooksLikeAHandshakeMessage {
    culvert_obfuscation parameters = {
        .s1 = 15, .s2 = 32, .s3 = 28, .s4 = 8,
        .h1 = "10-2000000000", .h2 = "2000000001-3000000000", .h3 = "3000000001-4294967295",
    };
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:0
                                                                   presharedKey:nil
                                                                    obfuscation:&parameters]];
    [link connect];
    // These are as long as an initiation, a response and a cookie reply.
    for (NSNumber *length in @[@(15 + 148), @(32 + 92), @(28 + 64)]) {
        [link.b.delivered removeAllObjects];
        for (uint32_t i = 0; i < 300; i++) {
            [link from:link.a write:TestPacket(i, length.unsignedIntegerValue - 8 - 32 - 28)];
        }
        XCTAssertEqual(link.b.delivered.count, 300, @"length %@", length);
    }
}

- (void)testObfuscatedTrafficSurvivesRekeying {
    culvert_obfuscation parameters = Parameters();
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:0
                                                                   presharedKey:nil
                                                                    obfuscation:&parameters]];
    __block uint32_t tag = 0;
    [link runForSeconds:400 each:^(NSUInteger second) {
        [link from:link.a write:TestPacket(tag++, 64)];
    }];
    XCTAssertEqual(link.b.delivered.count, 400);
}

- (void)testPlainAndObfuscatedPeersDoNotConnect {
    culvert_obfuscation parameters = Parameters();
    TestPeer *obfuscated = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&parameters][0];
    TestPeer *plain = [TestPeer pair][0];
    XCTAssertEqual([obfuscated read:[plain forceHandshake].data].code, CULVERT_ERR_PACKET);
    XCTAssertEqual([plain read:[obfuscated forceHandshake].data].code, CULVERT_ERR_PACKET);
}

- (void)testPreludeThatDoesNotFitStaysQueued {
    culvert_obfuscation parameters = {.i1 = "<r 40>"};
    TestPeer *peer = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&parameters][0];
    [peer forceHandshake];
    uint8_t buffer[40];
    XCTAssertEqual(culvert_prelude_length(peer.tunnel), 40);
    XCTAssertEqual(culvert_take_prelude(peer.tunnel, buffer, 39), CULVERT_ERR_BUFFER);
    XCTAssertEqual(culvert_take_prelude(peer.tunnel, buffer, 40), 40);
    XCTAssertEqual(culvert_take_prelude(peer.tunnel, buffer, 40), 0);
    XCTAssertEqual(culvert_prelude_length(peer.tunnel), 0);
}

- (void)testObfuscatedCookieReply {
    culvert_obfuscation parameters = Parameters();
    NSArray<TestPeer *> *peers = [TestPeer pairWithKeepalive:0 presharedKey:nil obfuscation:&parameters];
    uint8_t buffer[256];
    int type = 0;
    NSData *reply = nil;
    for (int i = 0; i < 11; i++) {
        NSData *initiation = [peers[0] forceHandshake].data;
        int length = culvert_read(peers[1].tunnel, "source", 6, initiation.bytes, initiation.length,
                                  buffer, sizeof(buffer), &type, NULL);
        XCTAssertGreaterThan(length, 0);
        reply = [NSData dataWithBytes:buffer length:(NSUInteger)length];
    }
    XCTAssertEqual(reply.length, 20 + 64);
    XCTAssertEqual(type, CULVERT_PACKET_COOKIE);
    XCTAssertEqual([peers[0] read:reply].code, CULVERT_OK);
}

@end
