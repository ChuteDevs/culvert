// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "TestSupport.h"
#import <objc/runtime.h>

/// Two tunnels talking to each other through the public API.
@interface TunnelTests : XCTestCase
@end

@implementation TunnelTests

- (void)setUp {
    self.continueAfterFailure = NO;
    TestClockSet(1000.0);
}

- (void)tearDown {
    TestClockReset();
}

static NSArray<NSNumber *> *Tags(NSArray<NSData *> *packets) {
    NSMutableArray<NSNumber *> *tags = [NSMutableArray array];
    for (NSData *packet in packets) {
        [tags addObject:@(TestPacketTag(packet))];
    }
    return tags;
}

static NSUInteger CountOfType(NSArray<NSData *> *datagrams, uint32_t type) {
    NSUInteger count = 0;
    for (NSData *datagram in datagrams) {
        count += (TestMessageType(datagram) == type);
    }
    return count;
}

static float EstimatedLoss(TestPeer *peer) {
    culvert_stats stats;
    culvert_get_stats(peer.tunnel, &stats);
    return stats.estimated_loss;
}

/// Put a time far in the future into one of the timestamps that the handshake
/// of a tunnel keeps. No function of the API can do that.
static void SetTimestamp(TestPeer *peer, const char *name) {
    id tunnel = (__bridge id)(void *)peer.tunnel;
    id handshake = object_getIvar(tunnel, class_getInstanceVariable([tunnel class], "_handshake"));
    Ivar timestamp = class_getInstanceVariable([handshake class], name);
    NSCAssert(handshake && timestamp, @"%s is gone", name);
    static const uint8_t future[12] = {0x50};
    memcpy((uint8_t *)(__bridge void *)handshake + ivar_getOffset(timestamp), future, sizeof(future));
}

#pragma mark - Handshake

- (void)testHandshakeMessages {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestOutput *initiation = [peers[0] forceHandshake];
    XCTAssertEqual(initiation.code, 148);
    XCTAssertEqual(TestMessageType(initiation.data), 1);

    TestOutput *response = [peers[1] read:initiation.data];
    XCTAssertEqual(response.code, 92);
    XCTAssertEqual(TestMessageType(response.data), 2);

    TestOutput *keepalive = [peers[0] read:response.data];
    XCTAssertEqual(keepalive.code, 32);
    XCTAssertEqual(TestMessageType(keepalive.data), 4);

    TestOutput *nothing = [peers[1] read:keepalive.data];
    XCTAssertEqual(nothing.code, CULVERT_OK);
    XCTAssertEqual(nothing.type, CULVERT_PACKET_NONE);
}

- (void)testPacketsPassBothWays {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    for (uint32_t i = 0; i < 100; i++) {
        [link from:link.a write:TestPacket(i, 4 + i * 13)];
        [link from:link.b write:TestPacket(1000 + i, 4 + i * 7)];
    }
    XCTAssertEqual(link.a.delivered.count, 100);
    XCTAssertEqual(link.b.delivered.count, 100);
    XCTAssertEqualObjects(link.b.delivered[99], TestPacket(99, 4 + 99 * 13));
    XCTAssertEqualObjects(link.a.delivered[99], TestPacket(1099, 4 + 99 * 7));
}

- (void)testPresharedKey {
    NSMutableData *key = [NSMutableData dataWithLength:32];
    arc4random_buf(key.mutableBytes, 32);
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:0 presharedKey:key obfuscation:NULL]];
    [link from:link.a write:TestPacket(7, 100)];
    XCTAssertEqualObjects(Tags(link.b.delivered), @[@7]);
}

- (void)testDifferentPresharedKeysDoNotConnect {
    uint8_t privateA[32], publicA[32], privateB[32], publicB[32], presharedKey[32] = {1};
    culvert_generate_private_key(privateA);
    culvert_generate_private_key(privateB);
    culvert_derive_public_key(privateA, publicA);
    culvert_derive_public_key(privateB, publicB);
    culvert_tunnel *a = culvert_new(privateA, publicB, presharedKey, 0, 1, NULL);
    culvert_tunnel *b = culvert_new(privateB, publicA, NULL, 0, 2, NULL);

    uint8_t initiation[256], response[256], out[256];
    int type = 0;
    XCTAssertEqual(culvert_force_handshake(a, initiation, sizeof(initiation), &type), 148);
    XCTAssertEqual(culvert_read(b, NULL, 0, initiation, 148, response, sizeof(response), &type, NULL), 92);
    XCTAssertLessThan(culvert_read(a, NULL, 0, response, 92, out, sizeof(out), &type, NULL), 0);
    culvert_free(a);
    culvert_free(b);
}

- (void)testQueuedPacketsArriveInOrder {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    TestOutput *initiation = [link.a write:TestPacket(0, 64)];
    XCTAssertEqual(initiation.code, 148);
    NSMutableArray<NSNumber *> *expected = [NSMutableArray arrayWithObject:@0];
    for (uint32_t i = 1; i < 20; i++) {
        XCTAssertEqual([link.a write:TestPacket(i, 64)].code, CULVERT_OK);
        [expected addObject:@(i)];
    }
    [link from:link.a send:initiation];
    XCTAssertEqualObjects(Tags(link.b.delivered), expected);
}

- (void)testQueueKeepsPacketsThatAreNotDrainedAtOnce {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestOutput *initiation = [peers[0] write:TestPacket(0, 64)];
    for (uint32_t i = 1; i < 5; i++) {
        [peers[0] write:TestPacket(i, 64)];
    }
    TestOutput *response = [peers[1] read:initiation.data];
    NSMutableArray<TestOutput *> *outputs = [NSMutableArray arrayWithObject:[peers[0] read:response.data]];
    // More packets go through before the caller gets to drain the queue.
    [outputs addObject:[peers[0] write:TestPacket(5, 64)]];
    [peers[0] read:response.data];
    TestOutput *queued;
    while ((queued = [peers[0] drain]).code > 0) {
        [outputs addObject:queued];
    }
    NSMutableSet<NSNumber *> *tags = [NSMutableSet set];
    for (TestOutput *output in outputs) {
        TestOutput *packet = [peers[1] read:output.data];
        if (packet.data) {
            [tags addObject:@(TestPacketTag(packet.data))];
        }
    }
    XCTAssertEqualObjects(tags, ([NSSet setWithArray:@[@0, @1, @2, @3, @4, @5]]));
}

- (void)testQueueHoldsAtMost256Packets {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    TestOutput *initiation = [link.a write:TestPacket(0, 64)];
    for (uint32_t i = 1; i < 300; i++) {
        [link.a write:TestPacket(i, 64)];
    }
    [link from:link.a send:initiation];
    XCTAssertEqual(link.b.delivered.count, 256);
}

- (void)testInitiationsThatCrossBothConnect {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    TestOutput *initiationA = [link.a forceHandshake];
    TestOutput *initiationB = [link.b forceHandshake];
    TestOutput *responseA = [link.a read:initiationB.data];
    TestOutput *responseB = [link.b read:initiationA.data];
    TestOutput *keepaliveA = [link.a read:responseB.data];
    TestOutput *keepaliveB = [link.b read:responseA.data];
    XCTAssertEqual(keepaliveA.code, 32);
    XCTAssertEqual(keepaliveB.code, 32);
    [link from:link.a send:keepaliveA];
    [link from:link.b send:keepaliveB];

    [link from:link.a write:TestPacket(1, 64)];
    [link from:link.b write:TestPacket(2, 64)];
    XCTAssertEqualObjects(Tags(link.b.delivered), @[@1]);
    XCTAssertEqualObjects(Tags(link.a.delivered), @[@2]);
}

/// Both sessions get old at the same moment, so both peers rekey at once, again
/// and again. That must not make them replace each other's handshake forever.
- (void)testPeersThatRekeyAtTheSameTime {
    for (NSNumber *delay in @[@0.02, @0.13, @0.3, @0.5, @1.0]) {
        TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
        TestOutput *initiationA = [link.a forceHandshake];
        TestOutput *initiationB = [link.b forceHandshake];
        TestOutput *responseA = [link.a read:initiationB.data];
        [link from:link.b send:[link.b read:initiationA.data]];
        [link from:link.a send:responseA];

        [link runForSeconds:500 withDelay:delay.doubleValue];
        NSUInteger initiations = CountOfType(link.a.sent, 1) + CountOfType(link.b.sent, 1);
        XCTAssertLessThanOrEqual(initiations, 10, @"delay %@", delay);
        XCTAssertGreaterThanOrEqual(link.a.delivered.count, 498, @"delay %@", delay);
        XCTAssertGreaterThanOrEqual(link.b.delivered.count, 498, @"delay %@", delay);
    }
}

- (void)testForcedHandshakeDoesNotSpoilTheOneBefore {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestOutput *initiationA = [peers[0] forceHandshake];
    XCTAssertEqual([peers[0] read:[peers[1] forceHandshake].data].code, 92);
    TestOutput *response = [peers[1] read:initiationA.data];
    [peers[0] forceHandshake];
    XCTAssertEqual([peers[0] read:response.data].code, 32);
}

/// The peer keeps only its newest session, so a response to the older initiation
/// must not end the handshake that is still going on.
- (void)testBothOfTwoInitiationsAreAnswered {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestOutput *first = [peers[1] read:[peers[0] forceHandshake].data];
    TestOutput *second = [peers[1] read:[peers[0] forceHandshake].data];
    XCTAssertEqual([peers[0] read:first.data].code, 32);
    XCTAssertEqual([peers[0] read:second.data].code, 32);
}

/// Forged messages must not use up the indexes that tell sessions apart.
- (void)testForgedInitiationsDoNotDisturbSessions {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    for (int i = 0; i < 255; i++) {
        TestClockAdvance(0.02);
        XCTAssertEqual([link.b read:TestForgedInitiation(link.b.publicKey.bytes)].code, CULVERT_ERR_HANDSHAKE);
    }
    [link connect];
    for (uint32_t i = 0; i < 20; i++) {
        [link from:link.a write:TestPacket(i, 64)];
    }
    XCTAssertEqual(link.b.delivered.count, 20);
}

- (void)testSessionsKeepTheirIndexWhenTheCounterWraps {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    // Every one of these takes an index and is never answered.
    for (int i = 0; i < 255; i++) {
        [link.a forceHandshake];
    }
    TestClockAdvance(1.0);
    [link connect];
    [link from:link.b write:TestPacket(1, 64)];
    XCTAssertEqualObjects(Tags(link.a.delivered), @[@1]);
}

- (void)testResponderKeepsOldSessionUntilNewOneIsConfirmed {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    TestClockAdvance(1.0);

    // A starts a new handshake and the response is lost, so only B has the new
    // session.
    TestOutput *initiation = [link.a forceHandshake];
    XCTAssertEqual([link.b read:initiation.data].code, 92);

    [link from:link.b write:TestPacket(3, 64)];
    XCTAssertEqualObjects(Tags(link.a.delivered), @[@3]);
}

/// New sessions that nobody has used must not push out the one that is in use.
- (void)testUnconfirmedSessionsDoNotReplaceTheCurrentOne {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    for (int i = 0; i < 20; i++) {
        XCTAssertEqual([link.b read:[link.a forceHandshake].data].code, 92);
    }
    [link from:link.a write:TestPacket(1, 64)];
    [link from:link.b write:TestPacket(2, 64)];
    XCTAssertEqualObjects(Tags(link.b.delivered), @[@1]);
    XCTAssertEqualObjects(Tags(link.a.delivered), @[@2]);
}

- (void)testResponderMovesToTheNewSession {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *before = [link.b write:TestPacket(1, 64)].data;
    TestClockAdvance(1.0);
    [link connect];
    NSData *after = [link.b write:TestPacket(2, 64)].data;
    // The index of the session comes after the message type.
    NSRange index = NSMakeRange(4, 4);
    XCTAssertNotEqualObjects([before subdataWithRange:index], [after subdataWithRange:index]);
}

- (void)testResponseToThePreviousInitiationIsAccepted {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestOutput *first = [peers[0] forceHandshake];
    TestOutput *response = [peers[1] read:first.data];
    [peers[0] forceHandshake];
    XCTAssertEqual([peers[0] read:response.data].code, 32);
}

/// The initiation of the peer ends ours. The response to ours may still be on its
/// way, but one that was held back must not start a session much later.
- (void)testResponseToAnInitiationThatIsNoLongerRepeated {
    for (NSNumber *delay in @[@9.0, @10.0]) {
        TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
        TestOutput *response = [link.b read:[link.a forceHandshake].data];
        TestClockAdvance(1.0);
        [link from:link.b send:[link.b forceHandshake]];
        TestClockAdvance(delay.doubleValue - 1.0);
        int expected = delay.doubleValue < 10 ? 32 : CULVERT_ERR_HANDSHAKE;
        XCTAssertEqual([link.a read:response.data].code, expected, @"after %@ seconds", delay);
    }
}

/// No tick has removed the initiation by then.
- (void)testResponseThatComesTooLateIsRejected {
    for (NSNumber *delay in @[@89.0, @90.0]) {
        NSArray<TestPeer *> *peers = [TestPeer pair];
        TestOutput *response = [peers[1] read:[peers[0] forceHandshake].data];
        TestClockAdvance(delay.doubleValue);
        int expected = delay.doubleValue < 90 ? 32 : CULVERT_ERR_HANDSHAKE;
        XCTAssertEqual([peers[0] read:response.data].code, expected, @"after %@ seconds", delay);
    }
}

/// Both peers start at the same moment, and a response takes longer than the five
/// seconds after which an initiation is repeated.
- (void)testInitiationsThatCrossOnASlowLink {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link runForSeconds:60 withDelay:3.0];
    XCTAssertGreaterThanOrEqual(link.a.delivered.count, 50);
    XCTAssertGreaterThanOrEqual(link.b.delivered.count, 50);
}

- (void)testReplayedInitiationIsRejected {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestOutput *initiation = [peers[0] forceHandshake];
    XCTAssertEqual([peers[1] read:initiation.data].code, 92);
    XCTAssertLessThan([peers[1] read:initiation.data].code, 0);
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
}

- (void)testOlderInitiationIsRejected {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    TestOutput *old = [peers[0] forceHandshake];
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
    XCTAssertEqual([peers[1] read:old.data].code, CULVERT_ERR_HANDSHAKE);
}

/// An app may replace a tunnel at any time. The peer remembers the last
/// timestamp.
- (void)testNewTunnelsWithTheSameKeysConnectAtOnce {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    for (int i = 0; i < 200; i++) {
        TestClockAdvance(0.1);
        culvert_tunnel *tunnel = culvert_new(peers[0].privateKey.bytes, peers[1].publicKey.bytes, NULL, 0, 1, NULL);
        uint8_t initiation[148];
        XCTAssertEqual(culvert_force_handshake(tunnel, initiation, sizeof(initiation), NULL), 148);
        XCTAssertEqual([peers[1] read:[NSData dataWithBytes:initiation length:148]].code, 92, @"tunnel %d", i);
        culvert_free(tunnel);
    }
}

/// The peer ignores everything that is not newer, even if our clock was wrong
/// before.
- (void)testSystemClockThatIsSetBack {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    SetTimestamp(peers[0], "_lastSentTimestamp");
    SetTimestamp(peers[1], "_lastReceivedTimestamp");
    for (int i = 0; i < 2; i++) {
        XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
    }
}

- (void)testInitiationFromAnotherKeyIsRejected {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSArray<TestPeer *> *strangers = [TestPeer pair];
    XCTAssertLessThan([peers[1] read:[strangers[0] forceHandshake].data].code, 0);
}

/// With these keys the shared secret is always zero. Anyone can send one.
- (void)testEphemeralKeysOfLowOrderAreRejected {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    NSArray<NSData *> *lowOrder = @[
        TestHex(@"0000000000000000000000000000000000000000000000000000000000000000"),
        TestHex(@"0100000000000000000000000000000000000000000000000000000000000000"),
        TestHex(@"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        TestHex(@"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        TestHex(@"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];
    for (NSData *key in lowOrder) {
        NSMutableData *initiation = [TestForgedInitiation(peers[1].publicKey.bytes) mutableCopy];
        [initiation replaceBytesInRange:NSMakeRange(8, 32) withBytes:key.bytes];
        TestRenewMAC(initiation, peers[1].publicKey.bytes);
        XCTAssertEqual([peers[1] read:initiation].code, CULVERT_ERR_HANDSHAKE, @"%@", key);
    }

    NSData *response = [peers[1] read:[peers[0] forceHandshake].data].data;
    for (NSData *key in lowOrder) {
        NSMutableData *changed = [response mutableCopy];
        [changed replaceBytesInRange:NSMakeRange(12, 32) withBytes:key.bytes];
        TestRenewMAC(changed, peers[0].publicKey.bytes);
        XCTAssertEqual([peers[0] read:changed].code, CULVERT_ERR_HANDSHAKE, @"%@", key);
    }
    XCTAssertEqual([peers[0] read:response].code, 32);
}

#pragma mark - Transport data

- (void)testReplayedAndReorderedData {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSMutableArray<NSData *> *datagrams = [NSMutableArray array];
    for (uint32_t i = 0; i < 1100; i++) {
        [datagrams addObject:[link.a write:TestPacket(i, 32)].data];
    }
    // Out of order, across the edges of the 64-bit words of the window.
    for (NSNumber *index in @[@70, @3, @64, @63, @0, @65, @1]) {
        XCTAssertGreaterThan([link.b read:datagrams[index.unsignedIntegerValue]].code, 0, @"%@", index);
        XCTAssertLessThan([link.b read:datagrams[index.unsignedIntegerValue]].code, 0, @"%@", index);
    }
    XCTAssertGreaterThan([link.b read:datagrams[1099]].code, 0);
    XCTAssertGreaterThan([link.b read:datagrams[100]].code, 0);
    XCTAssertLessThan([link.b read:datagrams[70]].code, 0);
    // More than 1024 packets behind the newest one.
    XCTAssertLessThan([link.b read:datagrams[10]].code, 0);
}

- (void)testChangedDataIsRejectedAndDoesNotUseUpTheCounter {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *datagram = [link.a write:TestPacket(1, 32)].data;
    for (NSUInteger i = 0; i < datagram.length; i++) {
        NSMutableData *changed = [datagram mutableCopy];
        ((uint8_t *)changed.mutableBytes)[i] ^= 0x10;
        XCTAssertLessThan([link.b read:changed].code, 0, @"byte %lu", (unsigned long)i);
    }
    XCTAssertGreaterThan([link.b read:datagram].code, 0);
}

- (void)testPaddingAfterTheInnerPacketIsRemoved {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *packet = TestPacket(1, 33);
    NSMutableData *padded = [packet mutableCopy];
    padded.length = 80;
    [link from:link.a write:padded];
    XCTAssertEqualObjects(link.b.delivered, @[packet]);
}

- (void)testMalformedInnerPacketsAreDropped {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSMutableData *tooLong = [TestPacket(1, 32) mutableCopy];
    ((uint8_t *)tooLong.mutableBytes)[3] += 1;
    NSMutableData *version = [TestPacket(1, 32) mutableCopy];
    ((uint8_t *)version.mutableBytes)[0] = 0x55;
    NSData *shortPacket = [TestPacket(1, 32) subdataWithRange:NSMakeRange(0, 19)];
    for (NSData *packet in @[tooLong, version, shortPacket]) {
        XCTAssertLessThan([link.b read:[link.a write:packet].data].code, 0);
    }
}

- (void)testIPv6 {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSMutableData *packet = [NSMutableData dataWithLength:60];
    ((uint8_t *)packet.mutableBytes)[0] = 0x60;
    ((uint8_t *)packet.mutableBytes)[5] = 20;
    TestOutput *output = [link.b read:[link.a write:packet].data];
    XCTAssertEqual(output.type, CULVERT_PACKET_IPV6);
    XCTAssertEqualObjects(output.data, packet);
}

- (void)testLargestPacket {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *packet = TestPacket(1, 65535 - 28);
    [link from:link.a write:packet];
    XCTAssertEqualObjects(link.b.delivered, @[packet]);
}

- (void)testStats {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    culvert_stats stats;
    culvert_get_stats(link.a.tunnel, &stats);
    XCTAssertEqual(stats.time_since_last_handshake, -1);
    XCTAssertEqual(stats.last_handshake_rtt, -1);

    TestOutput *initiation = [link.a forceHandshake];
    TestOutput *response = [link.b read:initiation.data];
    TestClockAdvance(0.25);
    [link from:link.a send:[link.a read:response.data]];
    [link from:link.a write:TestPacket(1, 72)];
    TestClockAdvance(3.0);

    culvert_get_stats(link.a.tunnel, &stats);
    XCTAssertEqual(stats.handshake_attempts, 1);
    XCTAssertEqualWithAccuracy(stats.last_handshake_rtt, 0.25, 0.001);
    XCTAssertEqualWithAccuracy(stats.time_since_last_handshake, 3.0, 0.001);
    XCTAssertEqual(stats.tx_bytes, 100);
    culvert_get_stats(link.b.tunnel, &stats);
    XCTAssertEqual(stats.rx_bytes, 100);
}

- (void)testEstimatedLoss {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    XCTAssertEqual(EstimatedLoss(link.b), 0);
    [link connect];
    // The keepalive that confirmed the session has arrived, and 25 of the next 99.
    for (uint32_t i = 1; i <= 99; i++) {
        link.dropFromA = i % 4 != 0;
        [link from:link.a write:TestPacket(i, 64)];
    }
    link.dropFromA = NO;
    [link from:link.a write:TestPacket(100, 64)];
    XCTAssertEqualWithAccuracy(EstimatedLoss(link.b), 1 - 26.0 / 101, 0.001);
    // A newer session without loss has three times the weight.
    [link connect];
    [link from:link.a write:TestPacket(1, 64)];
    XCTAssertEqualWithAccuracy(EstimatedLoss(link.b), (1 - 26.0 / 101) / 4, 0.001);
    // Sessions do not stay around after they have ended.
    TestClockAdvance(180.0);
    [link.b tick];
    XCTAssertEqual(EstimatedLoss(link.b), 0);
}

#pragma mark - Timers

- (void)testRetriesEveryFiveSecondsAndGivesUpAfterNinety {
    TestPeer *peer = [TestPeer pair][0];
    XCTAssertEqual([peer write:TestPacket(1, 64)].code, 148);
    NSUInteger retries = 0;
    NSUInteger expiredAt = 0;
    for (NSUInteger second = 1; second <= 120 && expiredAt == 0; second++) {
        TestClockAdvance(1.0);
        TestOutput *output = [peer tick];
        if (output.code == 148) {
            retries++;
        } else if (output.code < 0) {
            expiredAt = second;
        }
    }
    XCTAssertEqual(expiredAt, 90);
    // A retry is due after 5 to 5.333 seconds, so on the 5th or 6th tick.
    XCTAssertGreaterThanOrEqual(retries, 14);
    XCTAssertLessThanOrEqual(retries, 17);

    // The packet was dropped, and nothing happens until the next one.
    TestClockAdvance(60.0);
    XCTAssertEqual([peer tick].code, CULVERT_OK);
    XCTAssertEqual([peer write:TestPacket(2, 64)].code, 148);
}

- (void)testPacketsQueuedBeforeGivingUpAreDropped {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link.a write:TestPacket(1, 64)];
    [link.a write:TestPacket(2, 64)];
    link.dropFromA = YES;
    [link runForSeconds:95];
    link.dropFromA = NO;
    [link from:link.a write:TestPacket(3, 64)];
    XCTAssertEqualObjects(Tags(link.b.delivered), @[@3]);
}

/// The peer may not have been able to reach us either. Then it still has the
/// session, and what it sends must not be lost until it notices.
- (void)testGivingUpKeepsSessionsThatCanStillReceive {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *first = [link.a write:TestPacket(1, 64)].data;
    NSData *second = [link.a write:TestPacket(2, 64)].data;
    [link.b forceHandshake];
    TestClockAdvance(90.0);
    XCTAssertEqual([link.b tick].code, CULVERT_ERR_EXPIRED);

    // B starts over as soon as it has something to send.
    XCTAssertEqual([link.b write:TestPacket(3, 64)].code, 148);
    TestOutput *output = [link.b read:first];
    XCTAssertEqual(output.type, CULVERT_PACKET_IPV4);
    XCTAssertTrue(output.isAuthenticated);
    // A has used the session, so B sends with it again.
    [link from:link.b send:[link.b drain]];
    XCTAssertEqualObjects(Tags(link.a.delivered), @[@3]);

    TestClockAdvance(90.0);
    XCTAssertEqual([link.b read:second].code, CULVERT_ERR_PACKET);
}

/// The end of the session has to be avoided, but only the initiator does that.
- (void)testInitiatorThatOnlyReceivesRekeysAfter165Seconds {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link from:link.b write:TestPacket(1, 64)];
    [link runForSeconds:20];
    TestClockAdvance(144.0);
    XCTAssertEqual([link.a tick].code, CULVERT_OK);
    TestClockAdvance(2.0);
    XCTAssertEqual([link.a tick].code, 148);
}

- (void)testResponderDoesNotRekey {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    TestClockAdvance(119.0);
    [link.b write:TestPacket(1, 64)];
    TestClockAdvance(3.0);
    XCTAssertEqual([link.b tick].code, CULVERT_OK);
}

- (void)testTrafficSurvivesRekeying {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    __block uint32_t tag = 0;
    [link runForSeconds:600 each:^(NSUInteger second) {
        [link from:link.a write:TestPacket(tag, 64)];
        [link from:link.b write:TestPacket(tag, 64)];
        tag++;
    }];
    XCTAssertEqual(link.a.delivered.count, 600);
    XCTAssertEqual(link.b.delivered.count, 600);
    // One handshake at the start and one every 120 seconds, all from A.
    XCTAssertGreaterThanOrEqual(CountOfType(link.a.sent, 1), 5);
    XCTAssertLessThanOrEqual(CountOfType(link.a.sent, 1), 6);
    XCTAssertEqual(CountOfType(link.b.sent, 1), 0);
}

- (void)testSessionEndsAfter180Seconds {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    NSData *late = [link.a write:TestPacket(1, 64)].data;
    TestClockAdvance(180.0);
    XCTAssertLessThan([link.b read:late].code, 0);
    XCTAssertEqual([link.a write:TestPacket(2, 64)].code, 148);
}

- (void)testExpiredSessionStartsOneHandshake {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    TestClockAdvance(200.0);
    NSUInteger initiations = 0;
    for (uint32_t i = 0; i < 50; i++) {
        initiations += ([link.a write:TestPacket(i, 64)].code > 0);
        initiations += ([link.a drain].code > 0);
    }
    XCTAssertEqual(initiations, 1);
}

- (void)testIdleTunnelIsSilent {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link.a.sent removeAllObjects];
    [link.b.sent removeAllObjects];
    [link runForSeconds:600];
    XCTAssertEqual(link.a.sent.count, 0);
    XCTAssertEqual(link.b.sent.count, 0);
}

- (void)testReceivedDataIsAnsweredWithAKeepalive {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link runForSeconds:60];
    [link.b.sent removeAllObjects];
    [link from:link.a write:TestPacket(1, 64)];
    [link runForSeconds:9];
    XCTAssertEqual(link.b.sent.count, 0);
    [link runForSeconds:2];
    XCTAssertEqual(link.b.sent.count, 1);
    XCTAssertEqual(link.b.sent[0].length, 32);
    [link runForSeconds:30];
    XCTAssertEqual(link.b.sent.count, 1);
}

- (void)testUnansweredDataStartsAHandshakeAfter15Seconds {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link runForSeconds:60];
    [link.a.sent removeAllObjects];
    link.dropFromA = YES;
    [link from:link.a write:TestPacket(1, 64)];
    [link runForSeconds:14];
    XCTAssertEqual(CountOfType(link.a.sent, 1), 0);
    [link runForSeconds:2];
    XCTAssertEqual(CountOfType(link.a.sent, 1), 1);
}

/// Both times count from the first packet that needs an answer, not from the
/// last.
- (void)testConstantTrafficDoesNotPostponeTheTimers {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link runForSeconds:60];
    [link.b.sent removeAllObjects];
    [link runForSeconds:12 each:^(NSUInteger second) {
        [link from:link.a write:TestPacket((uint32_t)second, 64)];
    }];
    XCTAssertEqual(link.b.sent.count, 1);
    XCTAssertEqual(link.b.sent[0].length, 32);

    [link runForSeconds:60];
    [link.a.sent removeAllObjects];
    link.dropFromA = YES;
    [link runForSeconds:17 each:^(NSUInteger second) {
        [link from:link.a write:TestPacket((uint32_t)second, 64)];
    }];
    XCTAssertEqual(CountOfType(link.a.sent, 1), 1);
}

- (void)testSendingDataReplacesTheKeepalive {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link runForSeconds:60];
    [link from:link.a write:TestPacket(1, 64)];
    [link from:link.b write:TestPacket(2, 64)];
    TestClockAdvance(11.0);
    XCTAssertEqual([link.b tick].code, CULVERT_OK);
}

- (void)testNewKeepaliveIntervalStartsAtOnce {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:1000 presharedKey:nil obfuscation:NULL]];
    [link connect];
    [link runForSeconds:5];
    [link.a.sent removeAllObjects];
    culvert_set_persistent_keepalive(link.a.tunnel, 5);
    [link runForSeconds:1];
    XCTAssertEqual(link.a.sent.count, 1);
    [link runForSeconds:20];
    XCTAssertEqual(link.a.sent.count, 5);
}

- (void)testResponderWithAKeepaliveReconnects {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    culvert_set_persistent_keepalive(link.b.tunnel, 10);
    link.dropFromA = link.dropFromB = YES;
    [link runForSeconds:170];
    [link.b.sent removeAllObjects];
    [link runForSeconds:60];
    XCTAssertGreaterThan(CountOfType(link.b.sent, 1), 0);
}

- (void)testPersistentKeepaliveConnectsWithoutTraffic {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:25 presharedKey:nil obfuscation:NULL]];
    [link runForSeconds:2];
    XCTAssertEqual(CountOfType(link.a.sent, 1), 1);
    culvert_stats stats;
    culvert_get_stats(link.b.tunnel, &stats);
    XCTAssertGreaterThanOrEqual(stats.time_since_last_handshake, 0);
}

- (void)testPersistentKeepaliveNeverStops {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:25 presharedKey:nil obfuscation:NULL]];
    [link connect];
    __block NSUInteger lastSent = 0;
    __block NSUInteger longestSilence = 0;
    [link.a.sent removeAllObjects];
    [link runForSeconds:1200 each:^(NSUInteger second) {
        if (link.a.sent.count > 0) {
            lastSent = second;
            [link.a.sent removeAllObjects];
        }
        longestSilence = MAX(longestSilence, second - lastSent);
    }];
    XCTAssertLessThanOrEqual(longestSilence, 26);
    [link from:link.b write:TestPacket(1, 64)];
    XCTAssertEqualObjects(Tags(link.a.delivered), @[@1]);
}

- (void)testPersistentKeepaliveReconnectsAfterAnOutage {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:25 presharedKey:nil obfuscation:NULL]];
    [link connect];
    link.dropFromA = link.dropFromB = YES;
    [link runForSeconds:900];
    link.dropFromA = link.dropFromB = NO;
    [link runForSeconds:30];
    culvert_stats stats;
    culvert_get_stats(link.b.tunnel, &stats);
    XCTAssertLessThan(stats.time_since_last_handshake, 31);
}

- (void)testDrainSendsNothingWhileASessionIsMissing {
    TestPeer *peer = [TestPeer pair][0];
    [peer write:TestPacket(1, 64)];
    XCTAssertEqual([peer drain].code, CULVERT_OK);
}

- (void)testResponderStartsAHandshakeIfTheSessionIsNeverConfirmed {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
    // Has to wait: the response may have been lost.
    XCTAssertEqual([peers[1] write:TestPacket(1, 64)].code, CULVERT_OK);
    TestClockAdvance(4.0);
    XCTAssertEqual([peers[1] tick].code, CULVERT_OK);
    TestClockAdvance(2.0);
    XCTAssertEqual([peers[1] tick].code, 148);
}

- (void)testResponderSendsQueuedPacketsOnceTheSessionIsConfirmed {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    TestOutput *response = [link.b read:[link.a forceHandshake].data];
    XCTAssertEqual([link.b write:TestPacket(1, 64)].code, CULVERT_OK);
    [link from:link.b send:response];
    XCTAssertEqualObjects(Tags(link.a.delivered), @[@1]);
}

- (void)testForcedHandshakeHasItsOwn90Seconds {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    [peers[0] forceHandshake];
    TestClockAdvance(89.0);
    TestOutput *initiation = [peers[0] forceHandshake];
    TestClockAdvance(2.0);
    XCTAssertEqual([peers[0] tick].code, CULVERT_OK);
    TestOutput *response = [peers[1] read:initiation.data];
    XCTAssertEqual([peers[0] read:response.data].code, 32);
}

/// Handshakes get lost, but the session still works: that is no reason to end it.
- (void)testDoesNotGiveUpWhileThePeerIsHeard {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pair]];
    [link connect];
    [link.a forceHandshake];
    for (uint32_t second = 0; second < 150; second++) {
        TestClockAdvance(1.0);
        XCTAssertNotEqual([link.a tick].code, CULVERT_ERR_EXPIRED);
        [link from:link.b write:TestPacket(second, 64)];
    }
    XCTAssertEqual(link.a.delivered.count, 150);
}

- (void)testKeepaliveIntervalDoesNotInterruptTheHandshakeOfThePeer {
    NSArray<TestPeer *> *peers = [TestPeer pair];
    culvert_set_persistent_keepalive(peers[1].tunnel, 1);
    XCTAssertEqual([peers[1] read:[peers[0] forceHandshake].data].code, 92);
    TestClockAdvance(2.0);
    XCTAssertEqual([peers[1] tick].code, CULVERT_OK);
    TestClockAdvance(3.0);
    XCTAssertEqual([peers[1] tick].code, 148);
}

- (void)testShortKeepaliveIntervalDoesNotPreventRekeying {
    TestLink *link = [[TestLink alloc] initWithPeers:[TestPeer pairWithKeepalive:1 presharedKey:nil obfuscation:NULL]];
    [link connect];
    [link runForSeconds:130];
    XCTAssertEqual(CountOfType(link.a.sent, 1), 2);
}

@end
