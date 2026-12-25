// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Culvert/Culvert.h>
#import <XCTest/XCTest.h>

NS_ASSUME_NONNULL_BEGIN

/// Replace the clock of all tunnels. Seconds from any starting point.
void TestClockSet(double now);
void TestClockAdvance(double seconds);
void TestClockReset(void);

/// An IPv4 UDP packet with `payloadLength` bytes of payload. `tag` is in the
/// first four of them.
NSData *TestPacket(uint32_t tag, NSUInteger payloadLength);
uint32_t TestPacketTag(NSData *packet);

/// Message type of a plain WireGuard datagram.
uint32_t TestMessageType(NSData *datagram);

/// Bytes from hexadecimal digits.
NSData *TestHex(NSString *text);

/// What one API call returned.
@interface TestOutput : NSObject
@property (nonatomic) int code;
@property (nonatomic) int type;
@property (nonatomic, nullable) NSData *data;
/// Only after -read:.
@property (nonatomic) BOOL isAuthenticated;
@end

@interface TestPeer : NSObject

@property (nonatomic, readonly) culvert_tunnel *tunnel;
@property (nonatomic, readonly) NSData *privateKey;
@property (nonatomic, readonly) NSData *publicKey;
/// IP packets that came out of the tunnel.
@property (nonatomic, readonly) NSMutableArray<NSData *> *delivered;
/// Everything this peer has sent through a TestLink, in order.
@property (nonatomic, readonly) NSMutableArray<NSData *> *sent;

/// Two peers that know each other's keys.
+ (NSArray<TestPeer *> *)pair;
+ (NSArray<TestPeer *> *)pairWithKeepalive:(uint16_t)keepalive
                              presharedKey:(nullable NSData *)presharedKey
                               obfuscation:(nullable const culvert_obfuscation *)obfuscation;

- (TestOutput *)write:(NSData *)packet;
- (TestOutput *)read:(NSData *)datagram;
- (TestOutput *)drain;
- (TestOutput *)tick;
- (TestOutput *)forceHandshake;
/// The datagrams to send before the initiation that was just made.
- (NSArray<NSData *> *)takePreludes;

@end

/// An initiation that anyone could make who knows this public key. The mac is
/// valid, and the rest is random.
NSData *TestForgedInitiation(const uint8_t *publicKey);

/// Make the first mac of a handshake message valid again after a change. Anyone
/// can do that who knows the public key of the receiver.
void TestRenewMAC(NSMutableData *message, const uint8_t *publicKey);

/// Carries datagrams between two peers.
@interface TestLink : NSObject

@property (nonatomic, readonly) TestPeer *a;
@property (nonatomic, readonly) TestPeer *b;
@property (nonatomic) BOOL dropFromA;
@property (nonatomic) BOOL dropFromB;

- (instancetype)initWithPeers:(NSArray<TestPeer *> *)peers;

/// Write a packet and carry everything that follows from it.
- (void)from:(TestPeer *)peer write:(NSData *)packet;
/// Send one output of `peer` and carry everything that follows from it.
- (void)from:(TestPeer *)peer send:(TestOutput *)output;
/// Tick both peers every 250 ms and send a packet both ways once per second, on
/// a network that takes `delay` seconds in each direction.
- (void)runForSeconds:(NSUInteger)seconds withDelay:(double)delay;
/// Tick both peers once per second.
- (void)runForSeconds:(NSUInteger)seconds;
- (void)runForSeconds:(NSUInteger)seconds each:(nullable void (^)(NSUInteger second))block;
/// Complete a handshake that A starts.
- (void)connect;

@end

NS_ASSUME_NONNULL_END
