// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

@class CLVObfuscation;

NS_ASSUME_NONNULL_BEGIN

/// What the functions in Culvert.h do. See there.
///
/// Methods that write to `buffer` return the length, 0 or a CULVERT_ERR code,
/// and set `type` to a CULVERT_PACKET constant.
@interface CLVTunnel : NSObject

@property (nonatomic, readonly) uint64_t sentBytes;
@property (nonatomic, readonly) uint64_t receivedBytes;
@property (nonatomic, readonly) uint64_t handshakeAttempts;
@property (nonatomic, readonly) double timeSinceLastHandshake;
@property (nonatomic, readonly) double lastRoundTripTime;
@property (nonatomic, readonly) float estimatedLoss;

@property (nonatomic) uint16_t persistentKeepalive;

/// The next datagram to send before the initiation that was just written.
@property (nonatomic, readonly, nullable) NSData *nextPrelude;
- (void)removeNextPrelude;

- (nullable instancetype)initWithPrivateKey:(const uint8_t *)privateKey
                              peerPublicKey:(const uint8_t *)peerPublicKey
                               presharedKey:(nullable const uint8_t *)presharedKey
                        persistentKeepalive:(uint16_t)persistentKeepalive
                                      index:(uint32_t)index
                                obfuscation:(nullable CLVObfuscation *)obfuscation NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

- (BOOL)setPrivateKey:(const uint8_t *)privateKey presharedKey:(nullable const uint8_t *)presharedKey;

/// See culvert_buffer_size.
- (size_t)bufferSizeForPacketLength:(size_t)length;

- (int)writePacket:(nullable const uint8_t *)packet
            length:(size_t)length
              into:(uint8_t *)buffer
          capacity:(size_t)capacity
              type:(int *)type;

- (int)readDatagram:(const uint8_t *)datagram
             length:(size_t)length
             source:(nullable NSData *)source
               into:(uint8_t *)buffer
           capacity:(size_t)capacity
               type:(int *)type
        isAuthentic:(BOOL *)isAuthentic;

- (int)drainInto:(uint8_t *)buffer capacity:(size_t)capacity type:(int *)type;
- (int)tickInto:(uint8_t *)buffer capacity:(size_t)capacity type:(int *)type;
- (int)forceHandshakeInto:(uint8_t *)buffer capacity:(size_t)capacity type:(int *)type;

@end

NS_ASSUME_NONNULL_END
