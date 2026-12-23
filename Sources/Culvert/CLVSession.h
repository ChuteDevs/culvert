// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The keys and counters that one handshake produced.
@interface CLVSession : NSObject

/// The index that the peer puts in messages to us.
@property (nonatomic, readonly) uint32_t localIndex;
/// Whether we started the handshake. Only the initiator rekeys.
@property (nonatomic, readonly) BOOL isInitiator;
@property (nonatomic, readonly) double createdAt;
/// Seconds since the handshake.
@property (nonatomic, readonly) double age;
/// Not too old and not out of counters.
@property (nonatomic, readonly) BOOL isUsable;
/// Time for the initiator to replace this session, because it was used and is
/// getting old.
@property (nonatomic, readonly) BOOL shouldRekey;

@property (nonatomic, readonly) uint64_t expectedPackets;
@property (nonatomic, readonly) uint64_t receivedPackets;

- (instancetype)initWithSendKey:(const uint8_t *)sendKey
                     receiveKey:(const uint8_t *)receiveKey
                     localIndex:(uint32_t)localIndex
                      peerIndex:(uint32_t)peerIndex
                    isInitiator:(BOOL)isInitiator NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// Write a transport message of `length` + CLV_TRANSPORT_OVERHEAD bytes. The
/// session must be usable. No packet at all makes a keepalive.
- (void)encrypt:(nullable const uint8_t *)packet
         length:(size_t)length
           type:(uint32_t)type
           into:(uint8_t *)message;

/// Write `length` - CLV_TRANSPORT_OVERHEAD bytes. NO if the message is a replay,
/// is not authentic or came too late.
- (BOOL)decrypt:(const uint8_t *)message length:(size_t)length into:(uint8_t *)packet;

@end

NS_ASSUME_NONNULL_END
