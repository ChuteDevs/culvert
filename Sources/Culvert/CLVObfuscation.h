// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVProtocol.h"
#import <Culvert/Culvert.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

extern NSErrorDomain const CLVObfuscationErrorDomain;

/// A checked set of AmneziaWG parameters.
///
/// In the methods below, nil in place of this object means plain WireGuard.
@interface CLVObfuscation : NSObject

/// nil if the parameters contradict each other or cannot work. The error says
/// which one.
- (nullable instancetype)initWithParameters:(const culvert_obfuscation *)parameters
                                      error:(NSError **)error NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// NO if all parameters have their defaults, which is plain WireGuard.
@property (nonatomic, readonly) BOOL isEnabled;

/// Length of the random prefix (S1-S4).
- (size_t)prefixLengthForType:(CLVMessageType)type;

/// The datagrams to send before an initiation: I1-I5, then the junk.
@property (nonatomic, readonly) NSUInteger preludeCount;
- (NSData *)makePreludeAtIndex:(NSUInteger)index;

@end

/// The value for the type field of a message (H1-H4).
uint32_t CLVHeaderForType(CLVObfuscation *_Nullable obfuscation, CLVMessageType type);

/// Whether a datagram has the length and the header of this type. It can match
/// several types by chance: they have their headers at different places.
BOOL CLVDatagramMatchesType(CLVObfuscation *_Nullable obfuscation, const uint8_t *datagram, size_t length,
                            CLVMessageType type);

NS_ASSUME_NONNULL_END
