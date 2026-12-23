// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// A template for a datagram that is sent before a handshake (I1-I5).
///
/// See culvert_obfuscation for the tags. Text between tags is ignored, as in
/// amneziawg-go. The tags of AmneziaWG 2.0, which put the real message inside
/// the template, are an error: a peer could not read the result.
@interface CLVTemplate : NSObject

/// nil if the spec has no tags or a tag that is not valid.
+ (nullable instancetype)templateWithSpec:(NSString *)spec reason:(NSString *_Nullable *_Nonnull)reason;
- (instancetype)init NS_UNAVAILABLE;

/// The same for every datagram of this template.
@property (nonatomic, readonly) NSUInteger length;

/// A datagram with new random bytes and the current time.
- (NSData *)makeDatagram;

@end

NS_ASSUME_NONNULL_END
