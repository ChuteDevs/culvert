// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVTemplate.h"
#import "CLVCrypto.h"

/// The most that fits into one UDP datagram.
static const NSUInteger kMaxLength = 65507;

/// Appends the bytes of one tag.
typedef void (^Element)(NSMutableData *datagram);

static void AppendRandomCharacters(NSMutableData *datagram, NSUInteger count, const char *alphabet) {
    uint32_t size = (uint32_t)strlen(alphabet);
    for (NSUInteger i = 0; i < count; i++) {
        [datagram appendBytes:&alphabet[CLVRandomUniform(size)] length:1];
    }
}

static NSData *_Nullable ParseHex(NSString *text) {
    if ([text.lowercaseString hasPrefix:@"0x"]) {
        text = [text substringFromIndex:2];
    }
    if (text.length == 0 || text.length % 2 != 0) {
        return nil;
    }
    NSMutableData *data = [NSMutableData dataWithCapacity:text.length / 2];
    uint8_t byte = 0;
    for (NSUInteger i = 0; i < text.length; i++) {
        unichar c = [text characterAtIndex:i];
        uint8_t digit;
        if (c >= '0' && c <= '9') {
            digit = (uint8_t)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = (uint8_t)(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = (uint8_t)(c - 'A' + 10);
        } else {
            return nil;
        }
        byte = (uint8_t)(byte << 4 | digit);
        if (i % 2 == 1) {
            [data appendBytes:&byte length:1];
        }
    }
    return data;
}

@implementation CLVTemplate {
    NSArray<Element> *_elements;
}

+ (instancetype)templateWithSpec:(NSString *)spec reason:(NSString **)reason {
    NSMutableArray<Element> *elements = [NSMutableArray array];
    NSUInteger total = 0;
    NSScanner *scanner = [NSScanner scannerWithString:spec];
    scanner.charactersToBeSkipped = nil;

    while (true) {
        [scanner scanUpToString:@"<" intoString:NULL];
        if (scanner.isAtEnd) {
            break;
        }
        NSString *body = nil;
        [scanner scanString:@"<" intoString:NULL];
        [scanner scanUpToString:@">" intoString:&body];
        if (![scanner scanString:@">" intoString:NULL]) {
            *reason = @"a tag is not closed";
            return nil;
        }
        NSUInteger length = 0;
        Element element = [self elementWithBody:body ?: @"" length:&length reason:reason];
        if (!element) {
            return nil;
        }
        total += length;
        if (total > kMaxLength) {
            *reason = @"the datagram would be too long";
            return nil;
        }
        [elements addObject:element];
    }

    if (elements.count == 0) {
        *reason = @"there are no tags";
        return nil;
    }
    return [[self alloc] initWithElements:elements length:total];
}

+ (nullable Element)elementWithBody:(NSString *)body length:(NSUInteger *)length reason:(NSString **)reason {
    NSMutableArray<NSString *> *words = [NSMutableArray array];
    NSCharacterSet *spaces = NSCharacterSet.whitespaceAndNewlineCharacterSet;
    for (NSString *word in [body componentsSeparatedByCharactersInSet:spaces]) {
        if (word.length > 0) {
            [words addObject:word];
        }
    }
    NSString *tag = words.firstObject.lowercaseString ?: @"";
    NSString *argument = words.count > 1 ? words[1] : @"";

    if ([tag isEqualToString:@"b"]) {
        NSData *bytes = ParseHex(argument);
        if (!bytes) {
            *reason = @"<b> needs an even number of hex digits";
            return nil;
        }
        *length = bytes.length;
        return ^(NSMutableData *datagram) {
            [datagram appendData:bytes];
        };
    }

    if ([tag isEqualToString:@"t"]) {
        *length = 4;
        return ^(NSMutableData *datagram) {
            uint32_t now = CFSwapInt32HostToBig((uint32_t)time(NULL));
            [datagram appendBytes:&now length:4];
        };
    }

    if ([@[@"r", @"rd", @"rc"] containsObject:tag]) {
        NSUInteger count = 0;
        for (NSUInteger i = 0; i < argument.length && count <= kMaxLength; i++) {
            unichar digit = [argument characterAtIndex:i];
            if (digit < '0' || digit > '9') {
                count = 0;
                break;
            }
            count = count * 10 + (digit - '0');
        }
        if (count == 0 || count > kMaxLength) {
            *reason = [NSString stringWithFormat:@"<%@> needs a length from 1 to %lu", tag, (unsigned long)kMaxLength];
            return nil;
        }
        *length = count;
        if ([tag isEqualToString:@"rd"]) {
            return ^(NSMutableData *datagram) {
                AppendRandomCharacters(datagram, count, "0123456789");
            };
        }
        if ([tag isEqualToString:@"rc"]) {
            return ^(NSMutableData *datagram) {
                AppendRandomCharacters(datagram, count, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
            };
        }
        return ^(NSMutableData *datagram) {
            NSUInteger offset = datagram.length;
            [datagram increaseLengthBy:count];
            CLVRandomBytes((uint8_t *)datagram.mutableBytes + offset, count);
        };
    }

    if ([@[@"d", @"ds", @"dz"] containsObject:tag]) {
        *reason = [NSString stringWithFormat:@"<%@> is from AmneziaWG 2.0, which is not supported", tag];
    } else {
        *reason = [NSString stringWithFormat:@"<%@> is not a known tag", tag];
    }
    return nil;
}

- (instancetype)initWithElements:(NSArray<Element> *)elements length:(NSUInteger)length {
    self = [super init];
    if (self) {
        CLVCryptoInit();
        _elements = [elements copy];
        _length = length;
    }
    return self;
}

- (NSData *)makeDatagram {
    NSMutableData *datagram = [NSMutableData dataWithCapacity:_length];
    for (Element element in _elements) {
        element(datagram);
    }
    return datagram;
}

@end
