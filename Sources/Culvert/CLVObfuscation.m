// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVObfuscation.h"
#import "CLVBytes.h"
#import "CLVCrypto.h"
#import "CLVTemplate.h"

NSErrorDomain const CLVObfuscationErrorDomain = @"Culvert.Obfuscation";

/// S1-S3 are in front of a handshake message. S4 is in front of every packet and
/// takes away from the MTU, so its limit is lower.
static const uint16_t kMaxHandshakePrefix = 64;
static const uint16_t kMaxTransportPrefix = 32;

typedef struct {
    uint32_t first;
    uint32_t last;
} HeaderRange;

static BOOL Fail(NSError **error, NSString *format, ...) NS_FORMAT_FUNCTION(2, 3);
static BOOL Fail(NSError **error, NSString *format, ...) {
    if (error) {
        va_list arguments;
        va_start(arguments, format);
        NSString *reason = [[NSString alloc] initWithFormat:format arguments:arguments];
        va_end(arguments);
        *error = [NSError errorWithDomain:CLVObfuscationErrorDomain
                                     code:1
                                 userInfo:@{NSLocalizedDescriptionKey: reason}];
    }
    return NO;
}

static NSString *Trimmed(const char *_Nullable text) {
    if (!text) {
        return @"";
    }
    // Text that is not UTF-8 becomes something that no parser accepts.
    NSString *string = [NSString stringWithUTF8String:text] ?: @"\uFFFD";
    return [string stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static BOOL ParseNumber(NSString *text, uint32_t *value) {
    text = [text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    if (text.length == 0 || text.length > 10) {
        return NO;
    }
    uint64_t number = 0;
    for (NSUInteger i = 0; i < text.length; i++) {
        unichar digit = [text characterAtIndex:i];
        if (digit < '0' || digit > '9') {
            return NO;
        }
        number = number * 10 + (digit - '0');
    }
    if (number > UINT32_MAX) {
        return NO;
    }
    *value = (uint32_t)number;
    return YES;
}

@implementation CLVObfuscation {
    uint16_t _junkCount;
    uint16_t _junkMinLength;
    uint16_t _junkMaxLength;
    uint16_t _prefixLengths[5];
    HeaderRange _headers[5];
    NSArray<CLVTemplate *> *_templates;
}

- (instancetype)initWithParameters:(const culvert_obfuscation *)parameters error:(NSError **)error {
    self = [super init];
    if (self) {
        CLVCryptoInit();
        if (![self readJunk:parameters error:error] ||
            ![self readPrefixes:parameters error:error] ||
            ![self readHeaders:parameters error:error] ||
            ![self readTemplates:parameters error:error]) {
            return nil;
        }
    }
    return self;
}

- (BOOL)readJunk:(const culvert_obfuscation *)parameters error:(NSError **)error {
    _junkCount = parameters->jc;
    _junkMinLength = parameters->jmin;
    _junkMaxLength = parameters->jmax;
    if (_junkCount == 0) {
        return YES;
    }
    if (_junkMinLength == 0) {
        return Fail(error, @"jmin and jmax must be set when jc is set");
    }
    if (_junkMaxLength < _junkMinLength) {
        return Fail(error, @"jmax must not be smaller than jmin");
    }
    return YES;
}

- (BOOL)readPrefixes:(const culvert_obfuscation *)parameters error:(NSError **)error {
    const uint16_t lengths[5] = {0, parameters->s1, parameters->s2, parameters->s3, parameters->s4};
    for (int type = CLVMessageInitiation; type <= CLVMessageTransport; type++) {
        uint16_t limit = (type == CLVMessageTransport) ? kMaxTransportPrefix : kMaxHandshakePrefix;
        if (lengths[type] > limit) {
            return Fail(error, @"s%d must not be greater than %u", type, limit);
        }
        _prefixLengths[type] = lengths[type];
    }
    // Otherwise both messages have the same length, which is easy to spot.
    if (parameters->s1 + CLV_INITIATION_SIZE == parameters->s2 + CLV_RESPONSE_SIZE) {
        return Fail(error, @"s1 + %d must not be equal to s2 + %d", CLV_INITIATION_SIZE, CLV_RESPONSE_SIZE);
    }
    return YES;
}

- (BOOL)readHeaders:(const culvert_obfuscation *)parameters error:(NSError **)error {
    const char *headers[5] = {NULL, parameters->h1, parameters->h2, parameters->h3, parameters->h4};
    for (int type = CLVMessageInitiation; type <= CLVMessageTransport; type++) {
        HeaderRange *range = &_headers[type];
        NSString *text = Trimmed(headers[type]);
        if (text.length == 0) {
            *range = (HeaderRange){(uint32_t)type, (uint32_t)type};
            continue;
        }
        NSArray<NSString *> *bounds = [text componentsSeparatedByString:@"-"];
        if (bounds.count > 2 || !ParseNumber(bounds.firstObject, &range->first) ||
            !ParseNumber(bounds.lastObject, &range->last)) {
            return Fail(error, @"h%d must be a 32-bit number or a range such as 100-200", type);
        }
        if (range->last < range->first) {
            return Fail(error, @"the range of h%d ends before it starts", type);
        }
        // 1-4 are the message types of WireGuard itself.
        if (range->first <= CLVMessageTransport) {
            return Fail(error, @"h%d must be greater than 4", type);
        }
    }
    for (int i = CLVMessageInitiation; i <= CLVMessageTransport; i++) {
        for (int j = i + 1; j <= CLVMessageTransport; j++) {
            if (_headers[i].first <= _headers[j].last && _headers[j].first <= _headers[i].last) {
                return Fail(error, @"h%d and h%d overlap", i, j);
            }
        }
    }
    return YES;
}

- (BOOL)readTemplates:(const culvert_obfuscation *)parameters error:(NSError **)error {
    const char *specs[5] = {parameters->i1, parameters->i2, parameters->i3, parameters->i4, parameters->i5};
    NSMutableArray<CLVTemplate *> *templates = [NSMutableArray array];
    for (int i = 0; i < 5; i++) {
        NSString *spec = Trimmed(specs[i]);
        if (spec.length == 0) {
            continue;
        }
        NSString *reason = nil;
        CLVTemplate *template = [CLVTemplate templateWithSpec:spec reason:&reason];
        if (!template) {
            return Fail(error, @"i%d: %@", i + 1, reason);
        }
        [templates addObject:template];
    }
    _templates = templates;
    return YES;
}

- (BOOL)isEnabled {
    if (_junkCount > 0 || _templates.count > 0) {
        return YES;
    }
    for (int type = CLVMessageInitiation; type <= CLVMessageTransport; type++) {
        if (_prefixLengths[type] > 0 || _headers[type].first != (uint32_t)type) {
            return YES;
        }
    }
    return NO;
}

- (size_t)prefixLengthForType:(CLVMessageType)type {
    return _prefixLengths[type];
}

- (uint32_t)headerForType:(CLVMessageType)type {
    HeaderRange range = _headers[type];
    // Cannot overflow: a range starts at 5 or higher.
    return range.first + CLVRandomUniform(range.last - range.first + 1);
}

- (CLVMessageType)typeOfDatagram:(const uint8_t *)datagram
                          length:(size_t)length
                    prefixLength:(size_t *)prefixLength {
    static const size_t sizes[5] = {
        [CLVMessageInitiation] = CLV_INITIATION_SIZE,
        [CLVMessageResponse] = CLV_RESPONSE_SIZE,
        [CLVMessageCookieReply] = CLV_COOKIE_REPLY_SIZE,
        [CLVMessageTransport] = CLV_TRANSPORT_OVERHEAD,
    };
    // Several types can match the length. The header decides, and it is tried in
    // the same order as in amneziawg-go.
    for (int type = CLVMessageInitiation; type <= CLVMessageTransport; type++) {
        size_t prefix = _prefixLengths[type];
        size_t size = prefix + sizes[type];
        if (type == CLVMessageTransport ? length < size : length != size) {
            continue;
        }
        uint32_t header = CLVReadUInt32(datagram + prefix);
        if (header >= _headers[type].first && header <= _headers[type].last) {
            *prefixLength = prefix;
            return (CLVMessageType)type;
        }
    }
    return CLVMessageNone;
}

- (NSArray<NSData *> *)makePreludes {
    NSMutableArray<NSData *> *preludes = [NSMutableArray array];
    for (CLVTemplate *template in _templates) {
        [preludes addObject:[template makeDatagram]];
    }
    for (NSUInteger i = 0; i < _junkCount; i++) {
        size_t length = _junkMinLength + CLVRandomUniform((uint32_t)(_junkMaxLength - _junkMinLength) + 1);
        NSMutableData *junk = [NSMutableData dataWithLength:length];
        CLVRandomBytes(junk.mutableBytes, length);
        [preludes addObject:junk];
    }
    return preludes;
}

@end

uint32_t CLVHeaderForType(CLVObfuscation *obfuscation, CLVMessageType type) {
    return obfuscation ? [obfuscation headerForType:type] : (uint32_t)type;
}
