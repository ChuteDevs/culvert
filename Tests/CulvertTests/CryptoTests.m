// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVBlake2s.h"
#import "CLVBytes.h"
#import "CLVClock.h"
#import "CLVCrypto.h"
#import "CLVHandshake.h"
#import "CLVReplayWindow.h"
#import "TestSupport.h"

@interface CryptoTests : XCTestCase
@end

@implementation CryptoTests

static void FillSequence(uint8_t *out, size_t length, uint32_t seed) {
    uint32_t a = 0xDEAD4BAD * seed, b = 1;
    for (size_t i = 0; i < length; i++) {
        uint32_t t = a + b;
        a = b;
        b = t;
        out[i] = (uint8_t)(t >> 24);
    }
}

/// The self-test from RFC 7693, appendix E: keyed and unkeyed hashes of many
/// lengths, hashed together.
- (void)testBlake2s {
    const size_t digestLengths[] = {16, 20, 28, 32};
    const size_t inputLengths[] = {0, 3, 64, 65, 255, 1024};
    uint8_t input[1024], digest[32], key[32];
    clv_blake2s_state state;
    clv_blake2s_init(&state, 32);
    for (int i = 0; i < 4; i++) {
        size_t digestLength = digestLengths[i];
        for (int j = 0; j < 6; j++) {
            size_t inputLength = inputLengths[j];
            FillSequence(input, inputLength, (uint32_t)inputLength);
            clv_blake2s(digest, digestLength, input, inputLength, NULL, 0);
            clv_blake2s_update(&state, digest, digestLength);
            FillSequence(key, digestLength, (uint32_t)digestLength);
            clv_blake2s(digest, digestLength, input, inputLength, key, digestLength);
            clv_blake2s_update(&state, digest, digestLength);
        }
    }
    clv_blake2s_final(&state, digest, 32);
    XCTAssertEqualObjects([NSData dataWithBytes:digest length:32],
                          TestHex(@"6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"));
}

/// Expected values computed with Python's hmac and hashlib.
- (void)testKeyDerivation {
    uint8_t key[32], out1[32], out2[32], out3[32];
    for (uint8_t i = 0; i < 32; i++) {
        key[i] = i;
    }
    CLVHMAC(out1, key, "culvert", 7);
    XCTAssertEqualObjects([NSData dataWithBytes:out1 length:32],
                          TestHex(@"887cf271910fdb8cfa25e1928c73cf9ad294f7d6c7f4086e9d686d818c861371"));

    CLVDeriveKeys(key, "culvert", 7, out1, out2, out3);
    NSData *first = TestHex(@"2d0ef2c25030e01b17555db16235342b6df74ba260115fbb3c25b88f16c046d9");
    XCTAssertEqualObjects([NSData dataWithBytes:out1 length:32], first);
    XCTAssertEqualObjects([NSData dataWithBytes:out2 length:32],
                          TestHex(@"a5df47335885e03a8d824bce38b0275f9077e778e9a063be2037de787db815f8"));
    XCTAssertEqualObjects([NSData dataWithBytes:out3 length:32],
                          TestHex(@"883a6b346e5628783cd2c3131e3c188cab2e6c034a1940cbf9f73dc110bedf16"));

    // In place, as the handshake uses it.
    CLVDeriveKeys(key, "culvert", 7, key, NULL, NULL);
    XCTAssertEqualObjects([NSData dataWithBytes:key length:32], first);
}

/// RFC 7748, section 6.1.
- (void)testKeyAgreement {
    NSData *privateA = TestHex(@"77076d0a7318a57d3c16c17251b26645" "df4c2f87ebc0992ab177fba51db92c2a");
    NSData *publicB = TestHex(@"de9edb7d7b7dc1b4d35b61c2ece43537" "3f8343c85b78674dadfc7e146f882b4f");
    uint8_t out[32];
    culvert_derive_public_key(privateA.bytes, out);
    XCTAssertEqualObjects([NSData dataWithBytes:out length:32],
                          TestHex(@"8520f0098930a754748b7ddcb43ef75a" "0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    XCTAssertTrue(CLVSharedSecret(out, privateA.bytes, publicB.bytes));
    XCTAssertEqualObjects([NSData dataWithBytes:out length:32],
                          TestHex(@"4a5d9d5ba4ce2de1728e3bf480350f25" "e07e21c947d19e3376f09b3c1e161742"));

    uint8_t zero[32] = {0};
    XCTAssertFalse(CLVSharedSecret(out, privateA.bytes, zero));
}

- (void)testGeneratedKeysAreClamped {
    uint8_t key[32];
    culvert_generate_private_key(key);
    XCTAssertEqual(key[0] & 7, 0);
    XCTAssertEqual(key[31] & 0xc0, 0x40);
}

- (void)testReplayWindow {
    CLVReplayWindow window = {0};
    CLVReplayWindow *w = &window;
    BOOL (^insert)(uint64_t) = ^BOOL(uint64_t counter) {
        if (!CLVReplayWindowAccepts(w, counter)) {
            return NO;
        }
        CLVReplayWindowInsert(w, counter);
        return YES;
    };
    const uint64_t size = 1024;

    for (NSNumber *counter in @[@0, @1, @63, @15]) {
        XCTAssertTrue(insert(counter.unsignedLongLongValue));
        XCTAssertFalse(insert(counter.unsignedLongLongValue));
    }
    for (uint64_t i = 64; i < size + 128; i++) {
        XCTAssertTrue(insert(i));
        XCTAssertFalse(insert(i));
    }
    XCTAssertTrue(insert(size * 3));
    for (uint64_t i = 0; i <= size * 2; i++) {
        XCTAssertFalse(insert(i), @"%llu", i);
    }
    for (uint64_t i = size * 3 - 1; i > size * 2; i--) {
        XCTAssertTrue(insert(i), @"%llu", i);
        XCTAssertFalse(insert(i), @"%llu", i);
    }
    for (NSNumber *offset in @[@70, @71, @72, @197, @63]) {
        XCTAssertTrue(insert(size * 3 + offset.unsignedLongLongValue));
    }
    for (NSNumber *offset in @[@70, @71, @72, @197, @63]) {
        XCTAssertFalse(insert(size * 3 + offset.unsignedLongLongValue));
    }
}

/// Compare the window with a simple model for random counters.
- (void)testReplayWindowAgainstModel {
    CLVReplayWindow window = {0};
    NSMutableSet<NSNumber *> *seen = [NSMutableSet set];
    uint64_t highest = 0;
    for (int i = 0; i < 50000; i++) {
        uint64_t ahead = arc4random_uniform(50) == 0 ? arc4random_uniform(3000) : arc4random_uniform(4);
        uint64_t back = arc4random_uniform(1100);
        uint64_t target = highest + ahead;
        uint64_t counter = target > back && arc4random_uniform(2) ? target - back : target;
        BOOL expected = ![seen containsObject:@(counter)] && (counter + 1024 > highest || seen.count == 0);
        XCTAssertEqual(CLVReplayWindowAccepts(&window, counter), expected, @"%llu with highest %llu", counter, highest);
        if (expected) {
            CLVReplayWindowInsert(&window, counter);
            [seen addObject:@(counter)];
            highest = MAX(highest, counter);
        }
    }
}

- (void)testTimestampsAlwaysIncrease {
    uint8_t timestamp[12] = {0}, last[12];
    for (int i = 0; i < 1000; i++) {
        memcpy(last, timestamp, 12);
        CLVNextTimestamp(timestamp, last);
        XCTAssertGreaterThan(memcmp(timestamp, last, 12), 0);
    }

    // The clock was set back. 999999999 nanoseconds carry over into the seconds.
    NSData *future = TestHex(@"50000000000000ff3b9ac9ff");
    CLVNextTimestamp(timestamp, future.bytes);
    XCTAssertEqualObjects([NSData dataWithBytes:timestamp length:12], TestHex(@"500000000000010000000000"));

    // In place, which is how the handshake calls it.
    memcpy(timestamp, future.bytes, 12);
    CLVNextTimestamp(timestamp, timestamp);
    XCTAssertEqualObjects([NSData dataWithBytes:timestamp length:12], TestHex(@"500000000000010000000000"));
}

- (void)testTimestampIsTheCurrentTime {
    uint8_t timestamp[12], none[12] = {0};
    CLVNextTimestamp(timestamp, none);
    uint64_t seconds = 0;
    uint32_t nanoseconds = 0;
    for (int i = 0; i < 8; i++) {
        seconds = seconds << 8 | timestamp[i];
    }
    for (int i = 8; i < 12; i++) {
        nanoseconds = nanoseconds << 8 | timestamp[i];
    }
    XCTAssertLessThan(nanoseconds, 1000000000);
    // 1970 in TAI64, with the 10 seconds between TAI and UTC at that time.
    int64_t age = (int64_t)time(NULL) - (int64_t)(seconds - 0x400000000000000aULL);
    XCTAssertGreaterThanOrEqual(age, 0);
    XCTAssertLessThanOrEqual(age, 1);
}

/// All other tests replace the clock.
- (void)testClockCountsSeconds {
    double start = CLVNow();
    usleep(50000);
    double elapsed = CLVNow() - start;
    XCTAssertGreaterThan(elapsed, 0.04);
    XCTAssertLessThan(elapsed, 5.0);
}

- (void)testNumbersAreLittleEndian {
    uint8_t bytes[14] = {0};
    CLVWriteUInt32(bytes + 1, 0x81828384);
    CLVWriteUInt64(bytes + 5, 0x8182838485868788);
    XCTAssertEqualObjects([NSData dataWithBytes:bytes length:14], TestHex(@"00848382818887868584838281" @"00"));
    XCTAssertEqual(CLVReadUInt32(bytes + 1), 0x81828384);
    XCTAssertEqual(CLVReadUInt64(bytes + 5), 0x8182838485868788);
}

@end
