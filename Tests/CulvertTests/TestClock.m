// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVClock.h"
#import "TestSupport.h"

static double testNow;

static double TestNow(void) {
    return testNow;
}

void TestClockSet(double now) {
    testNow = now;
    CLVSetClockForTesting(TestNow);
}

void TestClockAdvance(double seconds) {
    testNow += seconds;
}

void TestClockReset(void) {
    CLVSetClockForTesting(NULL);
}
