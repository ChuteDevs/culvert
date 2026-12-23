// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVClock.h"
#import <time.h>

static double (*testClock)(void);

double CLVNow(void) {
    if (testClock) {
        return testClock();
    }
    // On Apple platforms CLOCK_MONOTONIC_RAW includes the time spent asleep.
    return (double)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1e9;
}

void CLVSetClockForTesting(double (*clock)(void)) {
    testClock = clock;
}
