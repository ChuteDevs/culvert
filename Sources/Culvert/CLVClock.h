// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Seconds since an arbitrary point. Keeps running while the device sleeps.
double CLVNow(void);

/// Replace CLVNow in tests. NULL restores the real clock.
void CLVSetClockForTesting(double (*_Nullable clock)(void));

NS_ASSUME_NONNULL_END
