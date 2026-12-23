// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Culvert/Culvert.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Pass a message to the handler from culvert_set_log_handler.
void CLVLog(int level, NSString *format, ...) NS_FORMAT_FUNCTION(2, 3);

NS_ASSUME_NONNULL_END
