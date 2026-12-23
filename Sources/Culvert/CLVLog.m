// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVLog.h"

static culvert_log_handler logHandler;
static void *logContext;

void culvert_set_log_handler(culvert_log_handler handler, void *context) {
    logHandler = handler;
    logContext = context;
}

void CLVLog(int level, NSString *format, ...) {
    if (!logHandler) {
        return;
    }
    va_list arguments;
    va_start(arguments, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);
    logHandler(level, message.UTF8String, logContext);
}
