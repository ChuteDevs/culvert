// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <Foundation/Foundation.h>

/// Remembers which of the last 1024 message counters have arrived.
typedef struct {
    uint64_t seen[16];
    /// One more than the highest counter that has arrived.
    uint64_t next;
    uint64_t received;
} CLVReplayWindow;

/// Whether `counter` is new and not too old.
BOOL CLVReplayWindowAccepts(const CLVReplayWindow *window, uint64_t counter);

/// Mark `counter` as received. Only call this for an authentic message that
/// CLVReplayWindowAccepts has accepted.
void CLVReplayWindowInsert(CLVReplayWindow *window, uint64_t counter);
