// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVReplayWindow.h"

#define WORD_COUNT 16
#define WINDOW_SIZE (WORD_COUNT * 64)

// The bitmap is a ring: counter n is at bit n % 1024. Moving forward only has
// to clear the words that come into use again.

BOOL CLVReplayWindowAccepts(const CLVReplayWindow *window, uint64_t counter) {
    if (counter >= window->next) {
        return YES;
    }
    if (window->next - counter > WINDOW_SIZE) {
        return NO;
    }
    uint64_t bit = counter % WINDOW_SIZE;
    return (window->seen[bit / 64] >> (bit % 64) & 1) == 0;
}

void CLVReplayWindowInsert(CLVReplayWindow *window, uint64_t counter) {
    if (counter >= window->next) {
        if (counter - window->next >= WINDOW_SIZE) {
            memset(window->seen, 0, sizeof(window->seen));
        } else {
            for (uint64_t skipped = window->next; skipped < counter; skipped++) {
                uint64_t bit = skipped % WINDOW_SIZE;
                window->seen[bit / 64] &= ~((uint64_t)1 << (bit % 64));
            }
        }
        window->next = counter + 1;
    }
    uint64_t bit = counter % WINDOW_SIZE;
    window->seen[bit / 64] |= (uint64_t)1 << (bit % 64);
    window->received++;
}
