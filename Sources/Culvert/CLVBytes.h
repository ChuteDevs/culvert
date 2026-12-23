// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import <stdint.h>
#import <string.h>

static inline uint32_t CLVReadUInt32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline uint64_t CLVReadUInt64(const uint8_t *p) {
    return (uint64_t)CLVReadUInt32(p) | (uint64_t)CLVReadUInt32(p + 4) << 32;
}

static inline void CLVWriteUInt32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static inline void CLVWriteUInt64(uint8_t *p, uint64_t value) {
    CLVWriteUInt32(p, (uint32_t)value);
    CLVWriteUInt32(p + 4, (uint32_t)(value >> 32));
}
