// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

// Numbers from the WireGuard protocol: https://www.wireguard.com/papers/wireguard.pdf

#import <stdint.h>

#define CLV_KEY_SIZE 32
#define CLV_TAG_SIZE 16
#define CLV_MAC_SIZE 16
#define CLV_TIMESTAMP_SIZE 12

typedef enum {
    CLVMessageNone = 0,
    CLVMessageInitiation = 1,
    CLVMessageResponse = 2,
    CLVMessageCookieReply = 3,
    CLVMessageTransport = 4,
} CLVMessageType;

#define CLV_INITIATION_SIZE 148
#define CLV_RESPONSE_SIZE 92
#define CLV_COOKIE_REPLY_SIZE 64
#define CLV_TRANSPORT_HEADER_SIZE 16
#define CLV_TRANSPORT_OVERHEAD (CLV_TRANSPORT_HEADER_SIZE + CLV_TAG_SIZE)

/// Longest IP packet.
#define CLV_MAX_PACKET_SIZE 65535
/// Longest payload of a UDP datagram.
#define CLV_MAX_DATAGRAM_SIZE 65507

/// Sessions that can receive at the same time.
#define CLV_SESSION_COUNT 8
/// Packets that wait for a session.
#define CLV_QUEUE_LIMIT 256

// Seconds.
#define CLV_REKEY_AFTER_TIME 120.0
#define CLV_REJECT_AFTER_TIME 180.0
#define CLV_REKEY_ATTEMPT_TIME 90.0
#define CLV_REKEY_TIMEOUT 5.0
#define CLV_KEEPALIVE_TIMEOUT 10.0
#define CLV_COOKIE_LIFETIME 120.0

#define CLV_REJECT_AFTER_MESSAGES (UINT64_MAX - ((uint64_t)1 << 13))
