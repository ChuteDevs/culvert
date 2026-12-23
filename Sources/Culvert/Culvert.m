// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#import "CLVCrypto.h"
#import "CLVLog.h"
#import "CLVObfuscation.h"
#import "CLVTunnel.h"
#import <Culvert/Culvert.h>

// A handle is a retained CLVTunnel.

static CLVTunnel *Tunnel(culvert_tunnel *handle) {
    return (__bridge CLVTunnel *)(void *)handle;
}

culvert_tunnel *culvert_new(const uint8_t private_key[32],
                            const uint8_t peer_public_key[32],
                            const uint8_t *preshared_key,
                            uint16_t persistent_keepalive,
                            uint32_t index,
                            const culvert_obfuscation *obfuscation) {
    if (!private_key || !peer_public_key) {
        return NULL;
    }
    @autoreleasepool {
        CLVObfuscation *parameters = nil;
        if (obfuscation) {
            NSError *error = nil;
            parameters = [[CLVObfuscation alloc] initWithParameters:obfuscation error:&error];
            // Going on without obfuscation would look like it works while the
            // traffic is plain WireGuard.
            if (!parameters) {
                CLVLog(CULVERT_LOG_ERROR, @"obfuscation parameters rejected: %@", error.localizedDescription);
                return NULL;
            }
        }
        CLVTunnel *tunnel = [[CLVTunnel alloc] initWithPrivateKey:private_key
                                                    peerPublicKey:peer_public_key
                                                     presharedKey:preshared_key
                                              persistentKeepalive:persistent_keepalive
                                                            index:index & 0xffffff
                                                      obfuscation:parameters];
        if (!tunnel) {
            CLVLog(CULVERT_LOG_ERROR, @"the peer's public key is not valid");
            return NULL;
        }
        return (culvert_tunnel *)(void *)CFBridgingRetain(tunnel);
    }
}

void culvert_free(culvert_tunnel *tunnel) {
    if (tunnel) {
        @autoreleasepool {
            CFBridgingRelease(tunnel);
        }
    }
}

size_t culvert_buffer_size(culvert_tunnel *tunnel, size_t max_packet_len) {
    @autoreleasepool {
        return tunnel ? [Tunnel(tunnel) bufferSizeForPacketLength:max_packet_len] : 0;
    }
}

/// Lets `out_type` be NULL, and sets it on every path.
#define PREPARE_TYPE(out_type)                  \
    int ignoredType;                            \
    int *type = out_type ? out_type : &ignoredType; \
    *type = CULVERT_PACKET_NONE

int culvert_write(culvert_tunnel *tunnel,
                  const uint8_t *packet, size_t packet_len,
                  uint8_t *dst, size_t dst_len, int *out_type) {
    PREPARE_TYPE(out_type);
    if (!tunnel || !dst || (!packet && packet_len > 0)) {
        return CULVERT_ERR_ARGUMENT;
    }
    @autoreleasepool {
        return [Tunnel(tunnel) writePacket:packet length:packet_len into:dst capacity:dst_len type:type];
    }
}

int culvert_read(culvert_tunnel *tunnel,
                 const void *source, size_t source_len,
                 const uint8_t *datagram, size_t datagram_len,
                 uint8_t *dst, size_t dst_len, int *out_type,
                 bool *out_authenticated) {
    PREPARE_TYPE(out_type);
    if (out_authenticated) {
        *out_authenticated = false;
    }
    if (!tunnel || !datagram || !dst) {
        return CULVERT_ERR_ARGUMENT;
    }
    @autoreleasepool {
        NSData *sourceData = (source && source_len > 0) ? [NSData dataWithBytes:source length:source_len] : nil;
        BOOL isAuthentic = NO;
        int code = [Tunnel(tunnel) readDatagram:datagram
                                         length:datagram_len
                                         source:sourceData
                                           into:dst
                                       capacity:dst_len
                                           type:type
                                    isAuthentic:&isAuthentic];
        if (out_authenticated) {
            *out_authenticated = isAuthentic;
        }
        return code;
    }
}

int culvert_drain(culvert_tunnel *tunnel, uint8_t *dst, size_t dst_len, int *out_type) {
    PREPARE_TYPE(out_type);
    if (!tunnel || !dst) {
        return CULVERT_ERR_ARGUMENT;
    }
    @autoreleasepool {
        return [Tunnel(tunnel) drainInto:dst capacity:dst_len type:type];
    }
}

int culvert_tick(culvert_tunnel *tunnel, uint8_t *dst, size_t dst_len, int *out_type) {
    PREPARE_TYPE(out_type);
    if (!tunnel || !dst) {
        return CULVERT_ERR_ARGUMENT;
    }
    @autoreleasepool {
        return [Tunnel(tunnel) tickInto:dst capacity:dst_len type:type];
    }
}

int culvert_force_handshake(culvert_tunnel *tunnel, uint8_t *dst, size_t dst_len, int *out_type) {
    PREPARE_TYPE(out_type);
    if (!tunnel || !dst) {
        return CULVERT_ERR_ARGUMENT;
    }
    @autoreleasepool {
        return [Tunnel(tunnel) forceHandshakeInto:dst capacity:dst_len type:type];
    }
}

int culvert_take_prelude(culvert_tunnel *tunnel, uint8_t *dst, size_t dst_len) {
    if (!tunnel || !dst) {
        return CULVERT_ERR_ARGUMENT;
    }
    @autoreleasepool {
        NSData *prelude = Tunnel(tunnel).nextPrelude;
        if (!prelude) {
            return CULVERT_OK;
        }
        if (prelude.length > dst_len) {
            return CULVERT_ERR_BUFFER;
        }
        memcpy(dst, prelude.bytes, prelude.length);
        [Tunnel(tunnel) removeNextPrelude];
        return (int)prelude.length;
    }
}

size_t culvert_prelude_length(culvert_tunnel *tunnel) {
    @autoreleasepool {
        return tunnel ? Tunnel(tunnel).nextPrelude.length : 0;
    }
}

void culvert_get_stats(culvert_tunnel *tunnel, culvert_stats *stats) {
    if (!tunnel || !stats) {
        return;
    }
    @autoreleasepool {
        CLVTunnel *object = Tunnel(tunnel);
        *stats = (culvert_stats){
            .tx_bytes = object.sentBytes,
            .rx_bytes = object.receivedBytes,
            .handshake_attempts = object.handshakeAttempts,
            .time_since_last_handshake = object.timeSinceLastHandshake,
            .last_handshake_rtt = object.lastRoundTripTime,
            .estimated_loss = object.estimatedLoss,
        };
    }
}

void culvert_set_persistent_keepalive(culvert_tunnel *tunnel, uint16_t seconds) {
    if (tunnel) {
        @autoreleasepool {
            Tunnel(tunnel).persistentKeepalive = seconds;
        }
    }
}

int culvert_set_private_key(culvert_tunnel *tunnel, const uint8_t private_key[32], const uint8_t *preshared_key) {
    if (!tunnel || !private_key) {
        return CULVERT_ERR_ARGUMENT;
    }
    @autoreleasepool {
        BOOL isValid = [Tunnel(tunnel) setPrivateKey:private_key presharedKey:preshared_key];
        return isValid ? CULVERT_OK : CULVERT_ERR_ARGUMENT;
    }
}
