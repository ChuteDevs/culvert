// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#ifndef CULVERT_H
#define CULVERT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// One WireGuard peer: the handshake, its sessions and its timers.
///
/// Culvert does no I/O. You hand it IP packets and UDP datagrams, and it hands
/// back datagrams to send and IP packets to deliver.
///
/// A tunnel is not thread-safe. Serialize all calls that use the same handle.
typedef struct culvert_tunnel culvert_tunnel;

/// Return values of the functions that produce a packet. A positive value is
/// the number of bytes written to `dst`.
enum {
    /// Nothing to send or deliver.
    CULVERT_OK = 0,
    /// A required pointer was NULL.
    CULVERT_ERR_ARGUMENT = -1,
    /// `dst` is too small. Nothing was consumed, so you can retry the call.
    CULVERT_ERR_BUFFER = -2,
    /// The datagram was dropped: malformed, replayed, not authentic or not for
    /// one of the current sessions. Normal on an open UDP port.
    CULVERT_ERR_PACKET = -3,
    /// A handshake message was rejected, or one could not be created.
    CULVERT_ERR_HANDSHAKE = -4,
    /// The peer has not answered for too long. Queued packets are gone, and the
    /// next culvert_write starts over. Sessions that are not too old yet still
    /// accept what the peer sends.
    CULVERT_ERR_EXPIRED = -5,
    /// Dropped because there were too many handshake messages: from this source,
    /// or in total if `source` is NULL.
    CULVERT_ERR_RATE_LIMITED = -6,
};

/// What was written to `dst`, reported through `out_type`.
enum {
    CULVERT_PACKET_NONE = 0,
    /// Send it to the peer over UDP.
    CULVERT_PACKET_NETWORK = 1,
    /// Only from culvert_read: send it to the sender of this datagram. That may
    /// be anyone, so do not take the sender's address for the peer's.
    CULVERT_PACKET_COOKIE = 2,
    /// An IPv4 packet from the peer.
    CULVERT_PACKET_IPV4 = 4,
    /// An IPv6 packet from the peer.
    CULVERT_PACKET_IPV6 = 6,
};

/// AmneziaWG 1.0 and 1.5 parameters. A number that is 0 and a text that is NULL
/// or empty keep the WireGuard default. Both peers must agree on `s1`-`s4` and `h1`-`h4`.
typedef struct {
    /// Number of random datagrams to send before a handshake, and their size.
    uint16_t jc, jmin, jmax;
    /// Random bytes in front of an initiation, response, cookie reply and
    /// transport message. `s4` makes every datagram longer, so subtract it from
    /// the MTU. `s1` + 56 must not be equal to `s2`: both messages would have the
    /// same length.
    uint16_t s1, s2, s3, s4;
    /// Message types that replace 1, 2, 3 and 4: "N" or "start-end", decimal.
    /// They must not overlap.
    const char *h1, *h2, *h3, *h4;
    /// Templates of the datagrams to send before a handshake. Tags: <b 0xHEX>
    /// bytes, <r N> random bytes, <rd N> random digits, <rc N> random letters,
    /// <t> 32-bit Unix time.
    const char *i1, *i2, *i3, *i4, *i5;
} culvert_obfuscation;

typedef struct {
    /// Payload bytes, without WireGuard overhead.
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    /// Handshake initiations sent.
    uint64_t handshake_attempts;
    /// Seconds, or -1 if there was no handshake yet.
    double time_since_last_handshake;
    /// Seconds, or -1 if unknown.
    double last_handshake_rtt;
    /// Estimated share of the peer's packets that did not arrive, 0 to 1.
    float estimated_loss;
} culvert_stats;

/// Create a tunnel to one peer.
///
/// @param private_key          Our private key, 32 raw bytes.
/// @param peer_public_key      The peer's public key, 32 raw bytes.
/// @param preshared_key        32 raw bytes, or NULL.
/// @param persistent_keepalive Interval in seconds, or 0 for none.
/// @param index                A number that tells this tunnel apart from others
///                             on the same socket. The lower 24 bits are used.
///                             See culvert_read.
/// @param obfuscation          AmneziaWG parameters, or NULL for WireGuard.
/// @return NULL if a key or an obfuscation parameter is not valid. The log
///         handler receives the reason.
culvert_tunnel *culvert_new(const uint8_t private_key[32],
                            const uint8_t peer_public_key[32],
                            const uint8_t *preshared_key,
                            uint16_t persistent_keepalive,
                            uint32_t index,
                            const culvert_obfuscation *obfuscation);

void culvert_free(culvert_tunnel *tunnel);

/// A size of `dst` that is enough for every function below, if no IP packet is
/// longer than `max_packet_len`. It is also enough to receive datagrams from the
/// peer. It does not change during the life of a tunnel.
///
/// This does not cover culvert_take_prelude, which has its own function.
size_t culvert_buffer_size(culvert_tunnel *tunnel, size_t max_packet_len);

/// Encrypt an IP packet for the peer.
///
/// Without a session the packet is queued (up to 256 packets) and `dst` may
/// receive a handshake initiation instead. `dst` must not overlap `packet`.
int culvert_write(culvert_tunnel *tunnel,
                  const uint8_t *packet, size_t packet_len,
                  uint8_t *dst, size_t dst_len, int *out_type);

/// Process a UDP datagram from the peer.
///
/// Call culvert_drain until it returns 0 afterwards: the datagram may have
/// completed a handshake that queued packets were waiting for.
///
/// Culvert does not know the peer's allowed IPs. Check the source address of
/// every delivered packet before you use it.
///
/// If several tunnels share a socket, the message says which one it is for. After
/// the random prefix, if there is one, a response has a little-endian 32-bit
/// number at offset 8, and a cookie reply or transport message at offset 4. The
/// upper 24 bits are the tunnel's `index`. An initiation has no such number: try
/// each tunnel until one does not return an error. That also works for all other
/// datagrams, and it is the only way if ranges in `h1` to `h4` make the message
/// types hard to tell apart.
///
/// @param source     The sender's IP address, as bytes. Leave out the port: one
///                   sender can use many, and each would have its own limit. Under
///                   load, Culvert uses this to tell senders apart and to answer
///                   with a cookie. NULL if you do not know it. Then 100 forged
///                   messages per second, which take nothing but our public key,
///                   keep every handshake from completing.
/// @param dst        Must not overlap `datagram`.
/// @param out_authenticated
///                   Whether the datagram is new and really from the peer. Only
///                   then may its sender's address replace the peer's. This does
///                   not follow from the return value. May be NULL.
int culvert_read(culvert_tunnel *tunnel,
                 const void *source, size_t source_len,
                 const uint8_t *datagram, size_t datagram_len,
                 uint8_t *dst, size_t dst_len, int *out_type,
                 bool *out_authenticated);

/// Encrypt the next queued packet, if there is a session for it.
int culvert_drain(culvert_tunnel *tunnel,
                  uint8_t *dst, size_t dst_len, int *out_type);

/// Run the timers: handshake retries, rekeying, keepalives and expiry.
/// Call it a few times per second, for example every 250 ms.
int culvert_tick(culvert_tunnel *tunnel,
                 uint8_t *dst, size_t dst_len, int *out_type);

/// Create a handshake initiation now, for example after a network change. The
/// peer has 90 seconds to answer from here on.
int culvert_force_handshake(culvert_tunnel *tunnel,
                            uint8_t *dst, size_t dst_len, int *out_type);

/// Take the next datagram that has to be sent before a handshake initiation.
///
/// Only AmneziaWG with `jc` or `i1`-`i5` produces these. Whenever a function
/// returns CULVERT_PACKET_NETWORK, send everything this returns first, and then
/// the packet itself.
///
/// @return Bytes written, 0 if there are none, or CULVERT_ERR_BUFFER. See
///         culvert_prelude_length.
int culvert_take_prelude(culvert_tunnel *tunnel, uint8_t *dst, size_t dst_len);

/// Length of the datagram that culvert_take_prelude returns next, or 0.
size_t culvert_prelude_length(culvert_tunnel *tunnel);

void culvert_get_stats(culvert_tunnel *tunnel, culvert_stats *stats);

void culvert_set_persistent_keepalive(culvert_tunnel *tunnel, uint16_t seconds);

/// Replace our private key and the preshared key. Ends all sessions and drops
/// queued packets. NULL for `preshared_key` means that there is none from now on.
///
/// @return CULVERT_OK, or CULVERT_ERR_ARGUMENT if the key cannot be used with
///         this peer. The tunnel is unchanged in that case.
int culvert_set_private_key(culvert_tunnel *tunnel,
                            const uint8_t private_key[32],
                            const uint8_t *preshared_key);

void culvert_generate_private_key(uint8_t private_key[32]);
void culvert_derive_public_key(const uint8_t private_key[32], uint8_t public_key[32]);

enum {
    CULVERT_LOG_ERROR = 0,
    CULVERT_LOG_INFO = 1,
    CULVERT_LOG_DEBUG = 2,
};

typedef void (*culvert_log_handler)(int level, const char *message, void *context);

/// Receive log messages from all tunnels. Culvert logs nowhere by default.
/// Set this before you create the first tunnel. Messages never contain keys.
void culvert_set_log_handler(culvert_log_handler handler, void *context);

#ifdef __cplusplus
}
#endif

#endif // CULVERT_H
