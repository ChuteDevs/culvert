// Copyright (c) 2026 ChuteDevs. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

// Culvert on one side, Cloudflare's boringtun on the other. See run.sh.

#include <Culvert/Culvert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wireguard_ffi.h"

enum { BUFFER_SIZE = 66000 };

static culvert_tunnel *ours;
static struct wireguard_tunnel *theirs;
static uint8_t datagram[BUFFER_SIZE], answer[BUFFER_SIZE], packet[BUFFER_SIZE];

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            fprintf(stderr, "main.c:%d: failed: %s\n", __LINE__, #condition);     \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

static void make_pair(bool with_preshared_key) {
    struct x25519_key our_key, their_key = x25519_secret_key(), preshared_key = x25519_secret_key();
    culvert_generate_private_key(our_key.key);
    uint8_t our_public_key[32];
    culvert_derive_public_key(our_key.key, our_public_key);
    struct x25519_key their_public_key = x25519_public_key(their_key);
    // Both libraries must derive the same public key.
    struct x25519_key same = x25519_public_key(our_key);
    CHECK(memcmp(same.key, our_public_key, 32) == 0);

    ours = culvert_new(our_key.key, their_public_key.key, with_preshared_key ? preshared_key.key : NULL, 0, 1, NULL);
    const char *private_text = x25519_key_to_base64(their_key);
    const char *public_text = x25519_key_to_base64(same);
    const char *preshared_text = x25519_key_to_base64(preshared_key);
    theirs = new_tunnel(private_text, public_text, with_preshared_key ? preshared_text : NULL, 0, 2);
    CHECK(ours && theirs);
    x25519_key_to_str_free(private_text);
    x25519_key_to_str_free(public_text);
    x25519_key_to_str_free(preshared_text);
}

static void free_pair(void) {
    culvert_free(ours);
    tunnel_free(theirs);
}

static size_t make_packet(uint32_t tag, size_t length) {
    memset(packet, (int)tag, length);
    packet[0] = 0x45;
    packet[2] = (uint8_t)(length >> 8);
    packet[3] = (uint8_t)length;
    memcpy(packet + 20, &tag, 4);
    return length;
}

static void send_ours(uint32_t tag, size_t length) {
    make_packet(tag, length);
    int type;
    int sent = culvert_write(ours, packet, length, datagram, BUFFER_SIZE, &type);
    CHECK(sent == (int)length + 32 && type == CULVERT_PACKET_NETWORK);
    struct wireguard_result result = wireguard_read(theirs, datagram, (uint32_t)sent, answer, BUFFER_SIZE);
    CHECK(result.op == WRITE_TO_TUNNEL_IPV4 && result.size == length);
    CHECK(memcmp(answer, packet, length) == 0);
}

static void send_theirs(uint32_t tag, size_t length) {
    make_packet(tag, length);
    struct wireguard_result result = wireguard_write(theirs, packet, (uint32_t)length, datagram, BUFFER_SIZE);
    CHECK(result.op == WRITE_TO_NETWORK);
    int type;
    int received = culvert_read(ours, NULL, 0, datagram, result.size, answer, BUFFER_SIZE, &type, NULL);
    CHECK(received == (int)length && type == CULVERT_PACKET_IPV4);
    CHECK(memcmp(answer, packet, length) == 0);
}

static void exchange_packets(void) {
    for (uint32_t i = 0; i < 2000; i++) {
        send_ours(i, 24 + i % 1400);
        send_theirs(i, 24 + (i * 7) % 1400);
    }
}

static void we_connect(void) {
    int type;
    CHECK(culvert_force_handshake(ours, datagram, BUFFER_SIZE, &type) == 148);
    struct wireguard_result result = wireguard_read(theirs, datagram, 148, answer, BUFFER_SIZE);
    CHECK(result.op == WRITE_TO_NETWORK && result.size == 92);
    CHECK(culvert_read(ours, NULL, 0, answer, 92, datagram, BUFFER_SIZE, &type, NULL) == 32);
    CHECK(wireguard_read(theirs, datagram, 32, answer, BUFFER_SIZE).op == WIREGUARD_DONE);
}

static void they_connect(void) {
    struct wireguard_result result = wireguard_force_handshake(theirs, datagram, BUFFER_SIZE);
    CHECK(result.op == WRITE_TO_NETWORK && result.size == 148);
    int type;
    CHECK(culvert_read(ours, NULL, 0, datagram, 148, answer, BUFFER_SIZE, &type, NULL) == 92);
    result = wireguard_read(theirs, answer, 92, datagram, BUFFER_SIZE);
    CHECK(result.op == WRITE_TO_NETWORK && result.size == 32);
    CHECK(culvert_read(ours, NULL, 0, datagram, 32, answer, BUFFER_SIZE, &type, NULL) == CULVERT_OK);
}

static void both_connect_at_once(void) {
    static uint8_t our_initiation[256], their_initiation[256], our_response[256], their_response[256];
    static uint8_t our_keepalive[256], their_keepalive[256];
    int type;
    CHECK(culvert_force_handshake(ours, our_initiation, 256, &type) == 148);
    CHECK(wireguard_force_handshake(theirs, their_initiation, 256).size == 148);
    CHECK(culvert_read(ours, NULL, 0, their_initiation, 148, our_response, 256, &type, NULL) == 92);
    CHECK(wireguard_read(theirs, our_initiation, 148, their_response, 256).size == 92);
    CHECK(culvert_read(ours, NULL, 0, their_response, 92, our_keepalive, 256, &type, NULL) == 32);
    CHECK(wireguard_read(theirs, our_response, 92, their_keepalive, 256).size == 32);
    CHECK(wireguard_read(theirs, our_keepalive, 32, answer, BUFFER_SIZE).op == WIREGUARD_DONE);
    CHECK(culvert_read(ours, NULL, 0, their_keepalive, 32, answer, BUFFER_SIZE, &type, NULL) == CULVERT_OK);
}

/// When we are under load, boringtun has to understand our cookie reply and
/// send an initiation that we accept.
static void they_connect_under_load(void) {
    const char source[] = "192.0.2.1:51820";
    int type, length = 0, replies = 0;
    for (int i = 0; i < 20; i++) {
        CHECK(wireguard_force_handshake(theirs, datagram, BUFFER_SIZE).size == 148);
        length = culvert_read(ours, source, sizeof(source), datagram, 148, answer, BUFFER_SIZE, &type, NULL);
        if (length == 64) {
            CHECK(wireguard_read(theirs, answer, 64, datagram, BUFFER_SIZE).op == WIREGUARD_DONE);
            replies++;
        } else {
            CHECK(length == 92);
        }
    }
    CHECK(replies == 1);
    CHECK(wireguard_read(theirs, answer, 92, datagram, BUFFER_SIZE).size == 32);
    CHECK(culvert_read(ours, NULL, 0, datagram, 32, answer, BUFFER_SIZE, &type, NULL) == CULVERT_OK);
}

static void run(const char *name, void (*connect)(void)) {
    for (int with_preshared_key = 0; with_preshared_key < 2; with_preshared_key++) {
        make_pair(with_preshared_key);
        connect();
        exchange_packets();
        // Replace the session while traffic flows, from both sides.
        for (int i = 0; i < 3; i++) {
            we_connect();
            exchange_packets();
            they_connect();
            exchange_packets();
        }
        free_pair();
    }
    printf("ok  %s\n", name);
}

int main(void) {
    run("Culvert starts the handshake", we_connect);
    run("boringtun starts the handshake", they_connect);
    run("both start at the same time", both_connect_at_once);
    run("boringtun answers a cookie from Culvert", they_connect_under_load);
    return 0;
}
