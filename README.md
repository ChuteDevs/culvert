# Culvert

The WireGuard protocol for Apple platforms, written in Objective-C with a C interface. No Go or Rust toolchain needed.

Culvert handles one peer: the handshake, encryption, rekeying, keepalives and timers. It does no I/O. You give it IP packets and UDP datagrams, and it gives you back datagrams to send and IP packets to deliver. That makes it fit into a packet tunnel provider, an app with its own network stack, or a test.

It began as a port of Cloudflare's [boringtun](https://github.com/cloudflare/boringtun) and is tested against it. For Android and the JVM, there is [Culvert for Kotlin](https://github.com/ChuteDevs/culvert-kotlin).

- Works from Swift, Objective-C, C and C++ on iOS 13, macOS 11 and tvOS 13 or later
- Preshared keys, persistent keepalive, cookies under load, roaming
- Optional [AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) 1.0 and 1.5 parameters
- One dependency: [libsodium](https://github.com/jedisct1/libsodium)

> [!NOTE]
> Culvert has not had an independent security audit.

## Install

Add the package in Xcode, or in `Package.swift`:

```swift
.package(url: "https://github.com/ChuteDevs/culvert.git", from: "0.1.1")
```

## Use

This is a complete peer. `send` puts a datagram on your UDP socket, and `deliver` passes a packet to your TUN device.

```swift
import Culvert
import Foundation

struct Endpoint {
    var address: [UInt8]
    var port: UInt16
}

final class Peer {
    private let tunnel: OpaquePointer
    private var endpoint: Endpoint
    private let send: (Data, Endpoint) -> Void
    private let deliver: (Data) -> Void
    private let buffer: UnsafeMutableBufferPointer<UInt8>

    init?(privateKey: [UInt8], peerPublicKey: [UInt8], endpoint: Endpoint,
          send: @escaping (Data, Endpoint) -> Void, deliver: @escaping (Data) -> Void) {
        // No preshared key, a keepalive every 25 seconds, no obfuscation.
        guard let tunnel = culvert_new(privateKey, peerPublicKey, nil, 25, 1, nil) else { return nil }
        self.tunnel = tunnel
        self.endpoint = endpoint
        self.send = send
        self.deliver = deliver
        buffer = .allocate(capacity: culvert_buffer_size(tunnel, 65535))
    }

    deinit {
        culvert_free(tunnel)
        buffer.deallocate()
    }

    /// A packet from the TUN device.
    func write(_ packet: Data) {
        var type: Int32 = 0
        let length = culvert_write(tunnel, [UInt8](packet), packet.count, buffer.baseAddress, buffer.count, &type)
        handle(length, type)
    }

    /// A datagram from the UDP socket.
    func read(_ datagram: Data, from sender: Endpoint) {
        var type: Int32 = 0
        var authenticated = false
        let length = culvert_read(tunnel, sender.address, sender.address.count, [UInt8](datagram), datagram.count,
                                  buffer.baseAddress, buffer.count, &type, &authenticated)
        if authenticated {
            endpoint = sender // The peer may have moved.
        }
        if Int(type) == CULVERT_PACKET_COOKIE {
            send(Data(buffer.prefix(Int(length))), sender) // Not to the peer.
            return
        }
        handle(length, type)
        // The datagram may have completed a handshake that packets were waiting for.
        while true {
            let length = culvert_drain(tunnel, buffer.baseAddress, buffer.count, &type)
            guard length > 0 else { break }
            handle(length, type)
        }
    }

    /// Call this about every 250 ms.
    func tick() {
        var type: Int32 = 0
        let length = culvert_tick(tunnel, buffer.baseAddress, buffer.count, &type)
        handle(length, type)
    }

    private func handle(_ length: Int32, _ type: Int32) {
        // Negative values are errors. Most are dropped datagrams, which is normal.
        guard length > 0 else { return }
        let data = Data(buffer.prefix(Int(length)))
        if Int(type) == CULVERT_PACKET_NETWORK {
            send(data, endpoint)
        } else {
            // Check here that the source address is one that the peer may use.
            deliver(data)
        }
    }
}
```

Keep these in mind:

- **Allowed IPs are up to you.** Culvert does not know them. Check the source address of every packet that it delivers.
- **One call at a time.** A tunnel is not thread-safe, but different tunnels are independent.
- **Roaming.** Take a new address for the peer only from a datagram for which `culvert_read` reports `authenticated`. No return value says the same. After a network change on your side, `culvert_force_handshake` makes the peer learn your new address right away.
- **Load.** Pass the sender's IP address to `culvert_read`. Without it, forged handshake messages can keep real ones from getting through.
- **Several peers on one socket.** Give each tunnel its own `index`. `Culvert.h` describes how to find the tunnel for a datagram.

[`Culvert.h`](Sources/Culvert/include/Culvert/Culvert.h) documents every function.

### AmneziaWG

Pass a `culvert_obfuscation` to `culvert_new`. With `jc` or `i1` to `i5`, extra datagrams have to go out before each handshake initiation. Send them whenever there is something to send to the network:

```c
size_t length;
while ((length = culvert_prelude_length(tunnel)) > 0) {
    // Make room for `length` bytes, then:
    culvert_take_prelude(tunnel, prelude, length);
    // Send it.
}
// Now send the datagram that culvert_write, culvert_tick or culvert_force_handshake returned.
```

The data tags of AmneziaWG 2.0 (`<d>`, `<ds>`, `<dz>`) are not supported.

## Differences from boringtun

- After giving up on a peer that does not answer, a tunnel with a keepalive interval keeps trying.
- Giving up does not end the sessions. Until they are 180 seconds old, they still accept what the peer sends, as in WireGuard itself.
- A tunnel normally starts a handshake on its own only when its last handshake message is at least 5 seconds old, as in wireguard-go.
- The 10-second keepalive and the 15-second handshake retry count from the packet that needs an answer.
- One sender gets at most 20 handshake messages per second, even with a valid cookie.
- There is no device or UAPI layer.

Like boringtun, Culvert does not pad packets, so an observer can see their exact length.

## Test

```sh
swift test                        # or: swift test --sanitize=address
Tests/Interop/run.sh              # connects to boringtun; needs cargo
```

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for vulnerabilities.

## License

[BSD 3-Clause](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the work that Culvert builds on.

WireGuard is a registered trademark of Jason A. Donenfeld. Culvert is not affiliated with or endorsed by the WireGuard project, Cloudflare or Amnezia.
