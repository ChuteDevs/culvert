# Culvert

The WireGuard protocol for Apple platforms, written in Objective-C with a C interface. No Go or Rust toolchain needed.

Culvert handles one peer: the handshake, encryption, rekeying, keepalives and timers. It does no I/O. You give it IP packets and UDP datagrams, and it gives you back datagrams to send and IP packets to deliver. That makes it fit into a packet tunnel provider, an app with its own network stack, or a test.

It began as a port of Cloudflare's [boringtun](https://github.com/cloudflare/boringtun) and is tested against it.

- Works from Swift, Objective-C, C and C++ on iOS 13, macOS 11 and tvOS 13 or later
- Preshared keys, persistent keepalive, cookies under load, roaming
- Optional [AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) 1.0 and 1.5 parameters
- One dependency: [libsodium](https://github.com/jedisct1/libsodium)

> [!NOTE]
> Culvert has not had an independent security audit.

## Install

Add the package in Xcode, or in `Package.swift`:

```swift
.package(url: "https://github.com/ChuteDevs/culvert.git", branch: "master")
```

## Use

This is a complete peer. `send` puts a datagram on your UDP socket, and `deliver` passes a packet to your TUN device.

```swift
import Culvert
import Foundation

final class Peer {
    private let tunnel: OpaquePointer
    private let send: (Data) -> Void
    private let deliver: (Data) -> Void
    private let buffer = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: 65535 + Int(CULVERT_MAX_OVERHEAD))

    init?(privateKey: [UInt8], peerPublicKey: [UInt8],
          send: @escaping (Data) -> Void, deliver: @escaping (Data) -> Void) {
        // No preshared key, a keepalive every 25 seconds, no obfuscation.
        guard let tunnel = culvert_new(privateKey, peerPublicKey, nil, 25, 1, nil) else { return nil }
        self.tunnel = tunnel
        self.send = send
        self.deliver = deliver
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
    func read(_ datagram: Data) {
        var type: Int32 = 0
        let length = culvert_read(tunnel, nil, 0, [UInt8](datagram), datagram.count,
                                  buffer.baseAddress, buffer.count, &type)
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
            send(data)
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
- **Roaming.** Reply to the address that the last accepted datagram came from. After a network change on your side, `culvert_force_handshake` makes the peer learn your new address right away.
- **Servers.** Pass the sender's address to `culvert_read`, so that Culvert can answer with cookies under load.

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

- A keepalive interval also brings up a tunnel that has no session. An idle tunnel stays reachable.
- After giving up on a peer that does not answer, a tunnel with a keepalive interval keeps trying.
- A responder does not start its own handshake while the initiator has yet to confirm the new session.
- The 10-second keepalive and the 15-second handshake retry count from the packet that needs an answer.
- Timestamps in handshakes keep increasing when the system clock is set back.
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
