# Third-party notices

## boringtun

Culvert began as an Objective-C port of [boringtun](https://github.com/cloudflare/boringtun) by Cloudflare. The handshake, sessions, timers and rate limiter follow its design. boringtun is under the BSD 3-Clause License, and its copyright notice is in [LICENSE](LICENSE).

## BLAKE2

`CLVBlake2s.c` and `CLVBlake2s.h` are adapted from the [BLAKE2 reference implementation](https://github.com/BLAKE2/BLAKE2), which is available under CC0 1.0, the OpenSSL license or the Apache License 2.0. Culvert uses it under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

## amneziawg-go

The AmneziaWG parameters in `CLVObfuscation.m` and `CLVTemplate.m` follow the behavior of [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go), which is under this license:

> Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of
> this software and associated documentation files (the "Software"), to deal in
> the Software without restriction, including without limitation the rights to
> use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
> of the Software, and to permit persons to whom the Software is furnished to do
> so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.
>

## libsodium

Culvert links to [libsodium](https://github.com/jedisct1/libsodium) (ISC License) through the [swift-sodium](https://github.com/jedisct1/swift-sodium) package (ISC License). Neither is part of this repository.
