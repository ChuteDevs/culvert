#!/bin/sh
# Copyright (c) 2026 ChuteDevs. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# Builds Cloudflare's boringtun and connects Culvert to it in one process.
# Needs cargo and network access. Everything it creates is in .build/interop.

set -eu

commit=6dcc889a95ad82400932f785d874421d70308195
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$root/.build/interop
mkdir -p "$work"

if [ ! -d "$work/boringtun/.git" ]; then
    git init --quiet "$work/boringtun"
fi
if ! git -C "$work/boringtun" cat-file -e "$commit" 2> /dev/null; then
    git -C "$work/boringtun" fetch --quiet --depth 1 https://github.com/cloudflare/boringtun.git "$commit"
fi
git -C "$work/boringtun" checkout --quiet "$commit"
cargo build --quiet --release --lib --package boringtun --features ffi-bindings \
    --manifest-path "$work/boringtun/Cargo.toml" 2> "$work/cargo.log" || { cat "$work/cargo.log"; exit 1; }

swift package --package-path "$root" resolve
sodium=$(echo "$root"/.build/checkouts/swift-sodium/Clibsodium.xcframework/macos-*)

clang -g -O1 -fsanitize=address,undefined -fobjc-arc -Wno-nullability-completeness \
    -I"$root/Sources/Culvert" -I"$root/Sources/Culvert/include" \
    -I"$sodium/Headers" -I"$work/boringtun/boringtun/src" \
    "$root"/Sources/Culvert/*.m -x c "$root"/Sources/Culvert/*.c "$root/Tests/Interop/main.c" -x none \
    "$work/boringtun/target/release/libboringtun.a" "$sodium/libsodium.a" \
    -framework Foundation -framework Security -o "$work/interop"
"$work/interop"
