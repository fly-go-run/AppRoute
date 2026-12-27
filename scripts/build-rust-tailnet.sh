#!/usr/bin/env bash
# Build the Tailscale backend rust-tailnet for shipping, without the lab's test control/DERP features.
# mac, ios: one static library with the Rust core (libapproutecore.a) and its header.
# android: libapproute_tailnet.so, which the JNI bridge opens on the first VPN start with Tailscale on.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/sync-defaults.py --check
out="${APPROUTE_CORE_OUTPUT:?missing output directory}"
case "$1" in
  mac|ios)
    # Explicit targets keep all shipping archives separate from host labs.
    case "$1" in
      mac) target=aarch64-apple-darwin; sdk=macosx ;;
      ios) target=aarch64-apple-ios; sdk=iphoneos ;;
    esac
    export CARGO_BUILD_TARGET="$target"
    export SDKROOT="$(xcrun --sdk "$sdk" --show-sdk-path)"
    rust-tailnet/cargo.sh rustc --release --lib --features bundle --crate-type staticlib
    cp "rust-tailnet/target/$target/release/libapproute_tailnet.a" "$out/libapproutecore.a"
    cp rust-core/include/approute_rust.h "$out/approutecore.h"
    ;;
  android)
    bin="$2"
    export CARGO_BUILD_TARGET=aarch64-linux-android
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android29-clang"
    export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    rust-tailnet/cargo.sh rustc --release --lib --crate-type cdylib -- \
      -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-soname,libapproute_tailnet.so
    "$bin/llvm-strip" -o "$out/libapproute_tailnet.so" rust-tailnet/target/$CARGO_BUILD_TARGET/release/libapproute_tailnet.so
    ;;
  *) exit 2 ;;
esac
echo "Built $1 Rust Tailscale"
