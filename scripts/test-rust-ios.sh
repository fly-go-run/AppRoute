#!/usr/bin/env bash
# Compile and link the actual extension sources against the iOS Rust archive.
# This creates an unsigned test dylib only. No install, signing or VPN changes.
set -euo pipefail
cd "$(dirname "$0")/.."
export APPROUTE_CORE_OUTPUT="$PWD/rust-core/target/ios-check"
export SWIFT_ACTIVE_COMPILATION_CONDITIONS=APPROUTE_RUST_CORE
scripts/build-core-ios.sh
src=()
for file in rust-core/apple/*.swift Shared/*.swift iOS/Shared/*.swift iOS/PacketTunnel/*.swift; do
  case "$file" in */NetworkDNSDomains.swift|*/IOSCloudSync.swift) continue ;; esac
  src+=("$file")
done
# The original Go branch must still type-check with the original header.
xcrun --sdk iphoneos swiftc -swift-version 6 -application-extension -typecheck \
  -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" -target arm64-apple-ios18.0 -module-name PacketTunneliOS \
  -I "$PWD/core" -import-objc-header iOS/PacketTunnel/PacketTunnel-Bridging-Header.h \
  -module-cache-path "$APPROUTE_CORE_OUTPUT/module-cache" "${src[@]}"
xcrun --sdk iphoneos swiftc -swift-version 6 -DAPPROUTE_RUST_CORE -application-extension \
  -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" -target arm64-apple-ios18.0 -module-name PacketTunneliOS \
  -I "$APPROUTE_CORE_OUTPUT" -import-objc-header iOS/PacketTunnel/PacketTunnel-Bridging-Header.h \
  -module-cache-path "$APPROUTE_CORE_OUTPUT/module-cache" \
  -emit-library "${src[@]}" "$APPROUTE_CORE_OUTPUT/libapproutecore.a" -lresolv \
  -o "$APPROUTE_CORE_OUTPUT/PacketTunneliOS.dylib"
file "$APPROUTE_CORE_OUTPUT/PacketTunneliOS.dylib"
nm -gU "$APPROUTE_CORE_OUTPUT/PacketTunneliOS.dylib" > "$APPROUTE_CORE_OUTPUT/symbols.txt"
grep -q ' _ar_tun_start$' "$APPROUTE_CORE_OUTPUT/symbols.txt"
grep -q ' _ar_core_start$' "$APPROUTE_CORE_OUTPUT/symbols.txt"
grep -q ' _ArTsDial$' "$APPROUTE_CORE_OUTPUT/symbols.txt"
grep -q ' _ArTsDNS$' "$APPROUTE_CORE_OUTPUT/symbols.txt"
# Neither the Go packet engine nor a Go runtime (cgo's crosscall2) belongs in the extension.
if grep -Eq ' _AppRouteCore| _crosscall2$' "$APPROUTE_CORE_OUTPUT/symbols.txt"; then
  echo "Unexpected Go packet engine or runtime in iOS extension" >&2
  exit 1
fi
# ABI1: everything the extension exports from the core and its Tailscale backend is in the one header.
python3 scripts/check-abi.py --core "$APPROUTE_CORE_OUTPUT/PacketTunneliOS.dylib" --tailnet "$APPROUTE_CORE_OUTPUT/PacketTunneliOS.dylib"
