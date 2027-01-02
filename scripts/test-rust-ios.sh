#!/usr/bin/env bash
# Compile and link the actual extension sources against the iOS Rust archive.
# This creates an unsigned test dylib only. No install, signing or VPN changes.
set -euo pipefail
cd "$(dirname "$0")/.."
export RABBO_CORE_OUTPUT="$PWD/rust-core/target/ios-check"
scripts/build-core-ios.sh
src=()
for file in rust-core/apple/*.swift Shared/*.swift iOS/Shared/*.swift iOS/PacketTunnel/*.swift; do
  case "$file" in */NetworkDNSDomains.swift|*/IOSCloudSync.swift) continue ;; esac
  src+=("$file")
done
xcrun --sdk iphoneos swiftc -swift-version 6 -application-extension \
  -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" -target arm64-apple-ios18.0 -module-name PacketTunneliOS \
  -I "$RABBO_CORE_OUTPUT" -import-objc-header iOS/PacketTunnel/PacketTunnel-Bridging-Header.h \
  -module-cache-path "$RABBO_CORE_OUTPUT/module-cache" \
  -emit-library "${src[@]}" "$RABBO_CORE_OUTPUT/librabbocore.a" -lresolv \
  -o "$RABBO_CORE_OUTPUT/PacketTunneliOS.dylib"
file "$RABBO_CORE_OUTPUT/PacketTunneliOS.dylib"
nm -gU "$RABBO_CORE_OUTPUT/PacketTunneliOS.dylib" > "$RABBO_CORE_OUTPUT/symbols.txt"
grep -q ' _ar_tun_start$' "$RABBO_CORE_OUTPUT/symbols.txt"
grep -q ' _ar_core_start$' "$RABBO_CORE_OUTPUT/symbols.txt"
grep -q ' _ArTsDial$' "$RABBO_CORE_OUTPUT/symbols.txt"
grep -q ' _ArTsDNS$' "$RABBO_CORE_OUTPUT/symbols.txt"
# Neither the Go packet engine nor a Go runtime (cgo's crosscall2) belongs in the extension.
if grep -Eq ' _RabboCore| _crosscall2$' "$RABBO_CORE_OUTPUT/symbols.txt"; then
  echo "Unexpected Go packet engine or runtime in iOS extension" >&2
  exit 1
fi
# ABI1: everything the extension exports from the core and its Tailscale backend is in the one header.
python3 scripts/check-abi.py --core "$RABBO_CORE_OUTPUT/PacketTunneliOS.dylib" --tailnet "$RABBO_CORE_OUTPUT/PacketTunneliOS.dylib"
