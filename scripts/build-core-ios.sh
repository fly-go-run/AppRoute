#!/bin/zsh
# Build the AppRoute packet tunnel core as an iOS arm64 C archive for PacketTunneliOS.
# Output: .build/core-ios/libapproutecore.a and .build/core-ios/approutecore.h.
# APPROUTE_RUST_CORE in SWIFT_ACTIVE_COMPILATION_CONDITIONS (the default): the Rust core bundled with its Tailscale
# backend rust-tailnet. Otherwise the legacy Go core, whose built-in tsnet is on by default (trimmed via
# scripts/tailscale-tags.txt) so iPhone avoids running two VPN extensions and DNS conflicts. Set
# APPROUTE_NO_TAILSCALE=1 for A/B memory benchmarks of the Go core.
set -euo pipefail
cd "${0:A:h}/.."
out=${APPROUTE_CORE_OUTPUT:-.build/core-ios}
mkdir -p "$out"
out=${out:A}

ios_min="${IPHONEOS_DEPLOYMENT_TARGET:-18.0}"
export IPHONEOS_DEPLOYMENT_TARGET="$ios_min"
for dir in /opt/homebrew/bin /usr/local/go/bin /usr/local/bin; do [[ -d $dir ]] && PATH="$dir:$PATH"; done
if [[ " ${SWIFT_ACTIVE_COMPILATION_CONDITIONS:-} " == *" APPROUTE_RUST_CORE "* ]]; then
  APPROUTE_CORE_OUTPUT="$out" exec scripts/build-rust-tailnet.sh ios
fi

sdk=$(xcrun --sdk iphoneos --show-sdk-path)
clang=$(xcrun --sdk iphoneos --find clang)
export CGO_ENABLED=1 GOOS=ios GOARCH=arm64 CC="$clang"
export CGO_CFLAGS="-arch arm64 -miphoneos-version-min=$ios_min -isysroot $sdk"
export CGO_LDFLAGS="-arch arm64 -miphoneos-version-min=$ios_min -isysroot $sdk"
# Xcode's build environment points these at the app being built; Go must not inherit them.
unset SDKROOT GOFLAGS
command -v go >/dev/null || { echo "error: go not found; install it with 'brew install go'" >&2; exit 1; }

cp core/approutecore.h "$out/approutecore.h"
cd core
if [[ "${APPROUTE_NO_TAILSCALE:-0}" == "1" ]]; then
  tags="approute_no_tailscale"
else
  tags=$(../scripts/tailscale-tags.sh)
fi
if [[ "${APPROUTE_RUST_KEYWORDS:-0}" == 1 ]]; then
  rustlib=$(../scripts/build-rust-core.sh keywords aarch64-apple-ios)
  tags="$tags,approute_rust"
fi
go build -tags "$tags" -trimpath -ldflags="-s -w" -buildmode=c-archive -o "$out/libapproutecore.a" .
if [[ "${APPROUTE_RUST_KEYWORDS:-0}" == 1 ]]; then
  xcrun libtool -static -no_warning_for_no_symbols -o "$out/combined.a" "$out/libapproutecore.a" "$rustlib"
  mv "$out/combined.a" "$out/libapproutecore.a"
fi
rm -f "$out/libapproutecore.h"
echo "built iOS core: $out/libapproutecore.a (tags=$tags, min_ios=$ios_min, $(go version | cut -d' ' -f3))"
