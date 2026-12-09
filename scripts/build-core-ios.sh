#!/bin/zsh
# Build the native AppRoute core (core/, Go) as an iOS arm64 C archive for PacketTunneliOS.
# Output: .build/core-ios/libapproutecore.a and .build/core-ios/approutecore.h.
# Built-in Tailscale is enabled by default (trimmed via scripts/tailscale-tags.txt) so iPhone avoids
# running two VPN extensions and DNS conflicts. Set APPROUTE_NO_TAILSCALE=1 for A/B memory benchmarks.
set -euo pipefail
cd "${0:A:h}/.."
out=.build/core-ios
mkdir -p "$out"

ios_min="${IPHONEOS_DEPLOYMENT_TARGET:-18.0}"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
clang=$(xcrun --sdk iphoneos --find clang)
export IPHONEOS_DEPLOYMENT_TARGET="$ios_min"
export CGO_ENABLED=1 GOOS=ios GOARCH=arm64 CC="$clang"
export CGO_CFLAGS="-arch arm64 -miphoneos-version-min=$ios_min -isysroot $sdk"
export CGO_LDFLAGS="-arch arm64 -miphoneos-version-min=$ios_min -isysroot $sdk"
# Xcode's build environment points these at the app being built; Go must not inherit them.
unset SDKROOT GOFLAGS

for dir in /opt/homebrew/bin /usr/local/go/bin /usr/local/bin; do [[ -d $dir ]] && PATH="$dir:$PATH"; done
command -v go >/dev/null || { echo "error: go not found; install it with 'brew install go'" >&2; exit 1; }

cp core/approutecore.h "$out/approutecore.h"
cd core
if [[ "${APPROUTE_NO_TAILSCALE:-0}" == "1" ]]; then
  tags="approute_no_tailscale"
else
  tags=$(../scripts/tailscale-tags.sh)
fi
go build -tags "$tags" -trimpath -ldflags="-s -w" -buildmode=c-archive -o "../$out/libapproutecore.a" .
rm -f "../$out/libapproutecore.h"
echo "built iOS core: $out/libapproutecore.a (tags=$tags, min_ios=$ios_min, $(go version | cut -d' ' -f3))"
