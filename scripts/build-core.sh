#!/bin/zsh
# Build the native AppRoute core (core/, Go) as a C archive for the system extension.
# Output: .build/core/libapproutecore.a and .build/core/approutecore.h (the hand-written C header, core/approutecore.h;
# the header cgo generates is not importable into Swift and is left in the Go build cache).
# Uses Xcode's clang and the macOS 15 deployment target so the archive links without warnings.
# Also run by the TransparentProxy target's pre-build phase (only when core/ changed).
set -euo pipefail
cd "${0:A:h}/.."
out=.build/core
mkdir -p "$out"

sdk=$(xcrun --sdk macosx --show-sdk-path)
clang=$(xcrun --sdk macosx --find clang)
export MACOSX_DEPLOYMENT_TARGET=15.0
export CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CC="$clang"
export CGO_CFLAGS="-arch arm64 -mmacosx-version-min=15.0 -isysroot $sdk"
export CGO_LDFLAGS="-arch arm64 -mmacosx-version-min=15.0 -isysroot $sdk"
# Xcode's build environment points these at the app being built; Go must not inherit them.
unset SDKROOT GOFLAGS

# Xcode runs build phases with a minimal PATH.
for dir in /opt/homebrew/bin /usr/local/go/bin /usr/local/bin; do [[ -d $dir ]] && PATH="$dir:$PATH"; done
command -v go >/dev/null || { echo "error: go not found; install it with 'brew install go'" >&2; exit 1; }

cp core/approutecore.h "$out/approutecore.h"
cd core
# The built-in Tailscale is upstream tsnet (V2/outbound/tailscale, docs/specs/V2-R7-tailscale.md). Its ts_omit_* tags are
# fixed in scripts/tailscale-tags.txt: no log upload, no proxy settings, none of the services this app does not offer.
tags=$(../scripts/tailscale-tags.sh)
go build -tags "$tags" -trimpath -ldflags="-s -w" -buildmode=c-archive -o "../$out/libapproutecore.a" .
rm -f "../$out/libapproutecore.h"
echo "built: $out/libapproutecore.a ($(go version | cut -d' ' -f3))"
