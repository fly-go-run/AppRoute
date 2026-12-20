#!/bin/zsh
# Build the macOS extension archive and matching C header.
# APPROUTE_RUST_CORE (default): the Rust core bundled with its Tailscale backend rust-tailnet.
# APPROUTE_GO_CORE (legacy): Go/V2 with its built-in tsnet.
set -euo pipefail
cd "${0:A:h}/.."
backend=${APPROUTE_MACOS_CORE:-APPROUTE_RUST_CORE}
case "$backend" in
  APPROUTE_RUST_CORE|APPROUTE_GO_CORE) ;;
  *) echo "error: unknown macOS core $backend" >&2; exit 1 ;;
esac
out=${APPROUTE_CORE_OUTPUT:-.build/mac-core/$backend}
mkdir -p "$out"
out=${out:A}

export MACOSX_DEPLOYMENT_TARGET=15.0
# Xcode runs build phases with a minimal PATH.
for dir in /opt/homebrew/bin /usr/local/go/bin /usr/local/bin; do [[ -d $dir ]] && PATH="$dir:$PATH"; done
if [[ "$backend" == APPROUTE_RUST_CORE ]]; then
  APPROUTE_CORE_OUTPUT="$out" exec scripts/build-rust-tailnet.sh mac
fi

sdk=$(xcrun --sdk macosx --show-sdk-path)
clang=$(xcrun --sdk macosx --find clang)
export CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CC="$clang"
export CGO_CFLAGS="-arch arm64 -mmacosx-version-min=15.0 -isysroot $sdk"
export CGO_LDFLAGS="-arch arm64 -mmacosx-version-min=15.0 -isysroot $sdk"
# Xcode's build environment points these at the app being built; Go must not inherit them.
unset SDKROOT GOFLAGS
command -v go >/dev/null || { echo "error: go not found; install it with 'brew install go'" >&2; exit 1; }
cp core/approutecore.h "$out/approutecore.h"
cd core
# The built-in Tailscale is upstream tsnet (V2/outbound/tailscale, docs/specs/V2-R7-tailscale.md). Its ts_omit_* tags are
# fixed in scripts/tailscale-tags.txt: no log upload, no proxy settings, none of the services this app does not offer.
tags=$(../scripts/tailscale-tags.sh)
if [[ "${APPROUTE_RUST_KEYWORDS:-0}" == 1 ]]; then
  rustlib=$(../scripts/build-rust-core.sh keywords aarch64-apple-darwin)
  tags="$tags,approute_rust"
fi
go build -tags "$tags" -trimpath -ldflags="-s -w" -buildmode=c-archive -o "$out/libapproutecore.a" .
if [[ "${APPROUTE_RUST_KEYWORDS:-0}" == 1 ]]; then
  xcrun libtool -static -no_warning_for_no_symbols -o "$out/combined.a" "$out/libapproutecore.a" "$rustlib"
  mv "$out/combined.a" "$out/libapproutecore.a"
fi
rm -f "$out/libapproutecore.h"
echo "built: $out/libapproutecore.a ($(go version | cut -d' ' -f3))"
