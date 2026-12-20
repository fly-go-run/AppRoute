#!/usr/bin/env bash
# End-to-end tests of the Rust Tailscale backend against a local control
# server, DERP and Go reference peer (rust-tailnet/tests/peer/tailnetlab). Argument: data rounds.
set -euo pipefail
cd "$(dirname "$0")/.."
export APPROUTE_LAB_DIR="$PWD/.build/rust-tailnet/lab" APPROUTE_ROUNDS="${1:-3}"
out="$APPROUTE_LAB_DIR"
mkdir -p "$out"
export MACOSX_DEPLOYMENT_TARGET=15.0
rust-tailnet/cargo.sh rustc --release --lib --features lab --crate-type staticlib
cp rust-tailnet/target/release/libapproute_tailnet.a "$out/tailnet.a"
swiftc -O -swift-version 6 -target arm64-apple-macosx15.0 -module-cache-path "$out/cache" \
  -import-objc-header rust-core/include/approute_rust.h rust-tailnet/tests/lab.swift \
  "$out/tailnet.a" -lresolv -framework Security -framework SystemConfiguration -o "$out/lab"
(cd rust-tailnet/tests/peer && go test -run '^TestTailnet(Rounds|Renew|TimedRenew|Lock|SplitDNS|Shutdown)$' -count=1 -timeout 3h -v \
  -tags "$(../../../scripts/tailscale-tags.sh)" ./tailnetlab) | tee "$out/log"
python3 rust-tailnet/tests/summary.py "$out/log"
