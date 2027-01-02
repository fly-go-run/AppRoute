#!/usr/bin/env bash
# Compile the macOS system extension without launching it or changing the VPN.
set -euo pipefail
cd "$(dirname "$0")/.."
export APPROUTE_CORE_OUTPUT="$PWD/rust-core/target/mac-check"
scripts/build-core.sh
release=("$APPROUTE_CORE_OUTPUT/libapproutecore.a")
src=(Shared/*.swift TransparentProxy/Logic/*.swift TransparentProxy/*.swift rust-core/apple/*.swift)
common=(-whole-module-optimization -swift-version 6 -sdk "$(xcrun --sdk macosx --show-sdk-path)" -target arm64-apple-macosx15.0
        -module-name TransparentProxy -import-objc-header TransparentProxy/TransparentProxy-Bridging-Header.h
        -module-cache-path "$APPROUTE_CORE_OUTPUT/module-cache")
fixture=(Shared/*.swift TransparentProxy/Logic/*.swift TransparentProxy/RustEmbeddedCore.swift TransparentProxy/MacInterfaceAddresses.swift
         rust-core/apple/*.swift iOS/Shared/IOSRuntimePolicy.swift)
# Isolate the low descriptor limit from the rest of the host tests.
xcrun --sdk macosx swiftc "${common[@]}" -I "$APPROUTE_CORE_OUTPUT" \
  -DAPPROUTE_MAC_TEST "${fixture[@]}" TransparentProxy/{TCPFlowPump,FlowDescriptors}.swift \
  rust-core/tests/flow_recovery.swift "${release[@]}" -lresolv -o "$APPROUTE_CORE_OUTPUT/flow-recovery"
if [[ "${1:-}" == --recovery ]]; then
  exec "$APPROUTE_CORE_OUTPUT/flow-recovery"
fi
xcrun --sdk macosx swiftc "${common[@]}" -I "$APPROUTE_CORE_OUTPUT" \
  "${src[@]}" "${release[@]}" -lresolv -o "$APPROUTE_CORE_OUTPUT/TransparentProxy"
file "$APPROUTE_CORE_OUTPUT/TransparentProxy"
nm -gU "$APPROUTE_CORE_OUTPUT/TransparentProxy" > "$APPROUTE_CORE_OUTPUT/symbols.txt"
grep -q ' _ar_core_start$' "$APPROUTE_CORE_OUTPUT/symbols.txt"
grep -q ' _ArTsDial$' "$APPROUTE_CORE_OUTPUT/symbols.txt"
grep -q ' _ArMacLine$' "$APPROUTE_CORE_OUTPUT/symbols.txt"
# Neither the Go proxy engine nor a Go runtime (cgo's crosscall2) belongs in the extension.
if grep -Eq ' _AppRouteCore| _crosscall2$' "$APPROUTE_CORE_OUTPUT/symbols.txt"; then
  echo "Unexpected Go proxy engine or runtime in Rust extension" >&2
  exit 1
fi
# ABI1: everything the extension exports from the core and its Tailscale backend is in the one header.
python3 scripts/check-abi.py --core "$APPROUTE_CORE_OUTPUT/TransparentProxy" --tailnet "$APPROUTE_CORE_OUTPUT/TransparentProxy"
# Use the same app-side logic as AppRouteTests. The two executables have
# separate AppIdentity types, so leave out the NE process entry and resolver.
# The test binary links the Rust core with rust-tailnet's lab build, which
# accepts the local test control server and DERP of rust-tailnet/tests/peer/tailnetlab.
MACOSX_DEPLOYMENT_TARGET=15.0 rust-tailnet/cargo.sh rustc --release --lib --features lab,bundle --crate-type staticlib
cp rust-tailnet/target/release/libapproute_tailnet.a "$APPROUTE_CORE_OUTPUT/lab.a"
"$APPROUTE_CORE_OUTPUT/flow-recovery"
xcrun --sdk macosx swiftc "${common[@]}" -I "$APPROUTE_CORE_OUTPUT" \
  -DAPPROUTE_DOCUMENT_ABI -DAPPROUTE_MAC_TEST "${fixture[@]}" App/Logic/*.swift \
  App/{FlowStore,SampleFlows,LaunchOptions,NodeStore,LiveConnectionsStore,OverviewModel,WindowVisibility}.swift \
  App/ModuleWebView.swift rust-core/tests/macos.swift rust-core/tests/mobile_tailnet.swift "$APPROUTE_CORE_OUTPUT/lab.a" -lresolv \
  -o "$APPROUTE_CORE_OUTPUT/mac-smoke"
(cd rust-tailnet/tests/peer && APPROUTE_LAB_BINARY="$APPROUTE_CORE_OUTPUT/mac-smoke" go test -count=1 -v -run '^TestMacHost$' \
  -tags "$(../../../scripts/tailscale-tags.sh)" ./tailnetlab)

if [[ "${APPROUTE_WEB_TEST:-0}" == 1 ]]; then
  cp rust-core/src/http_modules/runtime.js "$APPROUTE_CORE_OUTPUT/runtime.js"
  APPROUTE_WEB_FIXTURE="$PWD/docs/examples/AsyncPanel.sgmodule" "$APPROUTE_CORE_OUTPUT/mac-smoke"
fi
