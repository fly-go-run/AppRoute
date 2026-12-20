#!/usr/bin/env bash
# Exercise the standalone proxy, its C ABI and the opt-in V2 bridge.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/rust-core/target"
# Test the feature set this host's core ships with: the Linux builds (router,
# approute-rs) leave out HTTP modules (scripts/build-rust-core.sh).
features=()
if [[ $(uname -s) == Linux ]]; then features=(--no-default-features --features proxy); fi
(
  cd rust-core
  cargo fmt --check
  cargo clippy --release --locked --all-targets ${features[@]+"${features[@]}"} -- -D warnings
  cargo test --release --locked ${features[@]+"${features[@]}"}
  python3 ../scripts/rust-dependencies.py --check
  python3 -B bench/duel/test_report.py
  cargo build --release --locked ${features[@]+"${features[@]}"}
  frameworks=()
  if [[ $(uname -s) == Darwin ]]; then frameworks=(-framework Security -framework CoreFoundation); fi
  cc -Wall -Werror -Iinclude tests/abi.c target/release/libapproute_rust.a \
    -lpthread -ldl -lm "${frameworks[@]}" -o target/release/abi-test
  target/release/abi-test
  # ABI1: the header against the core's and the Tailscale backend's exports, and the built core library.
  python3 ../scripts/check-abi.py --core target/release/libapproute_rust.a
  (cd ../scripts && python3 -B -m unittest -q test_check_abi)
  python3 -B tests/tun_fd.py
  if [[ $(uname -s) == Darwin ]]; then
    python3 -B tests/http_modules.py
    python3 -B -c "import ctypes; ctypes.CDLL('target/release/libapproute_rust.dylib')"
    # Compile the actual app codec without linking the Network Extension.
    sed -n '/^enum FlowCloseKind:/,/^}/p' ../TransparentProxy/Logic/FlowCloseCode.swift > target/release/FlowCloseKind.swift
    swiftc -module-cache-path target/mac-check/module-cache -import-objc-header include/approute_rust.h target/release/FlowCloseKind.swift \
      -DAPPROUTE_RUST_CORE apple/CoreABI.swift ../TransparentProxy/Logic/UDPWire.swift tests/udp.swift target/release/libapproute_rust.a \
      "${frameworks[@]}" -o target/release/udp-swift-test
    target/release/udp-swift-test
    swiftc -module-cache-path target/mac-check/module-cache -parse-as-library -import-objc-header include/approute_rust.h tests/backup.swift \
        target/release/libapproute_rust.a "${frameworks[@]}" -o target/release/backup-swift-test
    target/release/backup-swift-test
  fi
)
if [[ "${1:-}" == --native ]]; then exit 0; fi
lib=$(scripts/build-rust-core.sh keywords)
(
  cd V2
  go test ./rule -bench '^BenchmarkDomainKeywords$' -benchmem -benchtime=300ms
  go test -tags approute_rust -ldflags "-extldflags='$lib'" ./rule \
    -bench '^BenchmarkDomainKeywords$' -benchmem -benchtime=300ms
)
(
  cd core
  go test -tags approute_no_tailscale,approute_rust -ldflags "-extldflags='$lib'" \
    ./engine -run '^Test(ParseProfileMixedPortValidation|MixedProxySOCKS5HTTPAndHotReload)$'
)
