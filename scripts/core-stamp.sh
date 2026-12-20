#!/bin/zsh
# Writes .build/core/sources.stamp, a hash of the path, mtime and size of every source file of the selected core, only
# when it changed. The Rust core (APPROUTE_RUST_CORE in SWIFT_ACTIVE_COMPILATION_CONDITIONS) is rust-core and its
# Tailscale backend rust-tailnet; the Go core is core/ and V2's Go files (the core links V2 packages through a replace in
# core/go.mod). The core build phase lists the stamp as an input, so Xcode re-runs build-core.sh when any of those files
# changes without us listing them in project.yml one by one.
set -euo pipefail
cd "${0:A:h}/.."
out=${APPROUTE_STAMP_DIR:-.build/core}
mkdir -p "$out"
new=$({ echo "${APPROUTE_TAILNET_TOOLCHAIN:-default}"; {
  if [[ " ${SWIFT_ACTIVE_COMPILATION_CONDITIONS:-} " == *" APPROUTE_RUST_CORE "* ]]; then
    find TransparentProxy/RuleSets rust-core/apple rust-tailnet/src rust-tailnet/sdk -type f -print0
    printf '%s\0' iOS/PacketTunnel/RustPacketTunnelProvider.swift scripts/build-rust-tailnet.sh \
      rust-tailnet/{Cargo.toml,Cargo.lock,prepare.py,cargo.sh}
  else
    find core -type f \( -name '*.go' -o -name '*.s' -o -name '*.c' -o -name '*.h' -o -name go.mod -o -name go.sum \) -not -path 'core/cmd/*' -not -path 'core/router/*' -print0
    find V2 -type f \( -name '*.h' -o -name '*.go' -o -name go.mod -o -name go.sum \) -not -path 'V2/tools/*' -print0
    printf '%s\0' scripts/tailscale-tags.txt
  fi
  if [[ "${APPROUTE_RUST_KEYWORDS:-0}" == 1 || " ${SWIFT_ACTIVE_COMPILATION_CONDITIONS:-} " == *" APPROUTE_RUST_CORE "* ]]; then
    find rust-core/src rust-core/include -type f -print0
    printf '%s\0' scripts/build-rust-core.sh scripts/check-rust-stack.py rust-core/Cargo.toml rust-core/Cargo.lock rust-core/build.rs
  fi; } \
  | sort -z | xargs -0 stat -f '%N %m %z'; } | shasum)
[[ -f "$out/sources.stamp" && "$(cat "$out/sources.stamp")" == "$new" ]] || echo "$new" > "$out/sources.stamp"
