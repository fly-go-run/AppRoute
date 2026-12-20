#!/bin/zsh
# Build the Rust core with its integrated Tailscale backend.
set -euo pipefail
cd "${0:A:h}/.."
out=${APPROUTE_CORE_OUTPUT:-.build/core-ios}
mkdir -p "$out"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-18.0}"
for dir in /opt/homebrew/bin /usr/local/bin; do [[ -d $dir ]] && PATH="$dir:$PATH"; done
APPROUTE_CORE_OUTPUT="${out:A}" exec scripts/build-rust-tailnet.sh ios
