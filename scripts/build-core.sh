#!/bin/zsh
# Build the Rust core with its integrated Tailscale backend.
set -euo pipefail
cd "${0:A:h}/.."
out=${RABBO_CORE_OUTPUT:-.build/mac-core}
mkdir -p "$out"
export MACOSX_DEPLOYMENT_TARGET=15.0
for dir in /opt/homebrew/bin /usr/local/bin; do [[ -d $dir ]] && PATH="$dir:$PATH"; done
RABBO_CORE_OUTPUT="${out:A}" exec scripts/build-rust-tailnet.sh mac
