#!/bin/bash
# Cross-compile approuted as static Linux binaries (amd64 and/or arm64) for generic
# Linux routers, side-routers, and OpenWrt / iStoreOS devices.
#
# Usage:
#   scripts/build-router.sh                         # build linux/amd64 and linux/arm64
#   ARCHS=arm64 scripts/build-router.sh             # build linux/arm64 only
#   APPROUTED_WITH_TAILSCALE=1 scripts/build-router.sh  # include embedded tsnet
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out_dir="${ROUTER_OUT_DIR:-$root/.build/router}"
mkdir -p "$out_dir"

tags="approute_no_tailscale"
if [[ "${APPROUTED_WITH_TAILSCALE:-0}" == "1" ]]; then
  tags="$("$root/scripts/tailscale-tags.sh")"
fi

read -r -a archs <<< "${ARCHS:-amd64 arm64}"

for arch in "${archs[@]}"; do
  out="$out_dir/approuted-linux-${arch}"
  echo "Building approuted (linux/${arch}, CGO_ENABLED=0, tags=${tags})..."
  (
    cd "$root/core"
    GOOS=linux GOARCH="$arch" CGO_ENABLED=0 \
      go build -tags "$tags" -trimpath -ldflags="-s -w" \
      -o "$out" ./cmd/approuted
  )
  if command -v shasum >/dev/null 2>&1; then
    (cd "$out_dir" && shasum -a 256 "$(basename "$out")" > "$(basename "$out").sha256")
  else
    (cd "$out_dir" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256")
  fi
  ls -lh "$out"
done
