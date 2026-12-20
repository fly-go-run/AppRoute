#!/bin/bash
# Cross-compile approuted as static Linux binaries (amd64 and/or arm64) for generic
# Linux routers, side-routers, and OpenWrt / iStoreOS devices.
#
# Usage:
#   scripts/build-router.sh                         # build linux/amd64 and linux/arm64
#   ARCHS=arm64 scripts/build-router.sh             # build linux/arm64 only
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
read -r -a archs <<< "${ARCHS:-amd64 arm64}"
for arch in "${archs[@]}"; do
  "$root/scripts/build-rust-core.sh" router "$arch"
done
