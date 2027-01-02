#!/bin/zsh
# Build RabboiOS (with embedded PacketTunneliOS + iOS arm64 Rust core).
# Usage:
#   scripts/build-ios.sh                   # Signed Debug build (uses Config/Local.xcconfig)
#   RABBO_UNSIGNED=1 scripts/build-ios.sh   # Unsigned compile check
#   CONFIGURATION=Release scripts/build-ios.sh # Signed Release build
# To install via USB: connect iPhone (Developer Mode on), open Rabbo.xcodeproj in Xcode,
# choose scheme RabboiOS and your iPhone, then press Cmd+R (or use xcrun devicectl device install app).
set -euo pipefail
cd "${0:A:h}/.."

xcodegen generate
config="${CONFIGURATION:-Debug}"
extra=()
if [[ "${RABBO_UNSIGNED:-0}" == "1" ]]; then
  extra+=(CODE_SIGNING_ALLOWED=NO)
else
  extra+=(-allowProvisioningUpdates)
fi

xcodebuild \
  -project Rabbo.xcodeproj \
  -scheme RabboiOS \
  -configuration "$config" \
  -sdk iphoneos \
  -arch arm64 \
  -derivedDataPath .build-ios \
  "${extra[@]}" "$@" \
  build

echo "built: .build-ios/Build/Products/${config}-iphoneos/RabboiOS.app"
