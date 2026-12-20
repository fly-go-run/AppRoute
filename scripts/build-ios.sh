#!/bin/zsh
# Build AppRouteiOS (with embedded PacketTunneliOS + iOS arm64 core, Rust by default).
# Usage:
#   scripts/build-ios.sh                   # Signed Debug build (uses Config/Local.xcconfig)
#   APPROUTE_UNSIGNED=1 scripts/build-ios.sh   # Unsigned compile check
#   CONFIGURATION=Release scripts/build-ios.sh # Signed Release build
# To install via USB: connect iPhone (Developer Mode on), open AppRoute.xcodeproj in Xcode,
# choose scheme AppRouteiOS and your iPhone, then press Cmd+R (or use xcrun devicectl device install app).
set -euo pipefail
cd "${0:A:h}/.."

xcodegen generate
config="${CONFIGURATION:-Debug}"
extra=()
if [[ "${APPROUTE_UNSIGNED:-0}" == "1" ]]; then
  extra+=(CODE_SIGNING_ALLOWED=NO)
else
  extra+=(-allowProvisioningUpdates)
fi

xcodebuild \
  -project AppRoute.xcodeproj \
  -scheme AppRouteiOS \
  -configuration "$config" \
  -sdk iphoneos \
  -arch arm64 \
  -derivedDataPath .build-ios \
  "${extra[@]}" "$@" \
  build

echo "built: .build-ios/Build/Products/${config}-iphoneos/AppRouteiOS.app"
