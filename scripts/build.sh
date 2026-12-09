#!/bin/zsh
# Generate the Xcode project and build AppRoute (signing team and bundle prefix come from Config/Defaults.xcconfig + optional Config/Local.xcconfig).
# APPROUTE_UNSIGNED=1 builds without signing: enough for compiling and for --fixture design review,
# but the system extension cannot be activated from an unsigned build.
set -euo pipefail
cd "${0:A:h}/.."
xcodegen generate --quiet
signing=(-allowProvisioningUpdates -allowProvisioningDeviceRegistration)
[[ "${APPROUTE_UNSIGNED:-0}" == 1 ]] && signing=(CODE_SIGNING_ALLOWED=NO)
xcodebuild -project AppRoute.xcodeproj -scheme AppRoute -configuration "${CONFIGURATION:-Debug}" \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build "${signing[@]}" -quiet build "$@"
echo "built: .build/Build/Products/${CONFIGURATION:-Debug}/AppRoute.app"
