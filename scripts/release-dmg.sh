#!/bin/zsh
# Build, archive, export (Developer ID), notarize, staple, and package Rabbo as a macOS DMG.
#
# Usage:
#   # Full Developer ID release with App Store Connect API key (.p8, no Xcode GUI login):
#   ASC_KEY_PATH="$HOME/.appstoreconnect/private_keys/AuthKey_XXXX.p8" \
#   ASC_KEY_ID="XXXX" \
#   ASC_ISSUER_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" \
#   DEVID_APP_PROFILE="Rabbo Developer ID" \
#   DEVID_EXT_PROFILE="Rabbo TransparentProxy Developer ID" \
#   MARKETING_VERSION="0.1.0" \
#   scripts/release-dmg.sh
#
#   # Skip Apple notarization (archive + export + DMG only):
#   SKIP_NOTARIZE=1 scripts/release-dmg.sh
#
#   # Unsigned dry-run DMG packaging (verifies DMG layout and SHA-256 without certificates):
#   RABBO_UNSIGNED=1 scripts/release-dmg.sh
#
# Notes:
# - Configure DEVELOPMENT_TEAM and RABBO_BUNDLE_PREFIX in Config/Local.xcconfig first.
# - Developer ID distribution of macOS System Extensions requires the Developer ID variant
#   of the Network Extension entitlements in Apple Developer Portal.
# - Outputs:
#     .build-release/Rabbo-<version>-arm64.dmg
#     .build-release/Rabbo-<version>-arm64.dmg.sha256
set -euo pipefail

root="$(cd "${0:A:h}/.." && pwd)"
cd "$root"

out_dir="${RELEASE_OUT_DIR:-$root/.build-release}"
mkdir -p "$out_dir"

xcodegen generate --quiet

version="${MARKETING_VERSION:-$(awk -F'"' '/MARKETING_VERSION:/ {print $2; exit}' project.yml)}"
build_num="${CURRENT_PROJECT_VERSION:-$(date +%Y%m%d%H%M)}"
dmg_name="Rabbo-${version}-arm64.dmg"
dmg_path="$out_dir/$dmg_name"
sha_path="${dmg_path}.sha256"

auth_args=()
if [[ -n "${ASC_KEY_PATH:-}" && -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" ]]; then
  auth_args=(
    -authenticationKeyPath "$ASC_KEY_PATH"
    -authenticationKeyID "$ASC_KEY_ID"
    -authenticationKeyIssuerID "$ASC_ISSUER_ID"
  )
fi

app_path=""

if [[ "${RABBO_UNSIGNED:-0}" == "1" ]]; then
  echo "==> Building unsigned Release app (dry-run mode)..."
  xcodebuild \
    -project Rabbo.xcodeproj \
    -scheme Rabbo \
    -configuration Release \
    -destination 'platform=macOS,arch=arm64' \
    -derivedDataPath "$out_dir/derived" \
    CODE_SIGNING_ALLOWED=NO \
    MARKETING_VERSION="$version" \
    CURRENT_PROJECT_VERSION="$build_num" \
    -quiet build
  app_path="$out_dir/derived/Build/Products/Release/Rabbo.app"
else
  archive_path="$out_dir/Rabbo.xcarchive"
  export_dir="$out_dir/export"
  export_plist="$out_dir/ExportOptions.plist"
  rm -rf "$archive_path" "$export_dir"

  echo "==> Archiving Release build ($version / $build_num)..."
  xcodebuild \
    -project Rabbo.xcodeproj \
    -scheme Rabbo \
    -configuration Release \
    -destination 'platform=macOS,arch=arm64' \
    -derivedDataPath "$out_dir/derived" \
    -archivePath "$archive_path" \
    -allowProvisioningUpdates \
    "${auth_args[@]}" \
    MARKETING_VERSION="$version" \
    CURRENT_PROJECT_VERSION="$build_num" \
    -quiet archive

  team_id="${DEVELOPMENT_TEAM:-$(/usr/libexec/PlistBuddy -c 'Print :ApplicationProperties:Team' "$archive_path/Info.plist" 2>/dev/null || true)}"
  if [[ -z "$team_id" ]]; then
    team_id="$(xcodebuild -project Rabbo.xcodeproj -target Rabbo -configuration Release -showBuildSettings 2>/dev/null | awk '/DEVELOPMENT_TEAM =/ {print $3; exit}')"
  fi

  if [[ -n "${DEVID_APP_PROFILE:-}" && -n "${DEVID_EXT_PROFILE:-}" ]]; then
    app_bundle_id="$(xcodebuild -project Rabbo.xcodeproj -target Rabbo -configuration Release -showBuildSettings 2>/dev/null | awk '/PRODUCT_BUNDLE_IDENTIFIER =/ {print $3; exit}')"
    ext_bundle_id="$(xcodebuild -project Rabbo.xcodeproj -target TransparentProxy -configuration Release -showBuildSettings 2>/dev/null | awk '/PRODUCT_BUNDLE_IDENTIFIER =/ {print $3; exit}')"
    cat > "$export_plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key>
  <string>developer-id</string>
  <key>signingStyle</key>
  <string>manual</string>
  <key>signingCertificate</key>
  <string>Developer ID Application</string>
  <key>teamID</key>
  <string>${team_id}</string>
  <key>provisioningProfiles</key>
  <dict>
    <key>${app_bundle_id}</key>
    <string>${DEVID_APP_PROFILE}</string>
    <key>${ext_bundle_id}</key>
    <string>${DEVID_EXT_PROFILE}</string>
  </dict>
</dict>
</plist>
EOF
  else
    cat > "$export_plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key>
  <string>developer-id</string>
  <key>signingStyle</key>
  <string>automatic</string>
  <key>teamID</key>
  <string>${team_id}</string>
</dict>
</plist>
EOF
  fi

  echo "==> Exporting Developer ID signed app..."
  xcodebuild \
    -exportArchive \
    -archivePath "$archive_path" \
    -exportPath "$export_dir" \
    -exportOptionsPlist "$export_plist" \
    -allowProvisioningUpdates \
    "${auth_args[@]}" \
    -quiet

  app_path="$export_dir/Rabbo.app"
fi

if [[ ! -d "$app_path" ]]; then
  echo "error: expected Rabbo.app at $app_path" >&2
  exit 1
fi

# A notarized bundle can still fail NetworkExtension category validation.
if [[ "${RABBO_UNSIGNED:-0}" != "1" ]]; then
  python3 scripts/check-mac-extension.py "$app_path"
fi
source scripts/rust-build-paths.sh
check_build_paths "${(@f)$(find "$app_path" -type f)}"

echo "==> Packaging DMG ($dmg_name)..."
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
cp -R "$app_path" "$staging/Rabbo.app"
ln -s /Applications "$staging/Applications"

rm -f "$dmg_path" "$sha_path"
hdiutil create \
  -volname "Rabbo ${version}" \
  -srcfolder "$staging" \
  -ov \
  -format UDZO \
  -imagekey zlib-level=9 \
  "$dmg_path" >/dev/null

if [[ "${RABBO_UNSIGNED:-0}" != "1" ]]; then
  codesign --force --sign "Developer ID Application" --timestamp "$dmg_path"
fi

if [[ "${RABBO_UNSIGNED:-0}" != "1" && "${SKIP_NOTARIZE:-0}" != "1" ]]; then
  if [[ -n "${ASC_KEY_PATH:-}" && -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" ]]; then
    echo "==> Submitting DMG for Apple Notarization..."
    xcrun notarytool submit "$dmg_path" \
      --key "$ASC_KEY_PATH" \
      --key-id "$ASC_KEY_ID" \
      --issuer "$ASC_ISSUER_ID" \
      --wait
    echo "==> Stapling notarization ticket..."
    xcrun stapler staple "$dmg_path"
    xcrun stapler validate "$dmg_path"
  elif [[ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
    echo "==> Submitting DMG for Apple Notarization (keychain profile: $NOTARY_KEYCHAIN_PROFILE)..."
    xcrun notarytool submit "$dmg_path" \
      --keychain-profile "$NOTARY_KEYCHAIN_PROFILE" \
      --wait
    echo "==> Stapling notarization ticket..."
    xcrun stapler staple "$dmg_path"
    xcrun stapler validate "$dmg_path"
  else
    echo "warning: skipping notarization (set ASC_KEY_PATH/ASC_KEY_ID/ASC_ISSUER_ID or NOTARY_KEYCHAIN_PROFILE)" >&2
  fi
fi

(cd "$out_dir" && shasum -a 256 "$dmg_name" > "$(basename "$sha_path")")
echo "packaged: $dmg_path"
cat "$sha_path"
