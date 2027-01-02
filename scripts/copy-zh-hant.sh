#!/bin/zsh
# EN1: a build phase. Every Chinese variant shows the Simplified strings; the system would give a Traditional Chinese user English.
set -euo pipefail
resources="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH"
mkdir -p "$resources/zh-Hant.lproj"
cp -f "$resources/zh-Hans.lproj/Localizable.strings" "$resources/zh-Hant.lproj/Localizable.strings"
