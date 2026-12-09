#!/bin/zsh
# Build, replace /Applications/AppRoute.app (system extensions only activate from /Applications), and open it.
set -euo pipefail
cd "${0:A:h}/.."
# The installed app is a Release build; CONFIGURATION=Debug scripts/install.sh installs a Debug build instead.
export CONFIGURATION="${CONFIGURATION:-Release}"
# sysextd only replaces an installed extension when its version changes, so every install gets a new build number.
scripts/build.sh CURRENT_PROJECT_VERSION="$(date +%Y%m%d%H%M)"
app_bundle=".build/Build/Products/$CONFIGURATION/AppRoute.app"
bundle_id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app_bundle/Contents/Info.plist" 2>/dev/null || echo "org.approute.AppRoute")
osascript -e "tell application id \"$bundle_id\" to quit" 2>/dev/null || true
# quit is asynchronous: if the old process is still running, `open` below only reactivates it and the new build never starts.
app_binary=/Applications/AppRoute.app/Contents/MacOS/AppRoute
for _ in {1..60}; do pgrep -xf "$app_binary" >/dev/null || break; sleep 0.5; done
if pgrep -xf "$app_binary" >/dev/null; then
  echo "AppRoute did not quit; quit it and rerun scripts/install.sh" >&2
  exit 1
fi
rm -rf /Applications/AppRoute.app
cp -R ".build/Build/Products/$CONFIGURATION/AppRoute.app" /Applications/
open -g /Applications/AppRoute.app   # -g: launch in the background, never steal focus from the owner
echo "installed: /Applications/AppRoute.app"
# Installation may replace the DNS proxy while macOS has a query in flight.
# Check the system resolver with a deadline; never sudo or restart the app here.
if ! /usr/bin/python3 scripts/check-system-dns.py; then
  echo "installed, but DNS needs attention; follow the manual recovery hint above" >&2
fi
