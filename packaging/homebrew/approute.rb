cask "approute" do
  version "0.1.1"
  sha256 "afaa094d5a045894ac4c2b570d3c9be3dab6ebd4e61cbad3cb987d81cb9c1614"

  url "https://github.com/fly-go-run/AppRoute/releases/download/v#{version}/AppRoute-#{version}-arm64.dmg"
  name "AppRoute"
  desc "Native macOS proxy with per-app policies, fail-closed strict mode, and explainable routing"
  homepage "https://github.com/fly-go-run/AppRoute"

  depends_on macos: ">= :sequoia"
  depends_on arch: :arm64

  app "AppRoute.app"

  caveats <<~EOS
    AppRoute uses a macOS Network Extension (System Extension).
    1. Open AppRoute from /Applications and click "激活…" (Activate).
    2. Approve AppRoute in System Settings -> General -> Login Items & Extensions -> Network Extensions.
    3. Before uninstalling, open AppRoute -> Settings -> Advanced -> Remove System Extension.
  EOS

  zap trash: [
    "/Library/Application Support/AppRoute",
    "~/Library/Application Support/AppRoute",
    "~/Library/Preferences/org.approute.AppRoute.plist",
  ]
end
