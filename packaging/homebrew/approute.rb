cask "approute" do
  version "0.1.0"
  sha256 :no_check # Replace with the SHA-256 from AppRoute-<version>-arm64.dmg.sha256 on release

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
