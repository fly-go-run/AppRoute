cask "approute" do
  version "0.1.2"
  sha256 "19215578020ed294b2bc42bffaaeba049d7d85d27ccdc9ca433ffa6e87e4d277"

  url "https://github.com/fly-go-run/AppRoute/releases/download/v#{version}/AppRoute-#{version}-arm64.dmg"
  name "AppRoute"
  desc "Native per-app proxy with fail-closed strict mode and explainable routing"
  homepage "https://approute.recodex.top/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: :sequoia

  app "AppRoute.app"

  zap trash: [
    "/Library/Application Support/AppRoute",
    "~/Library/Application Support/AppRoute",
    "~/Library/Preferences/org.approute.AppRoute.plist",
  ]

  caveats <<~EOS
    AppRoute uses a macOS Network Extension (System Extension).
    1. Open AppRoute from /Applications and click "激活…" (Activate).
    2. Approve AppRoute in System Settings -> General -> Login Items & Extensions -> Network Extensions.
    3. Before uninstalling, open AppRoute -> Settings -> Advanced -> Remove System Extension.
  EOS
end
