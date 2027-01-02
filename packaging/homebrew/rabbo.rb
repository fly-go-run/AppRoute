cask "rabbo" do
  version "0.2.1"
  sha256 "89fb05ac5b2201596933509f7ea6b7473ecdfb4c235a8580ef92010e1f93a020"

  url "https://github.com/fly-go-run/Rabbo/releases/download/v#{version}/Rabbo-#{version}-arm64.dmg"
  name "Rabbo"
  desc "Native per-app proxy with fail-closed strict mode and explainable routing"
  homepage "https://rabbo.recodex.top/"

  livecheck do
    url :url
    strategy :github_latest
  end

  conflicts_with cask: "approute"
  depends_on arch: :arm64
  depends_on macos: :sequoia

  app "Rabbo.app"
  binary "#{appdir}/Rabbo.app/Contents/Helpers/rabbo"

  zap trash: [
    "/Library/Application Support/Rabbo",
    "~/Library/Application Support/Rabbo",
    "~/Library/Preferences/top.recodex.Rabbo.plist",
  ]

  caveats <<~EOS
    Rabbo uses a macOS Network Extension (System Extension).
    1. Open Rabbo from /Applications and click "激活…" (Activate).
    2. Approve Rabbo in System Settings -> General -> Login Items & Extensions -> Network Extensions.
    3. Before uninstalling, open Rabbo -> Settings -> Advanced -> Remove System Extension.
  EOS
end
