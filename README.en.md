<p align="center">
  <img src="docs/images/icon.svg" width="88" alt="">
</p>

<h1 align="center">AppRoute</h1>

<p align="center">Give every app its own route. An open-source proxy client for Mac, Android, iPhone and OpenWrt.</p>

<p align="center">
  <a href="https://github.com/fly-go-run/AppRoute/releases/download/v0.1.4/AppRoute-0.1.4-arm64.dmg"><b>Download for Mac</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/AppRoute-Android-0.3.8-arm64.apk"><b>Download for Android</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://approute.recodex.top/en/">Website</a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://approute.recodex.top/en/docs/">Docs</a>
  &nbsp;&nbsp;&nbsp;
  <a href="README.md">简体中文</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="AppRoute overview with app traffic grouped by exit node" width="100%">
</picture>

The interface is currently in Simplified Chinese.

## Features

### Routing by app

Route by app on Mac and Android, by domain or IP address on a standard iPhone, or by device on OpenWrt.

Send your browser through Hong Kong and git through Japan, and keep chat direct. Each app can use a proxy, connect directly or be blocked. Command-line tools can have their own setting too.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/apps-dark.png">
  <img src="docs/images/apps-light.png" alt="App list and the network policy for Google Chrome" width="100%">
</picture>

### Where each connection went

Select a connection to see the app that opened it, the rule it matched, the policy group and the node. Type a domain to preview a route before you visit it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/connections-dark.png">
  <img src="docs/images/connections-light.png" alt="Connection list with the rule, group and node for one connection" width="100%">
</picture>

### Strict mode

When the node you picked for an app goes down, the app falls back to a direct connection by default. In strict mode it goes offline until the node is back. Local network addresses are an exception, see [Security](SECURITY.md).

### Also included

- Clash subscriptions and share links, with unsupported protocols and options listed before import
- Encrypted `.approute` files to move nodes and rules between devices
- Built-in [Tailscale](rust-tailnet/README.md)
- [Custom modules](docs/route-modules.md) for routing rules, HTTP rewrites, schedules and panels

## Install

| Platform | Requirements | Get it |
| --- | --- | --- |
| Mac | macOS 15 or later, Apple silicon | [DMG 0.1.4](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.4/AppRoute-0.1.4-arm64.dmg), notarized by Apple |
| Android | Android 10 or later, ARM64 | [APK 0.3.8](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/AppRoute-Android-0.3.8-arm64.apk), [install guide](Android/README.md) |
| Linux, OpenWrt | ARM64 or AMD64 | [ARM64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/approuted-rs-linux-arm64), [AMD64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/approuted-rs-linux-amd64), [setup guide](deploy/linux/README.md) |
| iPhone | iOS 18 or later | [Build and sign it yourself](docs/ios-sideload.md) |

You can also install the Mac app with Homebrew:

```sh
brew install --cask fly-go-run/tap/approute
```

On first launch, click 激活… (Activate), then allow AppRoute in System Settings → General → Login Items & Extensions → Network Extensions. AppRoute does not come with nodes, so add your own node or subscription. See the [quick start](https://approute.recodex.top/en/docs/start/) for every step and the [FAQ](https://approute.recodex.top/en/docs/faq/) for other questions.

<p>
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/android-dark.png"><img src="docs/images/android-light.png" width="30%" alt="Android overview"></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/android-nodes-dark.png"><img src="docs/images/android-nodes-light.png" width="30%" alt="Android nodes"></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/android-apps-dark.png"><img src="docs/images/android-apps-light.png" width="30%" alt="Android apps"></picture>
</p>

## Protocols and configuration

| Category | Supported on main |
| --- | --- |
| Outbounds | VLESS including REALITY and Vision, Hysteria 2, Trojan, Shadowsocks including SS-2022, VMess AEAD, TUIC v5, AnyTLS, SOCKS5, HTTP CONNECT |
| Transports | TCP, WebSocket, gRPC for VLESS, Trojan and VMess, and XHTTP for VLESS. See [supported combinations](rust-core/README.md) |
| Imports | Clash YAML, Base64 subscriptions, share links and encrypted `.approute` backups. Some fields and protocol options have compatibility limits |
| Rules | Bundled [approute-rules](https://github.com/fly-go-run/approute-rules) snapshots, remote updates and custom sources |

## Building from Source

Requires Xcode (macOS 15+ SDK), [XcodeGen](https://github.com/yonaskolb/XcodeGen) and Rust installed with rustup (`brew install xcodegen rustup`). The Rust Tailscale module uses a pinned 1.96.1 toolchain, see [rust-tailnet/README.md](rust-tailnet/README.md). Go (`brew install go`) is needed only for the isolated Tailscale test peer.

```sh
# Unsigned build and sample UI preview (no Apple Developer account required)
rustup toolchain install 1.96.1 --profile minimal
APPROUTE_UNSIGNED=1 scripts/build.sh
open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample -ApplePersistenceIgnoreState YES
```

<details>
<summary>Signed local install, other platforms, and test commands</summary>

Activating a macOS System Extension requires a paid Apple Developer Program membership. Copy the local signing template and fill in your `DEVELOPMENT_TEAM` and `APPROUTE_BUNDLE_PREFIX` (`Config/Local.xcconfig` is gitignored):

```sh
cp Config/Local.xcconfig.example Config/Local.xcconfig
scripts/build.sh
scripts/install.sh
```

Other build targets:

```sh
scripts/build-core.sh                     # Build the Rust core and Tailscale archive for the macOS extension
scripts/test-rust-macos.sh                # Local test network, no system proxy changes
scripts/release-dmg.sh                    # Developer ID sign, notarize, and package DMG
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # Build iOS companion app
scripts/build-android.sh                  # Build the Android app, see Android/README.md
scripts/build-rust-core.sh router arm64   # Cross-compile the Rust router daemon
scripts/build-router.sh                   # Cross-compile the Rust Linux / OpenWrt router binaries
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for test and license-gate commands; the Homebrew Cask lives in [packaging/homebrew/approute.rb](packaging/homebrew/approute.rb).

</details>

## Repository Layout

```text
AppRoute/
├── App/                 # macOS SwiftUI / AppKit client
├── TransparentProxy/    # macOS Network Extension (NETransparentProxyProvider + NEDNSProxyProvider)
├── Shared/              # Cross-platform Swift models and identifiers
├── iOS/                 # iOS companion app (AppRouteiOS + PacketTunneliOS)
├── Android/             # Android app (Kotlin + VpnService)
├── rust-core/           # Proxy engine for every client, C ABI, JNI, Rust router daemon and integration tests
├── rust-tailnet/        # Rust backend of the built-in Tailscale (tailscale-rs)
├── Config/              # XcodeGen shared defaults and local signing template
├── Tests/               # Swift unit tests
├── deploy/linux/        # Generic Linux / OpenWrt deployment scripts and sample config
└── project.yml          # XcodeGen project definition (do not edit .xcodeproj by hand)
```

## Docs & License

- Security model, privacy boundaries & uninstall guide: [SECURITY.md](SECURITY.md)
- Contributing guidelines & test commands: [CONTRIBUTING.md](CONTRIBUTING.md)
- Third-party dependencies & licenses: [THIRD_PARTY.md](THIRD_PARTY.md)

AppRoute is licensed under the **[MIT License](LICENSE)**. Third-party dependencies and bundled data retain their [own licenses](THIRD_PARTY.md).
