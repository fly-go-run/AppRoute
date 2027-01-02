<p align="center">
  <img src="docs/images/icon.svg" width="88" alt="">
</p>

<h1 align="center">AppRoute</h1>

<p align="center">An open-source proxy client that routes by app, for Mac, Android, iPhone and OpenWrt.</p>

<p align="center">
  <a href="https://github.com/fly-go-run/AppRoute/releases/download/v0.1.5/AppRoute-0.1.5-arm64.dmg"><b>Download for Mac</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://github.com/fly-go-run/AppRoute/releases/download/v0.1.5/AppRoute-Android-0.3.9-arm64.apk"><b>Download for Android</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://approute.recodex.top/en/">Website</a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://approute.recodex.top/en/docs/">Docs</a>
  &nbsp;&nbsp;&nbsp;
  <a href="README.md">简体中文</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/en/overview-dark.png">
  <img src="docs/images/en/overview-light.png" alt="AppRoute overview with app traffic grouped by exit node" width="100%">
</picture>

Screenshots are translated. The app itself is in Simplified Chinese, see [button names](https://approute.recodex.top/en/docs/start/#s5).

## Features

### Routing by app

Send your browser through Hong Kong and git through Japan, and keep chat direct. This works on Mac and Android, for command-line tools too. A standard iPhone routes by domain or IP address, and OpenWrt routes by device.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/en/apps-dark.png">
  <img src="docs/images/en/apps-light.png" alt="App list and the network policy for Google Chrome" width="100%">
</picture>

### Where each connection went

Select a connection to see the app that opened it, the rule it matched, the policy group and the node. Type a domain to preview a route before you visit it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/en/connections-dark.png">
  <img src="docs/images/en/connections-light.png" alt="Connection list with the rule, group and node for one connection" width="100%">
</picture>

### Strict mode

When the node you picked for an app goes down, the app moves to another working node by default, or to a direct connection if none is left. In strict mode it goes offline until its own node is back. Local network addresses are an exception, see [Security](SECURITY.en.md).

### Also included

- Clash subscriptions and share links
- Encrypted `.approute` files to move nodes and rules between devices
- Built-in [Tailscale](rust-tailnet/README.md)
- [Custom modules](docs/route-modules.md) for routing rules, HTTP rewrites, schedules and panels

## Install

| Platform | Requirements | Get it |
| --- | --- | --- |
| Mac | macOS 15 or later, Apple silicon | [DMG 0.1.5](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.5/AppRoute-0.1.5-arm64.dmg) |
| Android | Android 10 or later, ARM64 | [APK 0.3.9](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.5/AppRoute-Android-0.3.9-arm64.apk), [guide](https://approute.recodex.top/en/docs/android/) |
| Linux, OpenWrt | ARM64 or AMD64 | [ARM64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.5/approuted-rs-linux-arm64), [AMD64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.5/approuted-rs-linux-amd64), [setup guide](https://approute.recodex.top/en/docs/router/) |
| iPhone | iOS 18 or later | [Build and sign it yourself](https://approute.recodex.top/en/docs/ios/) |

You can also install the Mac app with Homebrew:

```sh
brew install --cask fly-go-run/tap/approute
```

On first launch, click **Activate**, then allow AppRoute in System Settings → General → Login Items & Extensions → Network Extensions. You need your own node or subscription. See the [quick start](https://approute.recodex.top/en/docs/start/) for every step.

## Protocols

| | |
| --- | --- |
| Proxies | VLESS (REALITY, Vision), Hysteria 2, Trojan, Shadowsocks (including SS-2022), VMess, TUIC v5, AnyTLS, SOCKS5, HTTP |
| Transports | TCP, WebSocket, gRPC, XHTTP |
| Imports | Clash YAML, Base64 subscriptions, share links, `.approute` backups |
| Rules | Built-in [approute-rules](https://github.com/fly-go-run/approute-rules), with remote updates and custom sets |

See the [Rust engine](rust-core/README.md) for supported combinations.

## Building from source

You need Xcode, [XcodeGen](https://github.com/yonaskolb/XcodeGen) and rustup. These commands work without an Apple developer account and open the app with sample data.

```sh
brew install xcodegen rustup
rustup toolchain install 1.96.1 --profile minimal
APPROUTE_UNSIGNED=1 scripts/build.sh
open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample -ApplePersistenceIgnoreState YES
```

Signed installs, other platforms and tests are covered in [CONTRIBUTING.en.md](CONTRIBUTING.en.md).

## License

[MIT](LICENSE). Third-party components are listed in [THIRD_PARTY.md](THIRD_PARTY.md). For privacy and vulnerability reports, see [SECURITY.en.md](SECURITY.en.md).
