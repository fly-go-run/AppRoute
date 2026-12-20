# AppRoute

[简体中文](README.md) | English · [Website](https://approute.recodex.top/en/) · [Documentation](https://approute.recodex.top/en/docs/) · [Benchmarks](https://approute.recodex.top/en/docs/benchmarks/) · [Releases](https://github.com/fly-go-run/AppRoute/releases/latest)

**Route traffic by app, destination or device.** Send your browser through a proxy, keep banking direct and block another app. On Mac, select a connection to see which app opened it, which rule matched and where the traffic went.

[Compare routing methods](https://approute.recodex.top/en/docs/choose/) · [Rust architecture](https://approute.recodex.top/en/docs/architecture/) · [Inspect a connection](https://approute.recodex.top/en/docs/inspect/)

## Choose your platform

| Platform | What you can do | Get AppRoute |
| --- | --- | --- |
| macOS 15+ · Apple Silicon | Route by app identity or executable path and inspect decisions | [Notarized DMG 0.1.2](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/AppRoute-0.1.2-arm64.dmg) or Homebrew |
| iOS 18+ | Route by domain or IP and connect on demand | [Build, sign and install](docs/ios-sideload.md) |
| Android 10+ · ARM64 | Route by app with VpnService, no root required | [APK 0.3.7](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/AppRoute-Android-0.3.7-arm64.apk) · [Install guide](Android/README.md) |
| Linux / OpenWrt · ARM64 and AMD64 | Manage DNS, TCP and UDP policies for LAN devices | Rust [ARM64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-rs-linux-arm64) · [AMD64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-rs-linux-amd64) <br> Go [ARM64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-linux-arm64) · [AMD64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-linux-amd64) |

[Release notes and SHA-256 files](https://github.com/fly-go-run/AppRoute/releases/tag/v0.1.2) · [Router setup](deploy/linux/README.md)

**Android upgrades** — Export your encrypted configuration before uninstalling a debug build. Its signing key differs from the official APK. Install the new APK and import your backup.

<p align="center">
  <img src="docs/images/overview-light.png" alt="AppRoute Overview" width="100%" />
</p>

<details>
<summary>More screenshots (Per-App Policies / Live Connections & Decision Chain / Nodes)</summary>

<br />

**Per-App Policies & Fail-Closed Strict Mode**
<img src="docs/images/apps-light.png" alt="AppRoute Per-App Policies & Strict Mode" width="100%" />

**Live Connections & Explainable Decision Chain**
<img src="docs/images/connections-light.png" alt="AppRoute Live Connections & Explainable Decision Chain" width="100%" />

**Nodes & Subscriptions**
<img src="docs/images/nodes-light.png" alt="AppRoute Nodes & Subscriptions" width="100%" />

</details>

### Android · Overview, nodes and app policies

<p>
  <img src="docs/images/android-light.png" width="30%" alt="Android · Overview" />
  <img src="docs/images/android-nodes-light.png" width="30%" alt="Android · Nodes" />
  <img src="docs/images/android-apps-light.png" width="30%" alt="Android · Apps" />
</p>

## Install on Mac

```sh
brew install --cask fly-go-run/tap/approute
```

You can also download the DMG from [Releases](https://github.com/fly-go-run/AppRoute/releases/latest) and drag AppRoute into Applications. Click **Activate** and allow AppRoute under System Settings → General → Login Items & Extensions → Network Extensions. Import a subscription or share link, select a node and connect. Before uninstalling, remove the system extension in Settings → Advanced. See [cleanup instructions](SECURITY.md).

## Routing and diagnostics

- **App and service policies.** The macOS transparent proxy extension identifies the originating app. Set a default route for your browser and pick separate exits for AI services, streaming or messaging. Strict mode blocks protected connections when the proxy is unavailable. See [local network exceptions](SECURITY.md).
- **Connection details.** On Mac, inspect the app, rule, policy group and exit node for a connection. Preview a domain or IP to check your rules before sending a request.
- **Configuration across devices.** Import and export `.approute` files. Standard iOS devices route by destination and cannot apply Mac app identity rules. Built-in [Tailscale](rust-tailnet/README.md) uses its own device identity. Sign in again when migrating from tsnet.
- **Custom modules.** macOS, iOS and Android support routing rules, scoped HTTP rewrites, schedules and panels. Review the [guide](docs/route-modules.md) and [examples](docs/examples/) before enabling trusted modules.

## Protocols and configuration

| Category | Supported on main |
| --- | --- |
| Outbounds | VLESS including REALITY and Vision, Hysteria 2, Trojan, Shadowsocks including SS-2022, VMess AEAD, TUIC v5, AnyTLS, SOCKS5, HTTP CONNECT |
| Transports | TCP, WebSocket, gRPC for VLESS, Trojan and VMess, and XHTTP for VLESS. See [supported combinations](rust-core/README.md) |
| Imports | Clash YAML, Base64 subscriptions, share links and encrypted `.approute` backups. Some fields and protocol options have compatibility limits |
| Rules | Bundled [approute-rules](https://github.com/fly-go-run/approute-rules) snapshots, remote updates and custom sources |

## Building from Source

Requires Xcode (macOS 15+ SDK), [XcodeGen](https://github.com/yonaskolb/XcodeGen) and Rust installed with rustup (`brew install xcodegen rustup`). The Rust Tailscale module uses a pinned 1.96.1 toolchain, see [rust-tailnet/README.md](rust-tailnet/README.md). Go (`brew install go`) is needed only for the Go core or the Tailscale end-to-end tests.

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
scripts/build.sh APPROUTE_MACOS_CORE=APPROUTE_GO_CORE  # Build with Go/V2
scripts/release-dmg.sh                    # Developer ID sign, notarize, and package DMG
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # Build iOS companion app
scripts/build-android.sh                  # Build the Android app, see Android/README.md
scripts/build-rust-core.sh router arm64   # Cross-compile the Rust router daemon
scripts/build-router.sh                   # Cross-compile the Go/V2 Linux / OpenWrt router binaries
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
├── core/                # Legacy Go embedded C ABI, engine, TUN stack & router daemon (cmd/approuted)
├── V2/                  # Legacy GPL-free Go proxy core (dispatch, rule sets, DNS, outbounds, groups)
├── Config/              # XcodeGen shared defaults and local signing template
├── Tests/               # Swift unit tests
├── deploy/linux/        # Generic Linux / OpenWrt deployment scripts and sample config
└── project.yml          # XcodeGen project definition (do not edit .xcodeproj by hand)
```

## Docs & License

- Security model, privacy boundaries & uninstall guide: [SECURITY.md](SECURITY.md)
- Contributing guidelines & test commands: [CONTRIBUTING.md](CONTRIBUTING.md)
- Third-party dependencies & licenses: [THIRD_PARTY.md](THIRD_PARTY.md)

Original code in this repository is licensed under the **[MIT License](LICENSE)**. A small set of protocol adapter files adapted from `XTLS/Xray-core` retain their upstream file-level **MPL-2.0** headers as documented in [THIRD_PARTY.md](THIRD_PARTY.md).
