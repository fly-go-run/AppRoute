# AppRoute

[简体中文](README.md) | English · [Website](https://approute.recodex.top) · [Releases](https://github.com/fly-go-run/AppRoute/releases/latest)

> **Native macOS per-app proxy with fail-closed strict mode and explainable routing.**

A native SwiftUI macOS proxy client built on `NETransparentProxyProvider` that identifies the originating app and code signature of every connection at the OS layer — paired with a **Linux / OpenWrt router daemon (`approuted`)** and an **iOS companion app** sharing the same clean-room, GPL-free Go core and encrypted `.approute` configuration format.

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

## Download & Install

### Homebrew (Recommended)

```sh
brew install --cask fly-go-run/tap/approute
```

### Manual Download

Download the latest release from [GitHub Releases](https://github.com/fly-go-run/AppRoute/releases/latest):

- **macOS** (Apple Silicon, macOS 15.0+): download the notarized `AppRoute-<version>-arm64.dmg` and drag `AppRoute.app` into **`/Applications`** (macOS `sysextd` requires the system extension host to live in `/Applications`).
  - **First-time activation**: open AppRoute, click **Activate…**, and allow AppRoute in **System Settings → General → Login Items & Extensions → Network Extensions**; then import a subscription, Clash YAML, or share links and flip the main switch.
  - **Uninstall**: remove the network extension first under **Settings → Advanced → System Extension → Remove…**, then delete the app or run `brew uninstall --cask approute` (details in [SECURITY.md](SECURITY.md)).
- **Linux / OpenWrt Router**: download `approuted-linux-amd64` or `approuted-linux-arm64`; see [deploy/linux/README.md](deploy/linux/README.md).
- **iOS Companion App**: self-signing and sideloading instructions are in [docs/ios-sideload.md](docs/ios-sideload.md).

## Why AppRoute

| Dimension | AppRoute | Clash Verge / Mihomo Party | Surge (macOS) |
|---|---|---|---|
| **License** | MIT main repo + GPL-free core | GPL-3.0 | Proprietary |
| **UI** | Native SwiftUI / AppKit (zero third-party deps) | Tauri / Electron + Web UI | Native AppKit / SwiftUI |
| **Interception** | `NETransparentProxyProvider` (OS app & code signature) | TUN / System Proxy + process lookup | TUN / Enhanced Mode / Gateway |
| **Per-App Fail-Closed** | Native strict mode (never falls back to direct) | Manual rule combinations | Supported |
| **Explainability** | Built-in `App → Rule → Group → Node` inspector & route preview | Rule & node name only | Full request diagnostics |
| **Built-in Tailscale** | Native `tsnet` (loopback forwarding & stay-online when proxy is off) | External setup | External setup |
| **Multi-Platform** | macOS + Linux/OpenWrt + iOS sharing `.approute` | Win / Mac / Linux | macOS / iOS / tvOS |

**Key capabilities**:
- **Per-app policies & fail-closed strict mode**: assign Follow Default / Proxy / Direct / Block to any app bundle or CLI path pattern. With Strict Mode enabled, connections never fall back to direct during node failures, core restarts, or network switches (except local LAN ranges).
- **Split AI & per-service routing**: built-in independent groups for **Claude, OpenAI, Gemini, Other Foreign AI, Domestic AI**, Streaming, Telegram, Google, Microsoft, and Apple — working across both desktop apps and browser tabs so you can pin Claude to US and OpenAI to Japan in one click.
- **Explainable routing & route preview**: inspect the full decision chain for any connection, or preview where any domain/IP will route before making a request.
- **Enhanced mode & loopback mixed proxy**: optional `NEDNSProxyProvider` (Fake-IP DNS) enhanced mode plus a `127.0.0.1`-only HTTP/SOCKS5 mixed listener (default `7890`) with one-click shell export.
- **Clean GPL-free core**: independent dispatcher, policy groups, rule sets, and protocol adapters, continuously verified in CI via `scripts/license-gate.sh` to keep GPL / LGPL / AGPL out of the dependency closure.

## Protocol & Config Support

| Category | Supported |
|---|---|
| **Outbounds** | VLESS (Vision / Reality), Hysteria 2 (Salamander / port hopping), Trojan, Shadowsocks (incl. SS-2022), VMess, TUIC v5, AnyTLS, SOCKS5, HTTP, Tailscale (`tsnet`) |
| **Transports & Chaining** | TCP, WebSocket, XHTTP (VLESS); two-hop proxy chaining (`dialer-proxy`) |
| **Import Formats** | Clash YAML (proxies, providers, groups & rules), sing-box JSON subscriptions, Base64 subscriptions & text blocks, standard & Shadowrocket share links (`vless://` `vmess://` `hy2://` `ss://` `trojan://` `tuic://` `anytls://` `socks://` `sub://`), encrypted `.approute` backups |
| **Rule Sets** | Bundled offline snapshots + weekly auto-updated [approute-rules](https://github.com/fly-go-run/approute-rules) (MIT / official sources), plus custom URLs (`text` / `yaml` / `mrs`) |

> Unsupported options (such as WireGuard, gRPC, HTTPUpgrade, Shadowsocks plugins, or `smux`) are explicitly surfaced during import and in the node list rather than silently dropped.

## Building from Source

Requires Xcode (macOS 15+ SDK), [XcodeGen](https://github.com/yonaskolb/XcodeGen), and Go (`brew install xcodegen go`).

```sh
# Unsigned build and sample UI preview (no Apple Developer account required)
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
scripts/build-core.sh                     # Build macOS embedded Go core only
scripts/release-dmg.sh                    # Developer ID sign, notarize, and package DMG
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # Build iOS companion app
scripts/build-router.sh                   # Cross-compile Linux / OpenWrt router binaries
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
├── core/                # Go embedded C ABI, engine, TUN stack & router daemon (cmd/approuted)
├── V2/                  # GPL-free native Go proxy core (dispatch, rule sets, DNS, outbounds, groups)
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
