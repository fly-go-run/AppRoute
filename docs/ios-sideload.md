# iOS 配套客户端编译与侧载指南

AppRoute iOS 客户端（`AppRouteiOS` + `PacketTunneliOS`）与 macOS / 软路由端共享同一套 Go V2 内核、规则集和 `.approute` 配置格式，提供：

- 基于 `NEPacketTunnelProvider` + gVisor 用户态 TCP/IP 协议栈（IPv4/IPv6 TUN）的全局 / 分流代理
- 内置 Tailscale / MagicDNS
- 按目标域名/CIDR 严格防泄漏（Fail-Closed）与按 Wi-Fi SSID 自动化按需连接
- 针对 iOS 50 MiB 扩展内存限制优化的默认 `GOMEMLIMIT` / `GOGC` 参数
- `.approute` 加密文件导入导出与 iCloud 端到端加密同步（Mac ↔ iPhone）

> **关于 iOS 平台限制**：受 Apple 平台机制限制，非企业 MDM 管理的普通 iOS 设备无法实现「按 App 身份分流」（按应用分流为 macOS 端专属能力）。iOS 端定位于与 macOS / 软路由共享配置和内核的轻量配套客户端。

---

## 环境要求

- macOS + Xcode（含 iOS 18+ SDK）
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) 与 Go 1.27+
- **Apple 开发者账号**（付费 Apple Developer Program 成员资格；iOS `PacketTunnel` Network Extension 权限不支持免费个人账号长期签名）

---

## 1. 配置本地签名与 Bundle ID

在仓库根目录配置 `Config/Local.xcconfig`（不会提交到 Git）：

```sh
cp Config/Local.xcconfig.example Config/Local.xcconfig
# 填入你的 DEVELOPMENT_TEAM 和 APPROUTE_BUNDLE_PREFIX
```

构建脚本会自动将 `AppRouteiOS`、`PacketTunneliOS`、App Group（`group.<prefix>.AppRoute.iOS`）与 iCloud 容器（`iCloud.<prefix>.AppRoute`）同步为你的自定义前缀。

---

## 2. 编译并安装到 iPhone

### 方式 A：通过 Xcode 直接运行（最简单）

```sh
xcodegen generate
open AppRoute.xcodeproj
```

1. 将 iPhone 通过 USB 连接到 Mac，并在 iPhone 上开启 **设置 → 隐私与安全性 → 开发者模式**；
2. 在 Xcode 顶部选择 Scheme `AppRouteiOS` 和你的真机设备；
3. 按 `⌘R` 自动签名编译并安装；
4. 首次安装后在 iPhone **设置 → 通用 → VPN 与设备管理** 中信任你的开发者证书。

### 方式 B：命令行编译（含无签名验证）

```sh
# 无签名编译检查（验证 Go iOS 内核与 Swift 编译）
APPROUTE_UNSIGNED=1 scripts/build-ios.sh

# Release 签名编译
CONFIGURATION=Release scripts/build-ios.sh
```

---

## 3. 从 macOS 同步配置到 iPhone

- **离线文件同步（无需 iCloud）**：在 macOS 端打开 **设置 → 通用 → 配置 → 导出…**，生成加密的 `.approute` 文件，通过隔空投送（AirDrop）或文件 App 发送到 iPhone 并用 AppRoute 打开即可一键导入。
- **iCloud 端到端加密同步**：当 macOS 与 iOS 端使用同一个开发者账号和同一个 `APPROUTE_BUNDLE_PREFIX` 编译时，双方自动共享同一 iCloud 容器与 iCloud Keychain 同步密钥。
