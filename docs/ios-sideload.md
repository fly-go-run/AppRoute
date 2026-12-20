# iOS 配套客户端编译与侧载指南

AppRoute iOS 从 0.1.2 开始默认将 Rust 内核静态链接到 `PacketTunneliOS`。应用名称、Bundle ID、VPN 扩展标识、App Group 和 iCloud 容器沿用原版。升级时使用原来的签名团队和前缀，直接覆盖安装，保留手机上的 AppRoute。

- 支持 IPv4 / IPv6 隧道、分流规则、严格目的地、按需连接和加密配置导入。
- 首次读取旧配置时，应用在原共享容器内保留一份受文件保护的快照。加载失败时暂停写入，避免用空配置覆盖节点和订阅。
- 旧手动链接中的 TLS 例外只对与快照匹配的 Hysteria2 和 AnyTLS 链接生效。REALITY 链接使用原公钥验证，浏览器指纹提示不改变内核的握手实现。混合列表中的不兼容节点会显示跳过数量，原始配置不变。
- 内置 Tailscale 使用 Rust 版 tailscale-rs。它的节点身份与 2026-12-18 之前的 Go tsnet 版互相独立，从旧版升级后需要重新登录。断开 AppRoute，在「设置 → Tailscale」开启并设置设备名，回到概览连接，再到同一页面登录。首次登录需在浏览器授权，部分网络还需管理员批准。
- 使用完整 MagicDNS 域名（如 `nas.example.ts.net`）或设备的 Tailscale IP 访问服务。「仅 Tailscale」可在没有代理节点时启动，跳过节点、订阅和外部规则集加载，其余流量直连，严格目的地仍受限。关闭 VPN 会停止内置节点，保留登录身份。要注销，请在连接时选择「退出登录」。
- 节点身份保存在 App Group 的 `core-home/tailscale-rust`（Go 版为 `core-home/tailscale`），不随 iCloud 配置同步。移动端不发布入口端口、子网路由或出口节点。

> **分流范围**　普通 iOS 设备使用域名和 IP 等目的地规则。macOS 的应用签名和 Android 的应用选择规则不会在 iOS 上自动生效。

---

## 环境要求

- macOS + Xcode（含 iOS 18+ SDK）
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) 与 Rust 工具链。首次构建执行 `rustup target add aarch64-apple-ios` 和 `rustup target add --toolchain 1.96.1 aarch64-apple-ios`（内置 Tailscale 的 Rust 模块使用 1.96.1）。只有 Go 内核构建需要 Go 1.27.2 或兼容的更新版。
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
# 无签名编译检查（验证 Rust iOS 内核与 Swift 编译）
APPROUTE_UNSIGNED=1 scripts/build-ios.sh

# Release 签名编译
CONFIGURATION=Release scripts/build-ios.sh

# 可选，使用原 Go 内核和同一应用标识
CONFIGURATION=Release scripts/build-ios.sh APPROUTE_IOS_CORE=
```

---

## 3. 从 macOS 同步配置到 iPhone

- **离线文件同步（无需 iCloud）**：在 macOS 端打开 **设置 → 通用 → 配置 → 导出…**，生成加密的 `.approute` 文件，通过隔空投送（AirDrop）或文件 App 发送到 iPhone 并用 AppRoute 打开即可一键导入。
- **iCloud 端到端加密同步**：当 macOS 与 iOS 端使用同一个开发者账号和同一个 `APPROUTE_BUNDLE_PREFIX` 编译时，双方自动共享同一 iCloud 容器与 iCloud Keychain 同步密钥。
