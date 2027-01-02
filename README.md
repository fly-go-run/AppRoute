<p align="center">
  <img src="docs/images/icon.svg" width="88" alt="">
</p>

<h1 align="center">AppRoute</h1>

<p align="center">每个应用，各走各的线路。开源的代理客户端，支持 Mac、Android、iPhone 和 OpenWrt。</p>

<p align="center">
  <a href="https://github.com/fly-go-run/AppRoute/releases/download/v0.1.4/AppRoute-0.1.4-arm64.dmg"><b>下载 Mac 版</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/AppRoute-Android-0.3.8-arm64.apk"><b>下载 Android 版</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://approute.recodex.top/">官网</a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://approute.recodex.top/docs/">文档</a>
  &nbsp;&nbsp;&nbsp;
  <a href="README.en.md">English</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="AppRoute 概览，按出口节点列出各应用的流量" width="100%">
</picture>

## 功能

### 按应用分流

Mac 和 Android 按应用分流，普通 iPhone 按域名或 IP 分流，OpenWrt 按设备分流。

浏览器走香港，终端里的 git 走日本，微信直连。每个应用可以走代理、直连或拦截，命令行工具也能单独设置。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/apps-dark.png">
  <img src="docs/images/apps-light.png" alt="应用列表和 Google Chrome 的联网方式" width="100%">
</picture>

### 每条连接的去向

选中一条连接，依次看到发起它的应用、命中的规则、策略组和节点。还没发生的访问，输入域名就能试算。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/connections-dark.png">
  <img src="docs/images/connections-light.png" alt="连接列表，右侧是一条连接经过的规则、策略组和节点" width="100%">
</picture>

### 严格模式

给应用指定的节点断开后，默认改走直连。打开严格模式，这个应用就会断网，直到节点恢复。局域网地址除外，见[安全说明](SECURITY.md)。

### 其他

- 导入 Clash 订阅和分享链接，事先列出不支持的协议和选项
- 用加密的 `.approute` 文件在设备之间迁移节点和规则
- 内置 [Tailscale](rust-tailnet/README.md)
- [自定义模块](docs/route-modules.md)，支持分流规则、HTTP 改写、定时任务和面板

## 安装

| 平台 | 要求 | 获取方式 |
| --- | --- | --- |
| Mac | macOS 15 或更高版本，Apple 芯片 | [DMG 0.1.4](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.4/AppRoute-0.1.4-arm64.dmg)，已通过 Apple 公证 |
| Android | Android 10 或更高版本，ARM64 | [APK 0.3.8](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/AppRoute-Android-0.3.8-arm64.apk)，[安装说明](Android/README.md) |
| Linux、OpenWrt | ARM64 或 AMD64 | [ARM64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/approuted-rs-linux-arm64)、[AMD64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/approuted-rs-linux-amd64)，[部署指南](deploy/linux/README.md) |
| iPhone | iOS 18 或更高版本 | [自行构建和签名](docs/ios-sideload.md) |

Mac 版也可以用 Homebrew 安装：

```sh
brew install --cask fly-go-run/tap/approute
```

第一次打开时点「激活…」，再到「系统设置 → 通用 → 登录项与扩展 → 网络扩展」里允许 AppRoute。AppRoute 不提供节点，需要添加自己的节点或订阅。完整步骤见[快速上手](https://approute.recodex.top/docs/start/)，其他疑问见[常见问题](https://approute.recodex.top/docs/faq/)。

<p>
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/android-dark.png"><img src="docs/images/android-light.png" width="30%" alt="Android 概览"></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/android-nodes-dark.png"><img src="docs/images/android-nodes-light.png" width="30%" alt="Android 节点"></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/android-apps-dark.png"><img src="docs/images/android-apps-light.png" width="30%" alt="Android 应用"></picture>
</p>

## 协议和配置

| 类型 | 当前源码支持 |
| --- | --- |
| 出站 | VLESS（含 REALITY、Vision）、Hysteria 2、Trojan、Shadowsocks（含 SS-2022）、VMess AEAD、TUIC v5、AnyTLS、SOCKS5、HTTP CONNECT |
| 传输 | TCP、WebSocket、gRPC（VLESS、Trojan、VMess）和 XHTTP（VLESS），组合限制见 [Rust 内核文档](rust-core/README.md) |
| 导入 | Clash YAML、Base64 订阅、分享链接及加密的 `.approute` 备份。部分字段和协议选项有兼容性限制 |
| 规则 | 内置 [approute-rules](https://github.com/fly-go-run/approute-rules) 离线快照，支持远程更新和自定义来源 |

## 从源码构建

需要 Xcode（macOS 15+ SDK）、[XcodeGen](https://github.com/yonaskolb/XcodeGen) 和用 rustup 安装的 Rust（`brew install xcodegen rustup`）。内置 Tailscale 的 Rust 模块使用固定的 1.96.1 工具链，见 [rust-tailnet/README.md](rust-tailnet/README.md)。Go（`brew install go`）只在运行 Tailscale 端到端测试时需要。

```sh
# 无签名编译与示例数据预览（无需 Apple 开发者账号）
rustup toolchain install 1.96.1 --profile minimal
APPROUTE_UNSIGNED=1 scripts/build.sh
open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample -ApplePersistenceIgnoreState YES
```

<details>
<summary>本地签名安装、其他平台构建与测试命令</summary>

激活 macOS System Extension 需要付费 Apple Developer Program 成员资格。复制签名模板后填入你自己的 `DEVELOPMENT_TEAM` 和 `APPROUTE_BUNDLE_PREFIX`（`Config/Local.xcconfig` 已在 `.gitignore` 中）：

```sh
cp Config/Local.xcconfig.example Config/Local.xcconfig
scripts/build.sh
scripts/install.sh
```

其他常用目标：

```sh
scripts/build-core.sh                 # 编译 macOS 扩展使用的 Rust 代理内核和 Tailscale 静态库
scripts/test-rust-macos.sh            # 在本机临时组网中测试，不改变系统代理
scripts/release-dmg.sh                # Developer ID 签名、公证并打包 DMG
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # 构建 iOS 客户端
scripts/build-android.sh              # 构建 Android 客户端，见 Android/README.md
scripts/build-rust-core.sh router arm64   # 交叉编译 Rust 版软路由守护进程
scripts/build-router.sh               # 交叉编译 Rust 版 Linux / OpenWrt 软路由二进制
```

测试与许可证检查步骤详见 [CONTRIBUTING.md](CONTRIBUTING.md)；Homebrew Cask 配方位于 [packaging/homebrew/approute.rb](packaging/homebrew/approute.rb)。

</details>

## 项目结构

```text
AppRoute/
├── App/                 # macOS SwiftUI / AppKit 客户端
├── TransparentProxy/    # macOS Network Extension (NETransparentProxyProvider + NEDNSProxyProvider)
├── Shared/              # 多端共享 Swift 模型与标识符
├── iOS/                 # iOS 客户端 (AppRouteiOS + PacketTunneliOS)
├── Android/             # Android 客户端 (Kotlin + VpnService)
├── rust-core/           # 各端代理内核、C 接口、JNI、Rust 软路由守护进程和联调测试
├── rust-tailnet/        # 内置 Tailscale 的 Rust 后端（tailscale-rs）
├── Config/              # XcodeGen 共享与本地签名配置模板
├── Tests/               # Swift 单元测试
├── deploy/linux/        # 通用 Linux / OpenWrt 部署脚本与示例配置
└── project.yml          # XcodeGen 工程描述（勿手动编辑 .xcodeproj）
```

## 文档与许可证

- 安全模型、隐私边界与卸载清理：[SECURITY.md](SECURITY.md)
- 贡献约定与测试检查：[CONTRIBUTING.md](CONTRIBUTING.md)
- 第三方依赖与许可清单：[THIRD_PARTY.md](THIRD_PARTY.md)

AppRoute 采用 **[MIT 许可证](LICENSE)** 开源。第三方依赖及内置数据保留[各自的许可条款](THIRD_PARTY.md)。
