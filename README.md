# AppRoute

简体中文 | [English](README.en.md) · [官网](https://approute.recodex.top/) · [使用文档](https://approute.recodex.top/docs/) · [性能实测](https://approute.recodex.top/docs/benchmarks/) · [Releases](https://github.com/fly-go-run/AppRoute/releases/latest)

**按应用、域名或设备选择网络出口。** 让浏览器走代理、网银直连，也可以拦截指定应用。在 Mac 上选中一条连接，就能看到发起它的应用、命中的规则和最终节点。

[平台分流对照](https://approute.recodex.top/docs/choose/) · [Rust 内核架构](https://approute.recodex.top/docs/architecture/) · [连接诊断](https://approute.recodex.top/docs/inspect/)

## 选择平台

| 平台 | 适合的用法 | 获取方式 |
| --- | --- | --- |
| macOS 15+ · Apple Silicon | 按应用签名或命令行路径分流，查看路由决策 | [公证版 DMG 0.1.2](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/AppRoute-0.1.2-arm64.dmg) 或 Homebrew |
| iOS 18+ | 在 iPhone 上用域名和 IP 规则分流，支持按需连接 | [自行签名与安装](docs/ios-sideload.md) |
| Android 10+ · ARM64 | 通过 VpnService 按应用分流，无需 root | [APK 0.3.7](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/AppRoute-Android-0.3.7-arm64.apk) · [安装说明](Android/README.md) |
| Linux / OpenWrt · ARM64、AMD64 | 在网关按局域网设备分流，管理 DNS、TCP 和 UDP | Rust [ARM64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-rs-linux-arm64) · [AMD64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-rs-linux-amd64) <br> Go [ARM64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-linux-arm64) · [AMD64](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.2/approuted-linux-amd64) |

[v0.1.2 发布说明与 SHA-256 校验文件](https://github.com/fly-go-run/AppRoute/releases/tag/v0.1.2) · [路由器部署指南](deploy/linux/README.md)

**Android 升级提醒**　旧调试包与正式包签名不同。请先导出加密配置并保存到应用外，再卸载调试包、安装正式 APK 并导入配置。

<p align="center">
  <img src="docs/images/overview-light.png" alt="AppRoute 概览页" width="100%" />
</p>

<details>
<summary>更多界面截图（按应用分流 / 实时连接与决策链 / 节点管理）</summary>

<br />

**按应用分流与严格模式**
<img src="docs/images/apps-light.png" alt="AppRoute 按应用分流与严格模式" width="100%" />

**实时连接与可解释决策链**
<img src="docs/images/connections-light.png" alt="AppRoute 实时连接与可解释决策链" width="100%" />

**节点磁贴与订阅管理**
<img src="docs/images/nodes-light.png" alt="AppRoute 节点磁贴与订阅管理" width="100%" />

</details>

### Android · 概览、节点与应用策略

<p>
  <img src="docs/images/android-light.png" width="30%" alt="Android · 概览" />
  <img src="docs/images/android-nodes-light.png" width="30%" alt="Android · 节点" />
  <img src="docs/images/android-apps-light.png" width="30%" alt="Android · 应用" />
</p>

## 在 Mac 上安装

```sh
brew install --cask fly-go-run/tap/approute
```

也可以从 [Releases](https://github.com/fly-go-run/AppRoute/releases/latest) 下载 DMG，把 AppRoute 拖入「应用程序」。首次启动时点击「激活」，在「系统设置 → 通用 → 登录项与扩展 → 网络扩展」中允许 AppRoute。导入订阅或分享链接后，选择节点并连接。卸载前先在应用的「设置 → 高级」移除系统扩展，详见[清理说明](SECURITY.md)。

## 分流与连接诊断

- **按应用和服务选择出口**　macOS 使用系统透明代理扩展识别应用。可以给浏览器设默认节点，再单独指定 AI 服务、流媒体或即时通信的出口。严格模式下，受保护的连接在代理不可用时会被阻断。局域网例外见[安全说明](SECURITY.md)。
- **检查一次连接**　在 Mac 的连接列表中查看应用、规则、策略组和节点。还可以在发起请求前输入域名或 IP 试算，排查为什么走了某条线路。
- **跨设备使用配置**　客户端可导入和导出 `.approute` 配置。普通 iOS 设备按目的地分流，无法沿用 Mac 的应用身份规则。内置 [Tailscale](rust-tailnet/README.md) 使用独立设备身份，从旧版 tsnet 迁移后需重新登录。
- **自定义模块**　macOS、iOS 和 Android 支持分流规则、作用域内的 HTTP 改写、定时任务与面板。查看[使用说明](docs/route-modules.md)和[示例](docs/examples/)后再启用可信模块。

## 协议和配置

| 类型 | 当前源码支持 |
| --- | --- |
| 出站 | VLESS（含 REALITY、Vision）、Hysteria 2、Trojan、Shadowsocks（含 SS-2022）、VMess AEAD、TUIC v5、AnyTLS、SOCKS5、HTTP CONNECT |
| 传输 | TCP、WebSocket、gRPC（VLESS、Trojan、VMess）和 XHTTP（VLESS），组合限制见 [Rust 内核文档](rust-core/README.md) |
| 导入 | Clash YAML、Base64 订阅、分享链接及加密的 `.approute` 备份。部分字段和协议选项有兼容性限制 |
| 规则 | 内置 [approute-rules](https://github.com/fly-go-run/approute-rules) 离线快照，支持远程更新和自定义来源 |

## 从源码构建

需要 Xcode（macOS 15+ SDK）、[XcodeGen](https://github.com/yonaskolb/XcodeGen) 和用 rustup 安装的 Rust（`brew install xcodegen rustup`）。内置 Tailscale 的 Rust 模块使用固定的 1.96.1 工具链，见 [rust-tailnet/README.md](rust-tailnet/README.md)。Go（`brew install go`）只在构建 Go 版内核或运行 Tailscale 端到端测试时需要。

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
scripts/build.sh APPROUTE_MACOS_CORE=APPROUTE_GO_CORE  # 回退到 Go/V2
scripts/release-dmg.sh                # Developer ID 签名、公证并打包 DMG
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # 构建 iOS 客户端
scripts/build-android.sh              # 构建 Android 客户端，见 Android/README.md
scripts/build-rust-core.sh router arm64   # 交叉编译 Rust 版软路由守护进程
scripts/build-router.sh               # 交叉编译 Go/V2 版 Linux / OpenWrt 软路由二进制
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
├── core/                # 旧版 Go 嵌入式 C ABI、引擎、TUN 栈与软路由守护进程 (cmd/approuted)
├── V2/                  # 旧版无 GPL 的 Go 代理内核（分发、规则集、DNS、出站协议、策略组）
├── Config/              # XcodeGen 共享与本地签名配置模板
├── Tests/               # Swift 单元测试
├── deploy/linux/        # 通用 Linux / OpenWrt 部署脚本与示例配置
└── project.yml          # XcodeGen 工程描述（勿手动编辑 .xcodeproj）
```

## 文档与许可证

- 安全模型、隐私边界与卸载清理：[SECURITY.md](SECURITY.md)
- 贡献约定与测试检查：[CONTRIBUTING.md](CONTRIBUTING.md)
- 第三方依赖与许可清单：[THIRD_PARTY.md](THIRD_PARTY.md)

本项目原创代码采用 **[MIT License](LICENSE)** 开源。仓内少量基于 `XTLS/Xray-core` 改编并显式标注声明的协议适配文件保留上游 **MPL-2.0** 文件级许可，详见 [THIRD_PARTY.md](THIRD_PARTY.md)。
