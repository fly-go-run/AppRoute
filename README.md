# AppRoute

简体中文 | [English](README.en.md) · [官网](https://approute.recodex.top) · [Releases](https://github.com/fly-go-run/AppRoute/releases/latest)

> **Native macOS per-app proxy with fail-closed strict mode and explainable routing.**

原生 SwiftUI 编写的 macOS 代理客户端，依托系统透明代理扩展在连接层直接识别每个流量的来源应用与签名；配套共享同一套无 GPL 原生 Go 内核与 `.approute` 配置格式的 **Linux / OpenWrt 软路由（`approuted`）** 与 **iOS 客户端**。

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

## 下载与安装

### Homebrew（推荐）

```sh
brew install --cask fly-go-run/tap/approute
```

### 手动下载

前往 [GitHub Releases](https://github.com/fly-go-run/AppRoute/releases/latest) 下载：

- **macOS**（Apple Silicon，macOS 15.0+）：下载已公证的 `AppRoute-<version>-arm64.dmg`，将 `AppRoute.app` 拖入 **`/Applications`**（macOS `sysextd` 要求系统扩展宿主位于「应用程序」目录）。
  - **首次激活**：打开 AppRoute 点击 **激活…**，并在 **系统设置 → 通用 → 登录项与扩展 → 网络扩展** 中允许 AppRoute；然后导入订阅、Clash YAML 或分享链接，打开开关即可使用。
  - **卸载**：先在 **设置 → 高级 → 系统扩展 → 移除…** 卸载网络扩展，再删除应用或执行 `brew uninstall --cask approute`（详情见 [SECURITY.md](SECURITY.md)）。
- **Linux / OpenWrt 软路由**：下载 `approuted-linux-amd64` 或 `approuted-linux-arm64`，部署见 [deploy/linux/README.md](deploy/linux/README.md)。
- **iOS 配套客户端**：自行签名构建与侧载见 [docs/ios-sideload.md](docs/ios-sideload.md)。

## 为什么做 AppRoute

| 维度 | AppRoute | Clash Verge / Mihomo Party | Surge (macOS) |
|---|---|---|---|
| **开源许可** | MIT 主仓库 + 无 GPL 内核 | GPL-3.0 | 闭源商业 |
| **前端** | 原生 SwiftUI / AppKit（0 第三方依赖） | Tauri / Electron + Web UI | 原生 AppKit / SwiftUI |
| **接管方式** | `NETransparentProxyProvider`（OS 原生应用签名） | TUN / 系统代理 + 进程表 | TUN / 增强模式 / 网关 |
| **单应用防泄漏** | 原生 Fail-Closed 严格模式 | 需手写规则组合 | 支持 |
| **决策可解释性** | 内置「应用 → 规则 → 策略组 → 节点」检查器与试算 | 仅显示命中规则与节点 | 完整请求诊断 |
| **内置 Tailscale** | 原生 `tsnet`（支持回环转发与关代理保在线） | 需外部配置 | 需单独配置 |
| **多端共享** | macOS + Linux/OpenWrt + iOS 共享 `.approute` | Win / Mac / Linux | macOS / iOS / tvOS |

**核心能力一览**：
- **按应用分流与严格模式**：支持为任意 App 或命令行路径设置「跟随默认 / 代理 / 直连 / 拦截」；开启严格模式后，节点失效、内核重启或网络切换时绝不回退直连（局域网私网地址除外）。
- **独立 AI 与按服务分流**：内置 **Claude / OpenAI / Gemini / 其他国外 AI / 国内 AI**、流媒体、Telegram、Google、Microsoft、Apple 独立服务分组，桌面应用与浏览器网页端同步生效，一键分别指定美国/日本等不同节点。
- **可解释路由与试算**：每条连接均可回溯完整决策链，并支持在发起请求前直接试算任意域名或 IP 的去向。
- **增强模式与本地混合端口**：支持可选 `NEDNSProxyProvider`（Fake-IP DNS）增强模式，以及仅监听 `127.0.0.1` 的 HTTP / SOCKS5 混合代理端口（默认 `7890`，一键拷贝终端导出命令）。
- **干净的无 GPL 内核**：独立实现分发、策略组、规则集与协议适配，CI 通过 `scripts/license-gate.sh` 持续校验全依赖闭包无 GPL / LGPL / AGPL。

## 协议与配置支持

| 类别 | 支持范围 |
|---|---|
| **出站协议** | VLESS（Vision / Reality）、Hysteria 2（Salamander / 端口跳跃）、Trojan、Shadowsocks（含 SS-2022）、VMess、TUIC v5、AnyTLS、SOCKS5、HTTP、Tailscale（`tsnet`） |
| **传输与链式** | TCP、WebSocket、XHTTP（VLESS）；支持两跳链式代理（`dialer-proxy`） |
| **配置与节点导入** | Clash YAML（含策略组与规则）、sing-box JSON 订阅、Base64 订阅与文本块、标准与 Shadowrocket 分享链接（`vless://` `vmess://` `hy2://` `ss://` `trojan://` `tuic://` `anytls://` `socks://` `sub://`）、加密 `.approute` 备份 |
| **规则集** | 内置离线快照 + 每周自动更新的 [approute-rules](https://github.com/fly-go-run/approute-rules)（MIT / 官方源），支持自定义 URL（`text` / `yaml` / `mrs`） |

> 尚未支持的选项（如 WireGuard、gRPC、HTTPUpgrade、Shadowsocks 插件、`smux`）在导入或节点列表中会明确标出，不会静默丢弃。

## 从源码构建

需要 Xcode（macOS 15+ SDK）、[XcodeGen](https://github.com/yonaskolb/XcodeGen) 和 Go（`brew install xcodegen go`）。

```sh
# 无签名编译与示例数据预览（无需 Apple 开发者账号）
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
scripts/build-core.sh                 # 仅编译 macOS Go 内核
scripts/release-dmg.sh                # Developer ID 签名、公证并打包 DMG
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # 构建 iOS 客户端
scripts/build-router.sh               # 交叉编译 Linux / OpenWrt 软路由二进制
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
├── core/                # Go 嵌入式 C ABI、引擎、TUN 栈与软路由守护进程 (cmd/approuted)
├── V2/                  # 无 GPL 的原生 Go 代理内核（分发、规则集、DNS、出站协议、策略组）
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
