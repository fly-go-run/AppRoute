# AppRoute

> **Native macOS / Apple-platform proxy that knows which app opened every connection** — built with SwiftUI, `NETransparentProxyProvider`, and a clean-room Go V2 core (no GPL).

AppRoute 是一款原生 Apple 平台代理套件，核心基于共享的 Go V2 内核（`core/` + `V2/`）。在 macOS 上，它通过系统级透明代理扩展（`NETransparentProxyProvider`）在连接层直接识别每个流量的来源应用与代码签名，提供**按应用分流、严格模式防泄漏（Fail-Closed）、可解释的路由决策链与路由试算**；同时共享同一套内核与 `.approute` 配置格式，延伸支持 **Linux / OpenWrt 软路由（`approuted`）** 与 **iOS（`PacketTunneliOS`）**。

<p align="center">
  <img src="docs/images/overview-light.png" alt="AppRoute 概览页" width="49%" />
  <img src="docs/images/apps-light.png" alt="AppRoute 按应用分流与严格模式" width="49%" />
</p>
<p align="center">
  <img src="docs/images/connections-light.png" alt="AppRoute 实时连接与可解释决策链" width="49%" />
  <img src="docs/images/nodes-light.png" alt="AppRoute 节点磁贴与订阅管理" width="49%" />
</p>

---

## 为什么做 AppRoute（产品定位对比）

| 维度 | AppRoute | Clash Verge / Mihomo Party | Surge (macOS) |
|---|---|---|---|
| **开源与许可** | MIT 主仓库 + 无 GPL 内核 | GPL-3.0 | 闭源商业软件 |
| **前端技术栈** | 纯原生 SwiftUI / AppKit（0 第三方 Swift 依赖） | Tauri / Electron + Web UI | 原生 AppKit / SwiftUI |
| **流量接管方式** | `NETransparentProxyProvider`（OS 原生提供应用签名与审计令牌） | TUN / 系统代理 + 进程表匹配 | TUN / 增强模式 / 网关 |
| **按应用严格防泄漏** | 原生支持单应用 Fail-Closed（断节点/切换网络/重启内核不回退直连） | 需手写规则组合 | 支持（高级规则配置） |
| **决策链可解释性** | 内置「应用 → 规则 → 策略组 → 落地节点」检查器与试算 | 仅显示命中规则与节点 | 完整请求诊断 |
| **内置 Tailscale** | 内置 `tsnet`，支持入站回环转发与「关代理保 Tailscale」 | 需外部安装或节点配置 | 需单独配置 |
| **多端共享配置** | macOS + Linux/OpenWrt 软路由 + iOS 共享 `.approute` | 跨桌面端（Win/Mac/Linux） | macOS / iOS / tvOS |

---

## 核心特性

- **原生轻量体验**：纯 SwiftUI + AppKit 原生构建，无 Electron / WebView 内存负担，支持浅色 / 深色模式与菜单栏快速切换。
- **真·按应用分流**：依托 `NETransparentProxyProvider` 读取进程签名与审计令牌，针对任意应用或命令行路径通配符设置「跟随默认 / 代理 / 直连 / 拦截」。
- **严格模式防泄漏（Fail-Closed）**：设为严格代理的应用在节点失效、内核重启、网络切换或休眠唤醒期间绝不回退直连（局域网私网地址除外）。
- **每条连接可解释 + 路由试算**：实时连接检查器完整展示「来源应用 → 命中规则 → 策略组 → 最终节点（含链式代理入口）」；支持在连接发生前直接输入域名或 IP 试算路由去向。
- **增强模式（Fake-IP DNS 代理）**：内置 `NEDNSProxyProvider`，可选开启以提升复杂 DNS 环境下的域名分流准确率；内核不可用时非严格应用自动 Fail-Open 恢复系统解析。
- **可选本地 HTTP / SOCKS5 混合代理端口**：在 `设置 → 通用` 一键开启仅监听 `127.0.0.1` 的混合代理端口（默认 `7890`），支持一键拷贝终端环境变量导出命令，方便 `curl`、`git`、Docker 等命令行工具接入。
- **自研无 GPL 的 Go V2 内核**：独立实现分发器、策略组、规则集加载器与协议适配层，通过自动化许可证闸门（`scripts/license-gate.sh`）持续校验依赖闭包，确保全栈无 GPL / LGPL / AGPL 代码。
- **内置 Tailscale（tsnet）**：原生集成 `tailscale.com/tsnet`，支持访问 Tailnet、可选入站端口转发至本机回环，以及「关闭 AppRoute 时保持 Tailscale 在线」。
- **跨端共享配置**：支持加密的 `.approute` 配置文件导入导出，支持 Clash YAML 配置与主流分享链接导入（不支持的字段明确列出，绝不静默丢弃）。

---

## 协议与导入支持

| 类别 | 当前支持 |
|---|---|
| **出站协议** | VLESS（含 Vision / Reality）、Hysteria 2（含 Salamander / 端口跳跃）、Trojan、Shadowsocks（含 SS-2022）、VMess、TUIC v5、AnyTLS、SOCKS5、HTTP、Tailscale（tsnet） |
| **传输层** | TCP、WebSocket（WS）、XHTTP（VLESS） |
| **链式代理** | 支持两跳链式代理（`dialer-proxy`，入口可选节点或测速组） |
| **订阅与配置导入** | Clash YAML（含 `proxies` / `proxy-providers` / `proxy-groups` / `rule-providers` / `rules`）、Base64 订阅、单条分享链接（`vless://` `hy2://` `hysteria2://` `ss://` `trojan://` `vmess://` `tuic://` `anytls://` `socks5://`）、`.approute` 加密备份 |
| **规则集** | 内置离线快照 + 每日自动构建的开源规则集（[approute-rules](https://github.com/fly-go-run/approute-rules)），支持自定义 URL 规则集（`text` / `yaml` / `mrs`） |

> 尚未支持的协议或选项（如 WireGuard、gRPC、HTTPUpgrade、Shadowsocks 插件、`smux`）在导入或节点列表中会明确标注原因，不会静默忽略。

---

## 系统要求与安装

### 下载预编译安装包（推荐）

前往 [GitHub Releases](https://github.com/fly-go-run/AppRoute/releases/latest) 下载对应平台产物：

- **macOS（Apple Silicon, macOS 15+）**：下载已通过 Apple 公证（Notarized）的 `AppRoute-<version>-arm64.dmg`，打开后将 `AppRoute.app` 拖入 **`/Applications`** 即可使用。
- **Linux / OpenWrt 软路由**：下载静态二进制 `approuted-linux-amd64` 或 `approuted-linux-arm64`，部署步骤见 [deploy/linux/README.md](deploy/linux/README.md)。

### 首次激活与卸载

- **macOS**：macOS 15.0（Sequoia）或更高版本，Apple Silicon（`arm64`）。
- **安装位置**：macOS `sysextd` 要求包含系统扩展的应用必须位于 **`/Applications/AppRoute.app`**。请将 `AppRoute.app` 拖入「应用程序」文件夹后再打开。
- **首次激活**：
  1. 打开 AppRoute，点击 **激活…**；
  2. 前往 **系统设置 → 通用 → 登录项与扩展 → 网络扩展** 允许 AppRoute；
  3. 首次开启代理开关时允许系统添加网络代理配置。
- **彻底停用与卸载**：
  - 打开 **设置 → 高级 → 系统扩展 → 移除…** 即可平滑停止代理并从系统卸载网络扩展，再删除 `/Applications/AppRoute.app`。详细清理路径见 [SECURITY.md](SECURITY.md)。

---

## 从源码构建

### 环境要求

- Xcode（含 macOS 15+ SDK）
- [XcodeGen](https://github.com/yonaskolb/XcodeGen)（`brew install xcodegen`）
- Go（`brew install go`；`go.mod` 固定 `go 1.27.2`，默认 `GOTOOLCHAIN=auto` 会自动拉取对应工具链）

### 1. 无签名编译与界面预览（无需开发者账号）

无需任何 Apple 开发者账号即可完成全量编译、运行单元测试和加载示例数据预览完整 UI：

```sh
APPROUTE_UNSIGNED=1 scripts/build.sh

# 使用内置示例流量与节点预览界面（不触碰系统扩展）
open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample -ApplePersistenceIgnoreState YES
```

### 2. 配置本地签名（激活系统扩展需要）

> **注意**：macOS System Extension 权限需要付费的 Apple Developer Program 成员资格，免费个人 Apple ID 无法签名激活系统扩展。

复制本地签名模板并填入你自己的 Team ID 与 Bundle ID 前缀（`Config/Local.xcconfig` 已加入 `.gitignore`，不会提交到仓库）：

```sh
cp Config/Local.xcconfig.example Config/Local.xcconfig
# 编辑 Config/Local.xcconfig，设置 DEVELOPMENT_TEAM 与 APPROUTE_BUNDLE_PREFIX
```

随后即可自动签名构建并安装到 `/Applications/AppRoute.app`：

```sh
scripts/build.sh
scripts/install.sh
```

### 3. 其他构建目标与分发

```sh
# 仅构建嵌入式 Go 内核 (macOS arm64)
scripts/build-core.sh

# Developer ID 签名、公证并打包 macOS DMG（支持 APPROUTE_UNSIGNED=1 干跑）
scripts/release-dmg.sh

# 构建 iOS 客户端 (AppRouteiOS + PacketTunneliOS) — 详见 docs/ios-sideload.md
APPROUTE_UNSIGNED=1 scripts/build-ios.sh

# 交叉编译通用 Linux / OpenWrt 软路由静态二进制 (amd64 + arm64) — 详见 deploy/linux/README.md
scripts/build-router.sh
```

Homebrew Cask 发布配方模板位于 [packaging/homebrew/approute.rb](packaging/homebrew/approute.rb)。

### 4. 运行测试与许可证闸门

```sh
# Swift 单元测试
xcodebuild -project AppRoute.xcodeproj -scheme AppRoute \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build-test \
  CODE_SIGNING_ALLOWED=NO -quiet test

# Go 内核与 V2 引擎测试
(cd V2 && go vet ./... && go test ./...)
(cd core && go vet ./... && go test ./...)

# 第三方许可证合规闸门（校验无 GPL / LGPL / AGPL）
scripts/license-gate.sh
scripts/license-gate-test.sh
```

---

## 项目结构

```text
AppRoute/
├── App/                 # macOS SwiftUI / AppKit 客户端
├── TransparentProxy/    # macOS Network Extension (NETransparentProxyProvider + NEDNSProxyProvider)
├── Shared/              # macOS / iOS / 扩展共享的 Swift 模型、标识符与日志定义
├── iOS/                 # iOS 客户端 (AppRouteiOS + PacketTunneliOS + iCloud E2EE 同步)
├── core/                # Go 嵌入式 C ABI、引擎生命周期、本地控制器、TUN 栈与软路由守护进程 (cmd/approuted)
├── V2/                  # 自研无 GPL 的 Go 代理内核（分发、规则集、DNS、Fake-IP、出站协议、策略组）
├── Config/              # XcodeGen 共享与本地签名配置 (Defaults.xcconfig / Local.xcconfig.example)
├── Tests/               # Swift 单元测试 (AppRouteTests)
├── scripts/             # 构建、测试、规则集更新与许可证检查脚本
├── project.yml          # XcodeGen 工程描述（勿手动修改 .xcodeproj）
├── THIRD_PARTY.md       # 完整的第三方依赖与适配代码清单
└── SECURITY.md          # 安全模型、隐私说明与卸载清理指南
```

---

## 安全、隐私与第三方许可

- 隐私保护、凭证存储、安全边界与漏洞报告方式详见 [SECURITY.md](SECURITY.md)。
- 所有第三方依赖、改编代码出处与许可协议均完整记录于 [THIRD_PARTY.md](THIRD_PARTY.md)，并由 `scripts/license-gate.sh` 在 CI 中持续验证。
- 贡献代码前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

本项目原创代码采用 **[MIT License](LICENSE)** 开源。

仓内少量基于 `XTLS/Xray-core` 与 `XTLS/REALITY` 改编的协议适配文件及 `V2/third_party/reality/` 保留其上游 **MPL-2.0** 文件级许可声明；完整第三方组件清单与许可条款详见 [THIRD_PARTY.md](THIRD_PARTY.md)。
