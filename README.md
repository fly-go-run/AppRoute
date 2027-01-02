<p align="center">
  <img src="docs/images/icon.png" width="88" alt="">
</p>

<h1 align="center">Rabbo</h1>

<p align="center">按应用分流的开源代理客户端，支持 Mac、Android、iPhone 和 OpenWrt。</p>

<p align="center">
  <a href="https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/Rabbo-0.3.0-arm64.dmg"><b>下载 Mac 版</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/Rabbo-Android-0.5.0-arm64.apk"><b>下载 Android 版</b></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://rabbo.recodex.top/">官网</a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://rabbo.recodex.top/docs/">文档</a>
  &nbsp;&nbsp;&nbsp;
  <a href="README.en.md">English</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="Rabbo 概览，按出口节点列出各应用的流量" width="100%">
</picture>

## 功能

### 按应用分流

浏览器走香港，git 走日本，微信直连。Mac 和 Android 都支持，命令行工具也能单独设置。普通 iPhone 按域名或 IP 分流，OpenWrt 按设备分流。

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

给应用指定的节点断开后，默认换到其他可用的节点，都不可用才走直连。打开严格模式，这个应用就会断网，直到这个节点恢复。局域网地址除外，见[安全说明](SECURITY.md)。

### 其他

- 导入 Clash 订阅和分享链接
- 用加密的 `.rabbo` 文件在设备之间迁移节点和规则
- 内置 [Tailscale](rust-tailnet/README.md)
- 在 [Mac](https://rabbo.recodex.top/docs/mac/#s5) 和[路由器](https://rabbo.recodex.top/docs/router/#s5)上用命令查看和修改设置，也供 Agent 使用
- [自定义模块](docs/route-modules.md)，支持分流规则、HTTP 改写、定时任务和面板

## 安装

| 平台 | 要求 | 获取方式 |
| --- | --- | --- |
| Mac | macOS 15 或更高版本，Apple 芯片 | [DMG 0.3.0](https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/Rabbo-0.3.0-arm64.dmg) |
| Android | Android 10 或更高版本，ARM64 | [APK 0.5.0](https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/Rabbo-Android-0.5.0-arm64.apk)，[安装说明](Android/README.md) |
| Linux、OpenWrt | ARM64 或 AMD64 | [ARM64](https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/rabbod-rs-linux-arm64)、[AMD64](https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/rabbod-rs-linux-amd64)，[部署指南](deploy/linux/README.md) |
| iPhone | iOS 18 或更高版本 | [自行构建和签名](docs/ios-sideload.md) |

Mac 版也可以用 Homebrew 安装：

```sh
brew install --cask fly-go-run/tap/rabbo
```

第一次打开时点「激活…」，再到「系统设置 → 通用 → 登录项与扩展 → 网络扩展」里允许 Rabbo。节点或订阅需要自己准备。完整步骤见[快速上手](https://rabbo.recodex.top/docs/start/)。

## 协议

| | |
| --- | --- |
| 代理 | VLESS（REALITY、Vision）、Hysteria 2、Trojan、Shadowsocks（含 SS-2022）、VMess、TUIC v5、AnyTLS、SOCKS5、HTTP |
| 传输 | TCP、WebSocket、gRPC、XHTTP |
| 导入 | Clash YAML、Base64 订阅、分享链接、`.rabbo` 备份 |
| 规则 | 内置 [rabbo-rules](https://github.com/fly-go-run/rabbo-rules)，可远程更新，也可自定义 |

可用的组合见 [Rust 内核文档](rust-core/README.md)。

## 从源码构建

需要 Xcode、[XcodeGen](https://github.com/yonaskolb/XcodeGen) 和 rustup。下面的命令不需要 Apple 开发者账号，打开的是示例数据。

```sh
brew install xcodegen rustup
rustup toolchain install 1.96.1 --profile minimal
RABBO_UNSIGNED=1 scripts/build.sh
open -n .build/Build/Products/Debug/Rabbo.app --args --fixture sample -ApplePersistenceIgnoreState YES
```

签名安装、其他平台和测试见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

[MIT](LICENSE)，第三方组件见 [THIRD_PARTY.md](THIRD_PARTY.md)。隐私说明和漏洞报告见 [SECURITY.md](SECURITY.md)。
