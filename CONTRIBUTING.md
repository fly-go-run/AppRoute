# 参与贡献

[English](CONTRIBUTING.en.md)

Issue 和 Pull Request 都欢迎。

## 准备

```sh
brew install xcodegen rustup
rustup toolchain install 1.96.1 --profile minimal
```

内置 Tailscale 的模块固定使用 Rust 1.96.1。Go 只在运行 Tailscale 测试对端时需要。

不要手工编辑 `AppRoute.xcodeproj`，它由 `project.yml` 生成。

## 构建

改逻辑、界面或单元测试，用无签名构建就够了。

```sh
APPROUTE_UNSIGNED=1 scripts/build.sh
```

用示例数据查看界面，深色把 `light` 换成 `dark`。

```sh
open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample --appearance light -ApplePersistenceIgnoreState YES
```

在本机激活系统扩展需要付费 Apple 开发者账号。复制签名模板，填入自己的 `DEVELOPMENT_TEAM` 和 `APPROUTE_BUNDLE_PREFIX`，再构建安装。

```sh
cp Config/Local.xcconfig.example Config/Local.xcconfig
scripts/build.sh
scripts/install.sh
```

其他目标：

```sh
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # iOS
scripts/build-android.sh                  # Android，见 Android/README.md
scripts/build-router.sh                   # Linux 和 OpenWrt
scripts/build-core.sh                     # macOS 扩展使用的内核和 Tailscale 静态库
scripts/release-dmg.sh                    # 签名、公证并打包 DMG
```

## 目录

```text
App/                macOS 客户端
TransparentProxy/   macOS 系统扩展
Shared/             多端共用的 Swift 代码
iOS/                iOS 客户端
Android/            Android 客户端
rust-core/          代理内核和路由器程序
rust-tailnet/       内置 Tailscale
Tests/              Swift 单元测试
deploy/linux/       Linux 和 OpenWrt 部署脚本
```

## 约定

- 严格模式的应用不能改走直连，只有局域网地址例外。
- 日志、错误信息和控制器响应里不能出现密码、密钥和完整的订阅地址。
- 界面文案用标签和短词，不写说明句。同一件事在一个界面里只说一次。
- 主界面不用红色和警告图标。延迟分档、表单校验和删除按钮除外。

新增依赖或第三方代码时，在 [THIRD_PARTY.md](THIRD_PARTY.md) 记录来源、版本、许可证和使用范围，只用宽松许可。修改 Cargo 依赖或 SDK 补丁后，运行 `python3 scripts/rust-dependencies.py`，再核对[内核](rust-core/DEPENDENCIES.md)和 [Tailscale](rust-tailnet/DEPENDENCIES.md) 两份清单。

## 提交前检查

```sh
# Rust 内核
scripts/check-platform-cfg.sh
scripts/test-rust-core.sh --native
scripts/test-rust-macos.sh

# Tailscale 和许可证
rust-tailnet/cargo.sh test --release --lib
python3 scripts/rust-dependencies.py --check
python3 -B scripts/test_credits.py

# macOS
APPROUTE_UNSIGNED=1 scripts/build.sh
xcodebuild -project AppRoute.xcodeproj -scheme AppRoute \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build-test \
  CODE_SIGNING_ALLOWED=NO -quiet test
```
