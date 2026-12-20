# 参与贡献（Contributing）

欢迎提交 Issue、Bug 报告与 Pull Request！在开始前，请了解本项目的几项工程约定。

## 开发环境准备

1. 安装 [XcodeGen](https://github.com/yonaskolb/XcodeGen) 与 rustup（内置 Tailscale 的 Rust 模块使用固定的 1.96.1 工具链）。Go 只在运行独立的 Tailscale 测试对端时需要：
   ```sh
   brew install xcodegen rustup
   brew install go   # 可选
   ```
2. **切勿直接手工编辑 `AppRoute.xcodeproj`**。所有目标、文件引用、Info.plist 与 Entitlements 均由根目录的 `project.yml` 生成。
3. 如需在本地签名测试系统扩展，请复制并配置本地签名文件（已加入 `.gitignore`）：
   ```sh
   cp Config/Local.xcconfig.example Config/Local.xcconfig
   ```
   如果仅修改逻辑、编写单元测试或调整 UI，可以直接使用无签名构建：
   ```sh
   APPROUTE_UNSIGNED=1 scripts/build.sh
   ```

## 核心约束

### 1. 许可证检查

AppRoute 原创代码采用 [MIT](LICENSE)。新增依赖或第三方代码时，请在 [THIRD_PARTY.md](THIRD_PARTY.md) 中记录来源、版本、许可证及使用范围，保留上游声明。发布构建只引入经核对的宽松许可依赖。

修改 Cargo 依赖或 SDK 补丁后，运行 `python3 scripts/rust-dependencies.py`，核对[内核](rust-core/DEPENDENCIES.md)和 [Tailscale](rust-tailnet/DEPENDENCIES.md) 两份清单。脚本检查构建和运行依赖声明的许可，复制的代码和数据仍需人工核对。

### 2. 网络不变量

修改 `TransparentProxy/`、`rust-core/` 或 `rust-tailnet/` 路由与 DNS 逻辑时，请务必保证：
- 严格模式应用绝不因节点失败、内核重启或网络切换而回退直连；
- 日志、错误信息与控制器响应中绝不输出密码、密钥或完整订阅 URL。

### 3. UI 与文案规范

修改 macOS / iOS 界面或文案前，请先阅读 [docs/design/taste.md](docs/design/taste.md)：
- 克制、原生、少而准；主界面不使用红色和警告图标（延迟分档、表单校验和删除确认按钮除外）；
- 可使用 `--fixture sample` 模式快速核对浅色 / 深色界面效果：
  ```sh
  open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample --appearance light -ApplePersistenceIgnoreState YES
  open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample --appearance dark -ApplePersistenceIgnoreState YES
  ```

## 提交前检查

```sh
# 1. Rust 内核：平台条件、格式、Clippy、单元与 C 接口测试，以及 macOS 扩展联调
scripts/check-platform-cfg.sh
scripts/test-rust-core.sh --native
scripts/test-rust-macos.sh

# 2. Tailscale 和许可证检查
rust-tailnet/cargo.sh test --release --lib
python3 scripts/rust-dependencies.py --check
python3 -B scripts/test_credits.py

# 3. macOS 无签名构建与 Swift 单元测试
APPROUTE_UNSIGNED=1 scripts/build.sh
xcodebuild -project AppRoute.xcodeproj -scheme AppRoute \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build-test \
  CODE_SIGNING_ALLOWED=NO -quiet test
```
