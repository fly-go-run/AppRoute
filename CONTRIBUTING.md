# 参与贡献（Contributing）

欢迎提交 Issue、Bug 报告与 Pull Request！在开始前，请了解本项目的几项工程约定。

## 开发环境准备

1. 安装 [XcodeGen](https://github.com/yonaskolb/XcodeGen) 与 rustup（内置 Tailscale 的 Rust 模块使用固定的 1.96.1 工具链）。Go 只在构建或测试旧版 Go 内核（`core/`、`V2/`）时需要：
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

### 1. 许可证合规闸门（强制）

AppRoute 的发布产物中**严禁链接或复制 GPL / LGPL / AGPL 代码**（包括 `github.com/metacubex/*`、`github.com/sagernet/*`、`github.com/Dreamacro/*`）。允许使用 MIT、BSD-2/3、Apache-2.0、ISC、MPL-2.0、CC0-1.0、Unlicense 许可的依赖。

- 任何涉及 `core/go.mod`、`V2/go.mod` 或新增第三方代码片段的 PR，必须：
  1. 在 [THIRD_PARTY.md](THIRD_PARTY.md) 中如实登记出处、版本、许可证与使用范围；
  2. 在改编文件顶部保留 `// Adapted from <project> <path> (<license>)` 注释；
  3. 运行 `scripts/license-gate.sh` 并确保通过。
- `scripts/license-gate.sh` 只检查 Go。修改 `rust-core/Cargo.lock` 后运行 `python3 scripts/rust-dependencies.py`，更新并核对 [Cargo 清单](rust-core/DEPENDENCIES.md)。

### 2. 网络不变量

修改 `TransparentProxy/`、`rust-core/`、`core/` 或 `V2/` 路由与 DNS 逻辑时，请务必保证：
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

# 2. 旧版 Go 内核与许可证闸门（修改 core/ 或 V2/ 时）
(cd V2 && go vet ./... && go test ./...)
(cd core && go vet ./... && go test ./...)
scripts/license-gate.sh

# 3. macOS 无签名构建与 Swift 单元测试
APPROUTE_UNSIGNED=1 scripts/build.sh
xcodebuild -project AppRoute.xcodeproj -scheme AppRoute \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build-test \
  CODE_SIGNING_ALLOWED=NO -quiet test
```
