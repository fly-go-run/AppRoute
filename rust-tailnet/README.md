# AppRoute Rust Tailscale

本模块在 Rust 代理内核旁提供内置 Tailscale：[tailscale-rs 0.7.1](https://github.com/tailscale/tailscale-rs) 和 AppRoute 的适配层，实现 [`approute_rust.h`](../rust-core/include/approute_rust.h) 中的 `Ar*` 接口。2026-12-18 起是 macOS、iOS 和 Android 唯一的 Tailscale 实现，移动端支持仍在验证中。[上游 SDK 文档](https://docs.rs/tailscale/latest/tailscale/) 仍将其列为未经完整安全审计的预览版。iOS、Android、自动密钥轮换和 Tailnet Lock 尚未得到上游支持。

## 身份与回退

- 2026-12-18 移除了 Go tsnet 桥 `V2/tsbridge`（含 Mac 的 Go lineprobe 封装），不再有 `APPROUTE_TAILNET` 开关。旧版 Go 内核（`APPROUTE_MACOS_CORE=APPROUTE_GO_CORE`）仍自带 tsnet，直到 Go 内核整体退役。
- Rust 版首次加入真实网络需要重新登录，会使用独立的节点身份。状态位于核心工作目录的 `tailscale-rust/identity.json`，目录权限为 0700，文件为 0600。密钥以本地文件保存。损坏时拒绝重建，不能把该文件加入诊断包。
- Rust 版不读写 Go 的 `tailscale/tailscaled.state`。回退只能换回已保留的旧版客户端，两套身份互相独立。回退本身不会从控制台删除 Rust 设备。

## 构建

在仓库根目录执行。Rust 代理内核继续使用原工具链。试验模块默认使用 Rust 1.96.1，允许通过 `APPROUTE_TAILNET_TOOLCHAIN` 指定已安装的工具链。下列命令面向 Apple Silicon、iOS 真机 ARM64 和 Android ARM64，使用项目现有的 Xcode、XcodeGen、JDK 21 与 NDK。

```sh
rustup target add --toolchain 1.96.1 aarch64-apple-ios aarch64-linux-android
xcodegen generate
out="$PWD/.build/rust-tailnet"
mkdir -p "$out"
xcodebuild -project AppRoute.xcodeproj -scheme AppRoute -configuration Release \
  -sdk macosx -arch arm64 -derivedDataPath "$out/mac" CODE_SIGNING_ALLOWED=NO build
xcodebuild -project AppRoute.xcodeproj -scheme AppRouteiOS -configuration Release \
  -sdk iphoneos -arch arm64 -derivedDataPath "$out/ios" CODE_SIGNING_ALLOWED=NO build
(cd Android && JAVA_HOME="$(/usr/libexec/java_home -v 21)" ANDROID_HOME="$HOME/Library/Android/sdk" \
  ./gradlew :app:assembleRelease)
cp Android/app/build/outputs/apk/release/app-release-unsigned.apk "$out/rust-unsigned.apk"
python3 rust-tailnet/tests/check_artifacts.py \
  "$out"/mac/Build/Products/Release/*.systemextension/Contents/MacOS/* \
  "$out"/ios/Build/Products/Release-iphoneos/*.appex/PacketTunneliOS "$out/rust-unsigned.apk"
```

Apple 平台将代理和 Tailscale 合成一个静态库，避免链接两份 Rust 运行库。Android 通过 JNI 在首次开启 Tailscale 的 VPN 启动时按需加载独立的 `libapproute_tailnet.so`（2026-12-18 前名为 `libapproutets.so`），保留原有的应用 UID 排除策略。产物检查会核对架构、测试标记、常见 Go 标记（APK 中任何 Go 运行时或旧的 `libapproutets.so` 都算失败）、Android 的 ELF 段对齐和 JNI 需要的符号名。它不能代替真机加载或安全审计。

## SDK 适配

用 `rust-tailnet/cargo.sh` 执行本模块的 Cargo 命令。首次构建需下载锁定依赖。`prepare.py` 核对 Cargo.lock 中的 SHA-256，将需要本地适配的固定版本 crate 解压至被忽略的 `target/sdk`，生成临时清单及锁文件。原始 Cargo 缓存不变。直接运行未经过包装的 Cargo 命令会缺少扩展接口。`sdk/` 下的辅助代码和锁文件一起参与版本摘要。修改后各目标独立失效。升级时需要复查以下差异。

- 从控制面维护的设备数据库生成快照，供设备列表及当前网络后缀下的 A、AAAA 查询使用。未知设备返回 NXDOMAIN，其他后缀交回原解析流程。同一后缀下的附加 A 和 AAAA 记录只允许指向已知设备，不能覆盖设备名称。读取控制面的网络显示名和设备系统字段。
- 优先处理待确认的登录链接，删除注册请求、响应和登录链接的日志。在线登出时通过已有机器身份请求过期，控制面请求失败则保留密钥供重试。
- 收到本机节点密钥过期信号后停止转发，保存候选密钥，用原机器身份和旧公钥发起重新注册。若控制面要求浏览器授权，等待用户完成。收到匹配新公钥的设备映射后才提交文件。候选密钥在重启后可恢复。在线登出、关闭隧道和节点密钥过期是三个独立过程。
- 网络变化时保留设备和虚拟 TCP 栈，更新 UDP 底层套接字、物理链路地址和 STUN。新旧接收端口并存最多 3 秒。端点变化时立即向活跃对端发起路径探测，避免等待 5 秒的周期定时器。Android 使用宿主发布的物理地址，iOS 从 Wi-Fi 和蜂窝接口读取地址，macOS 保留原生 netmon。用户主动点击重新连接仍会重建节点。
- 连接写端关闭时发送 FIN，继续接收响应。两端都关闭且 TCP 进入 TIME_WAIT 之后回收收发缓存，保留协议状态。未完成的拨号取消后释放对应句柄。依赖的退出处理会区分正常任务取消和真正的 panic。
- 同一份 DERP 目录在 60 秒内只触发一次测速。目录变化或新会话仍会重新测量。
- 关闭设备时停止整个设备：kameo 的监督者最终关闭时也通知子 actor 的兄弟链接，`Task` 在属主以任何原因停止时随之停止，网络栈、数据面和 DERP 循环不再在关闭后继续运行，直到宿主丢弃执行器。kameo 的消息转发遇到已停止或已满的邮箱时返回错误，不再 panic（异步和立即两种转发）。路径发现在停止时发布失败不再 panic。新增 `Device::stop(&self)`，宿主不必等所有句柄释放。`Device::new` 不可取消：适配层在独立任务中构建设备，超时或停止时都会停止它返回的设备，不会把运行中的 actor 树留给执行器。
- 显式指定 TCP 的本地地址和端口。每个会话使用独立的 16384 个临时端口，避开当前监听和已占用端口，TCP 关闭后保留 60 秒再复用。端口耗尽时拨号失败。
- macOS 线路识别独立实现于 `src/line.rs`。延续已鉴权节点接口、IPv4、最多四个并发测量、24 小时缓存和网络变化清理。仅用于已配置的代理节点。

## 回归

```sh
rust-tailnet/cargo.sh test --release --lib
scripts/test-rust-macos.sh
scripts/test-tailnet-lab.sh 10
APPROUTE_TCP_SWEEP=1 scripts/test-tailnet-lab.sh 8
```

端到端测试在 `V2/tailnetlab`（仅测试代码，不进任何产物）：独立临时目录、回环的 Tailscale 测试控制面、临时证书的 DERP、STUN 和 Go tsnet 回显对端（`V2/outbound/tailscale/lab`）。Go 只用作测试基础设施和参考对端。测试用的 `lab` 功能允许本机控制面和临时证书，禁止将这种产物打包发布。不要在压测期间并行编译、开其他压测或启用 `APPROUTE_SAMPLE_IDLE`。

### 本地扩展的能力范围

- `src/lock.rs` 在 SDK 分发网络映射前验证 Tailnet Lock。首次从已有 Noise 连接获取签名检查点并本地保存，后续只接受从已保存链头延伸且签名有效的线性更新。使用独立 Ed25519 签名种子，支持验证轮换链并在已有签名授权本机轮换时重新签名。设备缺少签名或签名无效时排除该设备。本机不能验证、控制面要求无凭据关闭锁、链分叉或超过 1024 项时拒绝继续。身份文件包含签名种子和验证状态，不要删除该文件来绕过拒绝。
- 分域 DNS 仅处理当前网络后缀下显式委派的子域，优先本地设备和别名，最长后缀匹配。只通过虚拟网络查询已知设备上的 UDP 解析器，验证来源、问题、类型及返回地址，拒绝把任意外部地址引入网络。空委派使用本地解析。外部域名和其他 DNS 规则继续走原有逻辑。
- 当前节点的到期时间也在本地调度。即使没有后续控制面推送也会进入续期。服务端仍可要求用户重新授权。
- `sdk/packet_cipher.rs` 使用 ring 的 ChaCha20-Poly1305，原 SDK 仍管理握手、重放窗口和会话计数器。TCP 转发关闭 Nagle，避免少量尾部数据等待前一段确认。
