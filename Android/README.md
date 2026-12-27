# AppRoute Android

面向 ARM64、Android 10 及以上。界面用 Kotlin 和 Jetpack Compose，数据流经过 Android VpnService 和 [Rust 内核](../rust-core/README.md)（JNI 调用），与 macOS 和 iOS 相同。无需 root。Android 不再构建 Go 内核。

## 安装正式版

[下载 Android 0.3.8（ARM64）](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/AppRoute-Android-0.3.8-arm64.apk) · [文件 SHA-256](https://github.com/fly-go-run/AppRoute/releases/download/v0.1.3/AppRoute-Android-0.3.8-arm64.apk.sha256)

已安装调试版或其他签名的自编译版时，请先从右上角选择「导出配置…」，包含节点和订阅并设置密码。确认文件保存在应用外且记得密码后，卸载旧包，再安装正式版并导入。卸载会清除应用数据，Tailscale 需要重新登录。

包名为 `org.approute.android`。通过 `apksigner verify --print-certs` 核对发布证书的 SHA-256 指纹。

```text
2ea70dcba72562b95015485e49c9c591439e69fe76bfcc01a3c1f102cc2853e4
```

<p>
  <img src="../docs/images/android-light.png" width="30%" alt="Android · 概览" />
  <img src="../docs/images/android-nodes-light.png" width="30%" alt="Android · 节点" />
  <img src="../docs/images/android-apps-light.png" width="30%" alt="Android · 应用" />
</p>

## 自定义模块

添加节点后，在概览右上角 ⋮ 选择「设置」，点「自定义模块」。可导入、绑定和排序分流模块，并运行脚本、改写、定时任务和面板。详见[使用说明与示例](../docs/route-modules.md)。

构建调试包后，在仓库根目录执行 `bash scripts/test-android-modules.sh emulator-5554`，可在指定的 ARM64 模拟器上用调试 APK 验证解析、路由配置、热更新及脚本执行。将序列号替换为实际的模拟器编号。

## 内核

构建时先由 `scripts/build-rust-android.sh` 编译 Rust 内核和 JNI 桥，需要 Rust 的 aarch64-linux-android 目标和项目 NDK。内置 Tailscale 另打包独立的 `libapproute_tailnet.so`，由 [rust-tailnet](../rust-tailnet/README.md) 构建，需要 Rust 1.96.1 工具链。APK 不含 Go。内置规则集编进内核。仅当包名、签名一致且版本号允许升级时，覆盖安装才会保留加密配置和应用策略。Go 版保存的手动节点选择不迁移，需重新选择。订阅可用 HTTPS 或 HTTP。参见[协议、管理接口和限制](../rust-core/README.md)。

### 内置 Tailscale

Rust 版导入代理配置后，断开 VPN，在概览右上角 ⋮ 选择「设置」，进入「Tailscale」启用并设置设备名。连接 AppRoute 后回到该页，选择登录并在浏览器完成授权。状态页显示本机地址、MagicDNS 后缀和设备列表。可通过设备 IP 或完整域名（如 `nas.example.ts.net`）访问同一网络内的服务。指定为「直连」的应用不经过 VPN，使用外部加密 DNS 的应用可能需要直接用设备 IP。

首次启用时加载 Tailscale 库，断开 VPN 后停止节点。身份保存在 `noBackupFilesDir/tailscale-rust`（Go 版为 `noBackupFilesDir/tailscale`，两者互不读写），不随配置导出。需要注销时在连接中选择「退出登录」。Android 暂不提供独立的仅 Tailscale 模式、入站端口转发、子网路由或出口节点。

### 配置与 DNS

旧版本地节点在内存中适配，保留原始配置。Hysteria2 的重叠跳端口范围会合并，沿用单个节点明确设置的证书校验例外。AnyTLS 会验证证书指纹。VLESS REALITY 使用内核自身的 TLS 握手，读取旧版的客户端指纹预设时不模拟浏览器。首页会显示跳过的不兼容或重复条目数量。全部不可用时不自动切到直连。

从 0.3.8 起，默认规则对未命中域名规则的 Fake-IP 连接恢复域名并按真实 IP 判断。当前网络的 DNS 返回境外地址且规则将走兜底代理时，可向国内 DNS 补查 A 记录，最多等 900 毫秒。补查会向该解析服务提供域名。只有整组地址均命中国内 IP 直连规则时才采用，失败则沿用原分流。安卓私人 DNS 生效或没有可用上游时跳过新增查询。旧版完整默认规则在运行时自动兼容，不改写保存的文档。自定义规则保留 `no-resolve` 时仍然不会主动解析。

Rust 版本按实际网络的 DNS 列表选择上游，切网时清理旧解析、UDP 路由和 QUIC 路径，断网期间暂停自动测速。如果开启 Android 私人 DNS 或没有可用的网络 DNS，不设置明文上游。此时隧道本地无法回答的查询会返回拒绝，不会自动改用公共 DNS。分应用策略开启时，只有发往隧道内置 DNS 的查询可以在无法确定应用身份时继续处理，已明确拦截的应用仍会被拒绝。

订阅和外部规则集由 Rust 内核下载、缓存和刷新：缓存放在应用私有目录，订阅正文用一把随机密钥加密，这把密钥再由 Android Keystore 保护。冷启动直接用缓存，没有缓存时才下载；VPN 运行时，每个订阅按自己的刷新间隔在后台更新，设为手动的只在手动刷新时更新。下载失败按 5 分钟起、最长 6 小时退避，手动刷新会立即重试，失败时保留上次生效的内容。修改来源地址后，旧缓存不再适用。旧版的订阅缓存、手动选择和今日代理记录在并入内核并写入后删除。

### 后台运行

亮屏时有界面订阅状态，服务每秒读取一次流量和当前出口。切到后台且没有订阅者时，间隔延长到 5 秒。息屏后停止读取展示统计，每 30 秒检查一次隧道存活和时区。屏幕或订阅状态变化会立即调整频率。系统调度可能延迟执行。

统计读取失败时保留上一次成功的通知，首次记录错误类别，重试间隔最多 30 秒。确认隧道工作任务已经结束时，服务报告断开。打开界面后，节点列表和订阅详情由界面按需获取。

编译调试版 Kotlin 后，在 Android 目录用 bash 运行以下主机测试，检查 Tailscale 登录链接、DNS 策略、后台采样和错误恢复。可在仓库根目录运行 `scripts/test-rust-jni.sh` 验证内核、通知数据和订阅缓存。

```bash
stdlib=("$HOME"/.gradle/caches/modules-2/files-2.1/org.jetbrains.kotlin/kotlin-stdlib/2.1.21/*/kotlin-stdlib-2.1.21.jar)
"$JAVA_HOME/bin/java" -cp "app/build/tmp/kotlin-classes/debug:${stdlib[0]}" tests/RustHostSmoke.java
"$JAVA_HOME/bin/java" -cp "app/build/tmp/kotlin-classes/debug:${stdlib[0]}" tests/TrafficPollingSmoke.java
```

## 构建

需要 JDK 21、Android 命令行工具和 Rust 的 aarch64-linux-android 目标，内核用默认工具链，Tailscale 模块用 1.96.1（`rustup target add aarch64-linux-android`、`rustup target add --toolchain 1.96.1 aarch64-linux-android`）。不需要 Go。macOS 默认使用 ~/Library/Android/sdk，可通过 ANDROID_HOME 指定其他目录。

```sh
export JAVA_HOME=$(/usr/libexec/java_home -v 21)
export ANDROID_HOME="$HOME/Library/Android/sdk"
sdkmanager --sdk_root="$ANDROID_HOME" 'platform-tools' 'platforms;android-36' 'build-tools;36.0.0' 'ndk;28.2.13676358'
# 在仓库根目录执行
./scripts/build-android.sh
# 本机自用的压缩版，沿用同一调试签名
./scripts/build-android.sh --local-release
```

脚本选择本机 JDK 21，调用 Gradle Wrapper，校验 APK 签名、ZIP 页对齐和内核包路径。产物位于 `Android/app/build/outputs/apk/debug/app-debug.apk`。加上 `--local-release` 后启用 R8 和资源压缩，产物位于 `Android/app/build/outputs/apk/release/app-release.apk`。常规 `:app:assembleRelease` 默认不签名。本地调试签名供自用，后续覆盖安装需沿用同一签名。也可以用 Android Studio 打开 Android 目录。

## 手机使用

1. 在 AppRoute 点“从文件导入…”“从剪贴板导入”或“添加订阅…”（已有配置时在右上角 ⋮ 菜单里）。可导入三种内容：
   - Mac 或 iPhone 导出的 `.approute` 配置文件。加密文件先输入密码，导入后带上策略组、规则集、规则、订阅和出站模式。不含节点的文件保留本机的节点和订阅。
   - Clash YAML。
   - 每行一条分享链接的文本。

   文件最大 32 MiB。`.approute` 文件替换整个配置；节点文件和分享链接只替换之前这样导入的节点，订阅、策略组和规则不变。连接时也可以导入，新配置立即生效。
2. “节点”页右上角“+”：添加节点…（粘贴分享链接，添加前列出每行能否加入，按“粘贴”时才读剪贴板）、手动添加…（按协议填写的表单，校验与 Mac 相同）、添加订阅…（名称、地址、更新间隔）、从文件导入…。节点按来源分组：手动添加、每个订阅、导入的节点。手动添加的节点长按可编辑、重命名或删除，重命名时引用它的策略组和规则跟着改；订阅的节点只读，订阅标题的 ⋮ 里有更新、编辑…、删除…。连接时改动立即生效。
3. 订阅保存在配置里，首次添加时下载，之后由内核按订阅间隔更新。概览的“订阅”页列出每个订阅的流量、到期和上次更新，⋮ 菜单与节点页相同。删除最后一个节点来源后配置保留、VPN 停止，首页回到添加节点的状态，再添加订阅即可沿用原来的策略组和规则。
4. 右上角“导出配置…”生成 Mac 和 iPhone 也能打开的 `.approute` 文件。默认包含节点和订阅地址，此时文件用密码加密（至少 8 个字符，与 Mac 相同的 PBKDF2-SHA256 和 AES-GCM）；关掉开关则只含策略组、规则和出站模式，不加密。文件带上本机的应用策略（按包名，另一台安卓手机导入时生效，Mac 和 iPhone 忽略），以及上次从 Mac 导入时带来的 Mac 应用策略和菜单栏设置，所以配置从 Mac 到手机再回到 Mac 不会丢掉这些。
5. 节点列表是“节点选择”的成员。“测速”在连接前后都可用。自动选择行尾显示它当前选中的节点。
6. 导入的配置带策略组时，首页出现“策略组”：手选的组点按选择成员，自动测速的组单独一组，只显示当前选中的节点。所有选择由内核保存，重启和重新连接后保留。
7. 打开开关，在系统授权框确认。运行时显示时长、上下行速率和当天经代理的流量。可在运行中切换节点、策略组或模式。
8. “应用策略”为单个应用指定跟随默认、直连、代理或拦截，在三种模式下都生效。直连的应用不进入 VPN，改动在离开页面时重建隧道生效，不断网。代理和拦截立即生效，只影响之后新建的连接。
9. 可把 AppRoute 磁贴加到快捷设置面板。连接时点亮并显示出口节点，点按开关 VPN。没有配置或未授权时打开应用。

内核在应用打开时就运行（待机，不接管流量），离开应用一分钟后停止；VPN 打开时只是在这个内核前面接上 TUN，所以节点列表、测速、订阅下载和策略组选择不依赖是否连接。只导入节点时使用内置配置：大陆域名和 IP 直连，其余走节点选择。三种模式均接管 IPv4、IPv6 默认路由，使用内核 Fake IP DNS，过滤隧道 DNS 的 AAAA 应答。AppRoute 自身 UID 从 VPN 中排除，内核自己的连接（订阅、规则集下载、测速）不经过隧道。

配置（含节点、订阅地址）用 Android Keystore 的 AES-GCM 密钥加密后保存在应用私有的 noBackupFilesDir。另一台设备的应用策略、出站模式块、Tailscale 和本地代理端口不导入。0.2 的节点文件在首次启动时转成配置，所选节点保留。关闭了本机控制器监听，个人配置不参与构建。代理和拦截需要知道连接属于哪个应用：仅在有应用设了这两种策略时，内核对每条新连接调用 `ConnectivityManager.getConnectionOwnerUid`（只有当前 VPN 应用可调用），查不到归属的按跟随默认处理。当前不支持始终开启 VPN 或系统级断网保护。

## 验证

```sh
(cd rust-core && cargo test)
(cd Android && ./gradlew :app:compileDebugKotlin)
```

内核的 TUN、DNS、导入导出、订阅和连接记录由 rust-core 的测试覆盖，移动端 C 测试程序和模拟器脚本见 [rust-core/README.md](../rust-core/README.md)。请勿把真实节点文件或订阅地址放进仓库。

调试：内核诊断（启动与应用配置的摘要、失败原因）写入 logcat，标签 `AppRoute`，不含目标地址、节点地址和凭据；单条连接的失败只进连接记录，不写 logcat：

```sh
adb logcat -s AppRoute
```

进行中的连接和最近 500 条已结束的连接只留在内存里，应用的「连接」页和下面的命令按需读取，每条含目标、内核识别出的域名、规则、出口链、流量或失败原因：

```sh
adb shell dumpsys activity service org.approute.android/.TunnelService
```

三星真机应额外验证熄屏后恢复、Wi-Fi 与 5G 切换、5G 下的计费网络标识、从通知停止、其他 VPN 接管后的退出，以及节点不可达时的实际联网表现。
