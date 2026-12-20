# AppRoute Rust 代理内核

macOS、iOS 和 Android 使用 Rust 代理内核。Linux 和 OpenWrt 可从源码构建 Rust 守护进程。

- **独立进程或库**用 Rust 实现规则、解析、TCP/UDP、TUN 和代理握手。运行不需要 Go、Mihomo、sing-box 或 Concord。依赖 Tokio、smoltcp、rustls、ring 等 [Cargo 包](DEPENDENCIES.md)。ring 包含 C 和汇编。系统套接字、VPN 权限、界面及平台回调仍由宿主提供。
- **嵌入式客户端**用 Swift 或 Kotlin 调用 [C 接口](include/approute_rust.h)。macOS 和 iOS 的扩展链接 Rust 静态库。Android 通过 JNI 调用 Rust，不构建 Go 内核。内置 Tailscale 由 [rust-tailnet](../rust-tailnet/README.md)（tailscale-rs）提供，不需要 Go。Go tsnet 桥 `V2/tsbridge` 已于 2026-12-18 删除。切换前请先阅读下方的平台限制。
- **关键词索引**可以单独嵌入 Go，只加速 V2 的一部分规则。它和完整 Rust 内核的构建开关相互独立。

## 在 macOS 上运行

以下命令从 AppRoute 根目录执行。测试环境使用 Rust 1.91.1 和 Go 1.27.2。只运行独立版时需要 Rust 和原生编译器。

```sh
scripts/build-rust-core.sh host
rust-core/target/release/approute-rs rust-core/examples/local.json
```

[本地示例](examples/local.json)只允许到 IPv4 和 IPv6 回环地址的流量。监听地址为 `127.0.0.1:17890`。可以从另一个终端访问已运行的本地服务，下面以 8080 为例。

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:17890 http://127.0.0.1:8080/
curl --noproxy '' --proxytunnel --proxy http://127.0.0.1:17890 http://127.0.0.1:8080/
```

如已有本地 SOCKS5 服务，可用 [上游示例](examples/upstream.json) 将请求交给 127.0.0.1 的 1080 端口。启动后输出 READY，Ctrl-C 或 SIGTERM 停止。SIGHUP 重新读取原文件。配置先整体验证，通过后替换，已有 TCP 连接保持原路径，UDP 刷新出口。改监听端口需要重启。

### 目前支持的配置

独立版读取 AppRoute v1 JSON，也支持[有限的 Clash YAML](examples/clash.yaml)。在启动前用下列命令检查配置，检查过程不打开端口、不下载订阅、不发起健康检查。

```sh
rust-core/target/release/approute-rs --check rust-core/examples/enhanced.json
rust-core/target/release/approute-rs --check rust-core/examples/clash.yaml
rust-core/target/release/approute-rs --check rust-core/examples/transports.yaml
```

| 字段 | 含义 |
| --- | --- |
| version | JSON 固定为 1 |
| mixedPort | 1024 至 65535，默认 0 关闭。仅监听 IPv4 回环，提供 SOCKS5 CONNECT、UDP ASSOCIATE 和 HTTP CONNECT。同机进程可以访问 |
| httpModules | macOS、iOS、Android 的模块运行配置。每份可包含 http、https、rules、jobs、networkHosts。独立任务的联网权限限于声明的 HTTPS 主机。WebView 由前台应用运行并通过受控接口提交请求。HTTP 操作需要混合端口。任务通过本地控制器 /module-panels 或进程内 modulePanels 操作查看和触发。详见[模块说明](../docs/route-modules.md) |
| nodes | name、type、server、port。socks5 和 http 支持用户名密码，可显式开启 TLS，HTTPS 链接默认启用。TLS 代理仅支持 TCP。ss 使用 cipher、password。trojan、anytls 和 hysteria2 使用 password，vless 和 vmess 使用 uuid，tuic v5 同时需要 uuid 和 password。udp 为 false 时禁用对应节点 UDP |
| groups | 支持 select、url-test、fallback。手动组用 members、initial 和 ar_core_select。自动组通过指定代理向 url 发出 GET 请求，检查 2xx 响应，最多同时探测 4 个节点。支持 interval 秒和 tolerance 毫秒 |
| strict | 全局禁止 DIRECT。宿主还可以按流设置。strictDestinations 支持 domains 后缀与 cidrs 地址或网段（IPv4 映射网段同时保护两种写法；受保护域名应答里的局域网地址在应答有效期内也受保护，至少 60 秒） |
| rules | 按行匹配，首条生效。空行及 # 注释忽略。独立配置无匹配时拒绝。目标可为 DIRECT、REJECT、节点或组 |
| builtinRules | App 与路由器宿主的内置规则，见 [builtin.rs](src/builtin.rs)。platform 为 apple、android 或 router。内核在 rules 之前加入局域网直连段，排除 53 端口和 tailnet ULA，用户、模块和应用策略规则都不能覆盖；宿主强制走代理的应用也对局域网直连。apple 另加内置及 intranetDomains 的内网域名规则，并在应用策略段之后加入登录页检测和系统服务直连规则。android 会删除旧版写在默认规则前的四行局域网规则，保存的文本不变 |
| ruleSets | 支持 domain、ipcidr、classical 的内联 payload。外部规则支持 text、yaml、list 和 domain/ipcidr 的 mrs。AppRoute 默认配置按 manifest.txt 中的 URL 加载编译时内置的 22 份快照 |
| shareLinks、sourceBodies | 分享链接文本，以及来源 ID 到完整正文的映射。正文可为分享链接、Base64、YAML 节点列表或 sing-box JSON 的 outbounds。只转换带 tag 的受支持代理节点，不导入 sing-box 路由或组。节点名称使用“名称 · ID”。可用 sources、filter 和 excludeFilter 选择成员 |
| appProfile | AppRoute 路由配置对象或 JSON 文本，不能同时传独立 groups 或 ruleSets。补齐自动选择和节点选择，缺 MATCH 时添加 MATCH,节点选择。启动后自动组会通过节点请求 www.gstatic.com/generate_204 |
| dns | 详见[示例](examples/enhanced.json)和下节 |
| platform | 宿主可选的资源预算覆盖，只在启动时读取，重载校验但不改变。字段同 [budget.json](tests/conformance/budget.json)：relayChunkBytes、tcpKeepaliveIdleSecs、urlTestIntervalSecs、fallbackIntervalSecs、probeTimeoutSecs，以及支持模块的平台上的 moduleFetchBodyBytes、moduleBodyBytes、moduleHeapBytes。缺省字段取编译目标的默认值（[defaults.rs](src/platform/defaults.rs)），超出范围时拒绝启动 |

规则包括 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、域名及进程名或路径的正则和通配符、NETWORK、IN-USER、IN-TYPE、IN-NAME、源和目的端口、IP-CIDR、IP-CIDR6、IP-SUFFIX、源地址匹配、RULE-SET 及嵌套 AND、OR、NOT。混合入口固定使用进程“本地代理”和用户 local-proxy。域名使用 ASCII 或 Punycode。遇到需要地址的规则时才执行查询。`no-resolve` 不触发查询，严格流不通过本地 DNS 为 IP 规则解析域名。规则查到的第一个 IP 会固定用于直连。上游握手失败不会自动切换到直连。

Clash YAML 限制为回环地址、rule 模式、支持的节点与组、内联 rule-providers 和 rules。无完整 Mihomo 配置兼容保证。App 导入可按节点跳过不支持的选项，独立配置保持严格校验。可导入字符串端口和常见浏览器预设 fp、client-fingerprint。tfo、Hy2 带宽、TUIC reduce_rtt 和 AnyTLS 空闲池参数仅作兼容提示。规则支持 REJECT-DROP、端口星号、内置目录可映射的 GEOIP 与 GEOSITE。过滤器与正则规则支持以 ^ 开头的连续正负前瞻，最多 8 个，不支持嵌套前瞻。独立进程只读取启动配置。Android 的 Rust 管理接口可以解锁加密的 .approute 备份。订阅下载是独立的显式操作。订阅地址可用 HTTPS 或 HTTP（本机或局域网主机可以不用 TLS，由用户选择）。`ar_subscription_fetch` 直连请求指定地址，HTTPS 逐跳校验证书，最多跟随 5 次重定向：同一主机和实际端口（主机不区分大小写，省略的端口按协议取 80/443），或同一主机从 HTTP 升到 HTTPS，从不从 HTTPS 降到 HTTP；也允许 GitHub 的 HTTPS /raw/ 链接跳到 raw.githubusercontent.com，单个正文上限 4 MiB，超时 10 秒。不支持压缩响应。Mac、iOS、Android 和路由器的订阅与外部规则集都由内核的订阅源（`ar_sources_open`，PL2-M3）读缓存、下载、按周期刷新和退避；运行中的下载优先经“节点选择”，只在策略允许时回退直连。允许直连的域名通过实际解析结果识别本机或局域网地址。严格模式或受保护域名不做直连 DNS 预查，已知内网名称及本地地址也不交给外部节点。启动时尚无运行策略的引导下载仍使用原有解析路径。内核下载不了的已存地址（如端口越界）只让该订阅失败。Android 的缓存加密，其他端不加密。真实地址、凭据和订阅文件不要提交。

自动选择默认容差 100 ms。未显式配置时，url-test 在 iOS 的间隔是 1800 秒，其他平台为 300 秒，闲置组可跳过周期探测。当前节点拨号失败时请求重测，有可用候选的普通自动组会尝试下一个节点。若握手迟迟没有结果，根据历史延迟等 0.8 至 2 秒再并行尝试，最多同时 3 个。只有胜者收到应用数据，手动固定节点、链式代理和明确拒绝的选择不会借此改成直连。

### DNS、Fake-IP 与 TUN

- dns.listenPort 在 127.0.0.1 提供 UDP 和 TCP DNS。tunServers 列出需要内置 DNS 处理的目的 IP，端口为 53。hosts 支持单个地址，routes 按最长域名后缀选择明文服务器，upstream 是默认服务器。支持 UDP 截断后重试 TCP 和正向地址记录缓存，最多 256 项。
- fakeIpRange 支持 IPv4 /16 到 /29，从网络地址加 4 开始循环分配。fakeIpFilter 按后缀排除。模拟地址在分流前恢复成域名，未知映射拒绝。filterAAAA 抑制 AAAA，并对 SVCB 和 HTTPS 返回空答案，避免客户端通过 ipv6hint 取得 IPv6 地址。切换配置保留池，修改池范围或监听端口需要重启。池未跨进程持久化。
- dns.secure 支持 dot 和 doh，使用 address 指定 IP 与端口，serverName 校验证书，caDer 可指定 Base64 DER 信任根，via 可指定代理或组。DoH 使用 HTTP/1.1 POST，默认 /dns-query。配置 secure 时优先加密解析，失败不会自动回退到明文。systemDomains 是真实地址查询时的系统解析例外。countrySet 指定代理域名先查直连答案时判断为国内地址的规则集，默认 geoip-cn。gateway（listen、blockHttpsSvcb、remoteDoh）让解析器以网关身份应答局域网客户端，只由路由器守护进程设置（RR2）：解析器在 listen 上监听，不再需要 listenPort，同时给出时两者端口必须相同。监听地址、网关模式和 fakeIpRange 在启动时固定，apply 改动它们会被拒绝，需要重启。代理服务器自身可能需要系统解析引导。严格请求仅允许本地答案或经过代理的加密上游。
- 宿主负责创建和配置 TUN、系统路由和出站回环保护。Linux 可使用 `approute-rs --tun-fd FD CONFIG` 传入已继承的非阻塞裸 IP 文件描述符，MTU 1500，不能带包信息头。命令本身不修改路由。Android 通过 ar_tun_attach_fd 使用同样的通路，库会复制 fd。iOS 通过 ar_tun_inject、ar_tun_read 交换批量数据，关闭时先 cancel，等待读取线程结束后 stop。
- TUN 使用 smoltcp 处理 IPv4/IPv6 TCP 与 UDP，正常内存压力下，每实例最多 256 个 TCP 会话（含最多 96 个半开连接）和 256 个普通 UDP 会话。半开超时 10 秒，半关闭且无进展超时 30 秒，收发队列均为空且无数据进展 300 秒时回收已建立连接。UDP 路由创建失败后短暂缓存 2 秒，切网或重载时清空。UDP 未收到回包时空闲 15 秒到期，收到回包后双向空闲 90 秒到期。满载时优先清理已过期会话，再按空闲时长回收无回包至少 10 秒或双向空闲至少 45 秒的 UDP 会话。TCP 满载时只替换长期空闲且收发队列为空的连接，正常压力下已建立连接的回收门槛为 180 秒。发往 tunServers 的 UDP DNS 查询单独处理，最多同时处理 64 个请求，完成后释放。iOS 进程余量低于 16 / 8 MiB 时分别降为偏紧 / 危险，回升到 10 / 18 MiB 后逐档解除。两端也可由宿主上报压力。偏紧和危险时 TCP、UDP 各自的新增准入上限降至 160 / 64，已有活跃连接继续工作。查看 traffic 中的 tunDnsBusy、tunUdpFull、tunTcpFull 可分别核对 DNS、UDP、TCP 因容量不足丢弃的次数，重传可能重复计数。批次最多 64 帧、512 KiB。iOS 入站拥塞时暂停读包，缩小批次并最多重试 5 次。出站发送前预留队列空间。tunInputFull 统计被拒绝的帧次（含重试），tunOutputFull 统计出站拥塞事件。iOS 容量快照的 tunInputDropped 和 tunOutputDropped 分别记录宿主最终放弃的入站帧和系统写入失败的出站帧。暂不支持 IP 分片、IPv6 扩展头和完整 ICMP。状态接口提供字节数、活跃连接、DNS 计数和策略组状态。手动测速的 ar_core_probe 或 ar_link_probe 会复制节点引用，调用 ar_probe_run_and_free 消费一次。默认通过节点访问 www.gstatic.com/generate_204，最多四路并发，Android 手动测速限时七秒，其他平台五秒。计数不跨进程保存。

TUN 和 macOS 透明代理中按地址打开的 TCP 连接，若目标端口为 443、8443（TLS）或 80、8080 至 8880（HTTP），内核先读取 TLS SNI 或 HTTP Host，再用该域名重新匹配规则。与 Go 的 V2 一致，这样自带 HTTPDNS 的应用（如抖音图片）也能命中域名规则。首字节最多等 1 秒，其余部分最多再等 1 秒。读到的字节原样先发给出口。IP 规则使用应用连接的地址，不另行解析域名。代理出口收到域名。直连先连应用选择的地址，失败或 2 秒未连上时再解析域名，与原连接并发补拨（SN1）。内网后缀、有单独 DNS 路由或交给系统解析的域名只连应用地址。严格流的 IP 规则同样使用应用地址，仍禁止直连。本地网络、Tailnet、Fake-IP、主机强制路由和截获的 DNS 不嗅探。同一目标连续读不出域名时，10 分钟内不再等待。

iOS 在切网和唤醒时通过 network 控制请求更新系统 DNS 上游，保留 Fake-IP 映射和手动选择。network 请求还可带 interface（物理网卡序号，0 为不绑定）和 keepalive（TCP 保活空闲秒数，限定在 300 至 600），只作用于收到请求的实例；只带这两项的请求不触发切网处理。iOS 宿主每次路径变化时发送这两项，回环目标不绑定网卡。自动测速和基于内核的手动测速使用当前策略的真实地址解析器。独立分享链接测速没有内核配置，使用系统解析。

隧道内 UDP DNS 应答按 EDNS 通告和 TUN MTU 的较小值限制，超限时返回带 TC 标志的应答供客户端重试 TCP。配置重载后，对无需再次查询应用归属或解析域名即可明确匹配 REJECT 的存量 TCP 连接发送 RST。切换节点不会主动断开已有 TCP 流。

macOS 透明代理按 DNS 查询名或应用策略选择出口。非严格的内网或分域名查询优先用原解析器。按查询名选中代理时使用节点 DoH，复用同一节点的空闲连接。严格策略不回退到明文直连。UDP 域名提示仅用于最初的 IP 和端口组合。

### 加密代理和传输

[传输示例](examples/transports.yaml)包含七种回环测试配置，默认拒绝流量。以下组合已通过独立服务端的 TCP 和 UDP 双向测试。

| 协议 | 传输 | 配置要点 |
| --- | --- | --- |
| VLESS | TCP、WebSocket、gRPC、XHTTP | JSON 默认 TLS，Clash YAML 与分享链接按其 TLS 开关处理。普通 UDP 为固定目标封装 |
| Trojan | TCP、WebSocket、gRPC | 必须启用 TLS，使用 Trojan UDP 封装 |
| AnyTLS v2 | TLS 上的原生帧 | 需服务端返回成功的 SYNACK。UDP 使用 UoT v2 的固定目标模式，可在 SYNACK 前发送首个数据报，其余收发等确认成功后继续 |
| VLESS REALITY | TCP、gRPC、XHTTP，TCP 可配 Vision | X25519 公钥、short-id 和 SNI。Vision 需外层 TLS 1.3，UDP 自动使用 XUDP |
| VMess AEAD | TCP、WebSocket、gRPC | alterId 为 0，支持固定目标 UDP 或 XUDP |
| Hysteria2 | QUIC，HTTP/3 认证 | 密码认证，按服务器授权启用 UDP 数据报 |
| TUIC v5 | QUIC | UUID、密码，UDP 支持 native 数据报和 quic 单向流 |

常规 TLS 按 serverName 校验服务端证书。未指定时先取 WebSocket Host 中的主机名，再取节点地址。Apple 平台普通 TLS 使用系统信任策略并禁用证书链网络获取。caDer 可提供独立私有信任根。普通 TLS 节点也可用 fingerprint 指定 SHA-256 证书指纹，不能与 caDer 或 REALITY 合用。alpn 接受协议列表，普通 Trojan 默认声明 h2、http/1.1。原有 Android 本地 Hysteria2 节点显式配置的 skip-cert-verify 只作用于对应节点，此时服务器身份未经验证。普通订阅不能通过该字段自动关闭校验。iOS 只对升级前本机快照中完全一致的手动 AnyTLS、Hy2 链接继承 insecure 例外。macOS 缺少可信的升级前快照，对未提供证书指纹且要求跳过校验的链接继续拒绝。明文 VLESS 仅用于可信链路。本轮互通使用 TLS。

- WebSocket 使用 network=ws。ws-opts 支持 path 和 headers.Host，JSON 也可写 wsOpts。分享链接用 type=ws、path 和 host。使用 tokio-tungstenite 完成 HTTP/1.1 Upgrade，单条二进制消息上限 1 MiB。支持路径或链接的 ed 参数。YAML 单独指定 max-early-data 时需一并提供 early-data-header-name。早期数据头限 Sec-WebSocket-Protocol 或 X- 开头的名称，暂不支持其他自定义请求头和压缩扩展。
- VLESS XHTTP 使用 HTTP/2，支持路径中的会话和序号、请求体上传，以及 stream-one、stream-up、packet-up。auto 在 REALITY 下用 stream-one，其他情况用 packet-up。仅接受 path、host、mode、no-grpc-header 配置，不支持 extra、HTTP/3、自定义位置或跨连接复用。三种模式已用内存 HTTP/2 对端验证，尚未验证公网服务端互通。
- gRPC 使用 network=grpc 和 grpc-opts.grpc-service-name，JSON 也可写 grpcOpts.serviceName。分享链接用 type=grpc 和 serviceName，可带 mode=gun。使用 h2 承载[单流 Tun 和未压缩 Hunk 消息](https://github.com/XTLS/Xray-core/blob/main/transport/internet/grpc/encoding/stream.proto)，单条上限 1 MiB。服务名支持字母、数字、英文句点、短横线和下划线。暂不支持多流 TunMulti。部分服务端收到应用数据后才刷新响应头，此时本地 CONNECT 成功只表示请求已发出，服务名错误将关闭连接。
- [AnyTLS v2](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md) 支持[分享链接](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md)、JSON 和 Clash YAML，链接默认端口 443。每条 TCP 流或 UDP 目标使用单独 TLS 会话，尚无空闲会话复用和 v1 回退。填充策略只更新同一节点的后续会话。策略输入最多 8 KiB，总长度预算 64 KiB，单步最多 16 KiB。客户端只报告错误类型，不打印服务端告警正文或订阅密码。

#### VLESS、VMess 和 XUDP

- [REALITY](https://github.com/XTLS/Xray-core/blob/main/transport/internet/reality/reality.go) 使用 TLS 1.3 和 X25519。Clash 设置 tls、servername 和 reality-opts，JSON 可用 serverName、realityOpts.publicKey 和 realityOpts.shortId。分享链接使用 security=reality、sni、pbk、sid。公钥为 32 字节的 URL-safe Base64，短 ID 为 0 至 16 个偶数位十六进制字符。专用校验器验证服务端证明和握手签名，拒绝目标站的常规证书。该模式不叠加 caDer。可导入常见 fp 预设和 spx 路径，仅用作兼容提示。握手使用 rustls，不模拟浏览器，也不执行 spiderX。可在 reality-opts 设置 support-x25519mlkem768 锁定混合或传统密钥交换。默认普通 TCP 首试 X25519，收到缺少 REALITY 证明的有效格式证书时可重拨一次尝试混合组。混合组和拒绝普通证书已通过本地测试，仍需服务端互通验证。暂不支持 REALITY 叠加 WebSocket。升级 rustls 后需重跑互通测试，ClientHello 布局或随机数请求顺序变化时连接会失败。
- Vision 采用 flow=xtls-rprx-vision，仅用于 VLESS 的 TCP 传输。仅在确认内部 TLS 1.3 握手后允许切换到直接传递内部密文。普通 VLESS 和 VMess 使用 packet-encoding=xudp 启用 XUDP，JSON 也支持 packetEncoding。每个目标独立维护一条流，发送负载限制为 1 至 7526 字节。
- [VMess](https://www.v2fly.org/developer/protocols/vmess.html) 支持标准 URL 和 Base64 编码的 v2rayN JSON 两种分享链接。链接默认启用 XUDP，URL 的 packetEncoding=none 仅启用 TCP。可导入常见 fp 预设，使用 rustls 握手。支持 global-padding。cipher 为 auto 或 aes-128-gcm 时选择 AES-128-GCM，也可选 chacha20-poly1305。JSON 默认开启 TLS，Clash YAML 需要显式启用。拒绝旧版非零 alterId、明文数据算法及跳过校验。协议使用 16 位块序号，每个方向最多处理 65,536 个加密块，耗尽时关闭，防止复用 nonce。长连接和高包率 UDP 需留意重连。TCP 发送端每块最多 8,160 字节，满块时约 510 MiB 达到上限。

#### QUIC 出口

- [Hysteria2](https://v2.hysteria.network/docs/developers/Protocol/) 接受 hysteria2 和 hy2，使用 h3。支持 obfs=salamander 和 obfs-password。ports 可写单个端口、逗号列表或闭区间，例如 `"8443,9000-9010"`。hop-interval 单位为秒，默认 30。分享链接可将端口列表写在服务器名后。客户端从随机端口开始，之后按间隔轮换目标端口，保留同一个 QUIC 会话。服务端各端口须转发到同一个实例。未实现指定带宽的速率控制。
- [TUIC v5](https://github.com/tuic-protocol/tuic/blob/dev/SPEC.md) 的 udp-relay-mode 默认 native，quic 使用单向流。服务端没有认证成功回执，本地 CONNECT 成功后仍可能因凭据错误关闭。两种 QUIC 协议默认使用 cubic，也可用 congestion-controller 选择 bbr 或 new_reno。JSON 可用 udpRelayMode 和 congestionController。分享链接支持 hy2://、hysteria2:// 和 tuic://，省略端口时使用 443。
- 同一节点的并发连接可共享活跃 QUIC 会话。UDP 按关联分发，单包上限 65,507 字节。每个目标最多保存 8 个未重组的数据报，每个最多 96 片，3 秒后过期。TUIC 单向流无需按路径 MTU 拆为协议分片。超时、格式错误或队列满时丢弃，不能保证交付。

独立 Rust 内核尚未支持 Tailscale。运行时不调用外部参考内核。页首的性能报告早于本轮传输扩展，未测试这里新增的协议。

### 链式代理

在 JSON 根或 appProfile 中添加 `"chains":[{"node":"落地","via":"入口"}]`，Clash 节点可指定 `dialer-proxy`。数据先到入口，再到落地。只在本地解析入口服务器，入口负责连接落地。入口可以是独立节点、url-test 或 fallback 组。自动组会排除所有落地节点。拒绝循环、多级链、DIRECT、REJECT、手选组入口和 QUIC 落地。缺失入口或没有剩余成员的入口组会阻止连接，状态中给出原因。

落地 TCP 支持 SOCKS5、HTTP CONNECT、Shadowsocks、Trojan、VLESS、VMess 和 AnyTLS。UDP 链路支持后四者的流式封装。链式 SOCKS5、HTTP 和 SS 的 UDP 请求会被拒绝。连接历史记录实际走过的节点，切换组不会改变已建 TCP 流的记录。

### 本机控制器和连接记录

默认不开放管理端口。独立进程由宿主同时设置 `APPROUTE_CONTROLLER_PORT` 和 `APPROUTE_CONTROLLER_SECRET`，端口 0 表示自动分配。Apple 宿主使用 `ar_core_listen`。上述宿主只接受 IPv4 回环连接，每个请求需要 Authorization Bearer 认证。Linux 路由器的管理入口见 RR1d。密钥来自宿主，不放进订阅。HTTP 头部上限 16 KiB，正文上限 64 KiB，最多 32 个并行请求。

| 操作 | 入口 |
| --- | --- |
| 版本、状态和计数 | GET /version、/status、/metrics |
| 节点、选择、测速和质量 | GET /proxies、GET 或 PUT /proxies/{name}，GET /proxies/{name}/delay 或 /quality |
| 活跃连接、最近记录、累计与分钟流量 | GET /connections、/history、/traffic/summary、/traffic/minute |
| 关闭连接 | DELETE /connections/{id} 或 DELETE /connections |
| 规则集和分流预览 | GET /providers/rules、PUT /providers/rules/{name}、POST /preview |
| 从原启动文件重载 | 独立进程 POST /reload。失败保留上一份运行配置 |

`ar_core_control` 和 `Core::control` 接受 JSON。op 支持 status、connections、history、clearHistory、close、closeAll、select、clearCache、apply、validate、preview、diagnose 和 probe。诊断只报告实际完成的策略与连接步骤。流量统计使用应用数据字节数。每个实例在内存中保存最近 256 条已结束连接，包含目标地址和进程信息，停止后释放。macOS 通过 ar_core_events 接收带 token 的连接事件。独立运行的 Rust 内核不提供 Go 路由器管理页。Mac 宿主另接入 ICMP 线路识别和 Tailscale 登录。

### Shadowsocks 和 UDP

[Shadowsocks 示例](examples/shadowsocks.json)仅用于本地联调，假设回环端口 18388 有匹配的服务端。SS 支持传统 AEAD 的 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` 和 `xchacha20-ietf-poly1305`，名称不区分大小写。另支持 [SIP022](https://shadowsocks.org/doc/sip022.html) 的 2022-blake3-aes-128-gcm、2022-blake3-aes-256-gcm、2022-blake3-chacha20-poly1305。SS2022 密钥必须是 Base64 编码的 16 或 32 字节随机值，AES 允许 [SIP023](https://shadowsocks.org/doc/sip023.html) 冒号分隔的身份密钥。SS2022 的 UDP 接收方向检查客户端会话标识、30 秒时间差和每个服务端会话的 1024 位重放窗口。暂不支持 SS 插件。旧协议规定的 MD5 密码派生仅用于互通。使用高熵随机密码，示例凭据不能用于实际部署。传统 AEAD 每个节点保存最近 8,192 个盐值的 128 位前缀，限当前配置生命周期，不能覆盖窗口外或跨重启的重放。AES-128-GCM 已通过独立 Mihomo 的双向 TCP 和 UDP 测试，其余传统 AEAD 目前以内部编解码测试验证。

SOCKS5 UDP 由同一个 TCP 控制连接管理。固定客户端 IP 和端口，控制连接结束或闲置 90 秒后释放。每个关联最多缓存 32 个目标，满时替换最久未使用的一项。实例最多有 256 个并行 UDP 出口。可经 DIRECT、SOCKS5、SS、Trojan、VLESS、VMess、AnyTLS、Hysteria2 或 TUIC 转发。SOCKS5 上游返回的中继 IP 必须与上游连接同 IP 或为未指定地址。遇到 SOCKS5 自身的分片、拒绝规则或 HTTP 上游时丢弃报文。原生 UDP 也按目标重新匹配策略，接入方式见下文。

### 接入宿主

[C 接口](include/approute_rust.h)是唯一的头文件，`scripts/check-abi.py` 核对它与内核和 Tailscale 后端（rust-tailnet）的导出，以及构建产物按类别（`--core`、`--tailnet`）应有的导出（ABI1）。用 `ar_core_start` 创建实例，`ar_core_apply` 原子替换配置，两者的 `ArCoreOptions` 带宿主目录、订阅源和 Tailscale 回调，可传 NULL。`ar_core_open_tcp` 接收目标端点和 `ArFlowOptions`（进程名、路径、应用标识、模式），返回由调用方关闭的阻塞 fd。拨号在后台完成，后续失败会关闭对端。停止调用并等待所有 API 调用返回后，用 `ar_core_stop` 释放实例。参见[可运行的 C 示例](tests/abi.c)。

`ar_core_open_udp` 接收同样的 `ArFlowOptions`，返回阻塞的 Unix SOCK_DGRAM fd。使用 [UDPWire](../TransparentProxy/Logic/UDPWire.swift) 的地址、端口和负载格式，一个消息对应一个数据报。应用关闭前发送单字节零，再关闭 fd。内核尽力发送双字节关闭通知，第二个字节为 0 正常、1 拒绝、2 严格模式禁止直连或 3 中止。切换节点或重载时重新核对出口，保留仍符合策略的直连路径。使用[Swift 联调测试](tests/udp.swift)可检查现有编解码器的互通。

同一原生 UDP 流或 TUN 源端点到不同直连目标时，按地址族共享本地端口，只接收已登记对端的回复。各目标独立拨号。对需要代理、拒绝或尚待解析的 UDP/443 流，透明代理返回拒绝，TUN 返回 ICMP 端口不可达，方便支持回退的应用改用 TCP。直连 UDP/443 和代理节点自身的 QUIC 握手不受此限制。

每个实例使用两个 Tokio 工作线程，限制 1024 条并发流。每个线程各有一个运行时，TCP 每次最多读 128 KiB，空闲流共享可复用缓冲区。

| 构建命令 | 产物（相对 rust-core/target） | 本次验证 |
| --- | --- | --- |
| `scripts/build-rust-core.sh host` | release/approute-rs、release/libapproute_rust.a | macOS arm64 实际收发及压测 |
| `scripts/build-rust-core.sh ios` | aarch64-apple-ios/release/libapproute_rust.a | arm64 静态库、Swift 扩展无签名编译和链接 |
| `scripts/build-rust-core.sh android` | aarch64-linux-android/release/libapproute_rust.so | arm64 动态库编译、16 KiB 对齐、C 符号检查 |
| `scripts/build-rust-core.sh linux` 或 `linux amd64` | x86_64-unknown-linux-musl/release/approute-rs | 静态 ELF 交叉编译 |
| `scripts/build-rust-core.sh linux arm64` | aarch64-unknown-linux-musl/release/approute-rs | 静态 ELF，裁剪前检查 ARM64 栈帧 |

交叉编译需安装对应 Rust target。iOS 需要 Xcode，Android 沿用项目 NDK 路径和 API 29。交叉构建 Linux 独立代理和路由器时，Zig 仅为 ring 提供头文件、C 和汇编编译器及归档工具。两个程序和 Linux 测试都由 `rust-lld` 链接 Rust 目标自带的 musl。请使用仓库脚本，直接用 `cargo zigbuild` 链接可能引入 Zig 0.16 的 SmpAllocator。打包前脚本用 `nm`（macOS 用 Xcode 的 `llvm-nm`，可通过 `LLVM_NM` 指定）确认 mallocng 符号，并拒绝含有 Zig 分配器的程序。Linux musl 目标没有动态库，Cargo 会提示跳过 cdylib。

HTTP 模块由 Cargo 默认特性 `modules` 提供，macOS、iOS、Android 构建和本机 `cargo test` 都包含。路由器和 Linux 独立代理不带模块：构建脚本传 `--no-default-features`，再按需加 `--features router` 或 `--features proxy`。这两个目标没有模块预算（[defaults.rs](src/platform/defaults.rs)），误开 `modules` 会在编译时报错。

### Linux ARM64 验证（RR1a）

在仓库根目录运行 `rustup target add aarch64-unknown-linux-musl`，然后运行 `scripts/build-rust-core.sh linux arm64`。ARM64 需要 Python 3 和 llvm-objdump（可用 `LLVM_OBJDUMP` 指定）。交叉编译时可用 `LLVM_STRIP` 指定 llvm-strip，找不到工具时保留符号。脚本将独立代理和校验文件写到 `.build/router/approute-rs-linux-{arm64,amd64}` 和同名 `.sha256`，可用 `ROUTER_OUT_DIR` 修改输出目录。此阶段独立代理仍读取自己的配置，不能替换运行中的 Go 守护进程 `approuted`。

- 在 Apple Silicon 上启动 Apple Container 后运行 `scripts/test-rust-linux.sh`。测试容器断网，只读挂载本次构建的测试程序、独立代理及示例配置。ARM64 Linux 测试机可直接运行同一脚本。
- 在一次性 Linux 虚拟机内安装 Python 3.12+、iproute2 和 nftables，使用具备 CAP_SYS_ADMIN 和 CAP_NET_ADMIN 的账户运行 `python3 rust-core/tests/router_netns.py`。它在三个临时网络命名空间内验证原始目的地址、出站标记和透明回包。预检使用测试套接字。下两节的 TCP、UDP 端到端测试运行真实 Rust 守护进程。

### Linux TCP 透明代理（RR1b）

`scripts/build-rust-core.sh router arm64` 生成路由器守护进程 `.build/router/approuted-rs-linux-arm64` 和校验文件。`router amd64` 构建 x86_64 版。两者都使用 Cargo 的 `router` 特性，沿用 Go 版的防火墙和 procd 脚本。

- 配置用例见 [rr1.yaml](../core/cmd/approuted/testdata/rr1.yaml)。支持 IPv4 TCP REDIRECT、手工节点、设备和严格目标规则、规则文件、内置快照、进程内节点绕过及 SIGHUP。默认最多 8192 个活动流，I/O 线程数取可用并行度，最多 32。可通过 `inbound.max_flows` 和 `inbound.workers` 覆盖。
- 只测 TCP 时可保留回环 DNS 监听地址和带密钥的回环控制器，保持 `tproxy_port` 为 0，`socks_listen` 为空。局域网监听、状态目录和重载行为见 RR1d。
- `scripts/test-rust-linux.sh` 检查出站套接字和解析器调用位置、构建两个 ARM64 程序并运行 Rust 测试。Apple Container 测试还移除全部 capabilities，验证标记失败时进程拒绝启动。
- 在上一节的隔离 Linux 环境，运行 `python3 rust-core/tests/router_tcp.py .build/router/approuted-rs-linux-arm64`。脚本自行创建临时客户端、路由器和上游网络，使用真实 Rust 守护进程及模拟 DNS、SOCKS 服务，测试 HTTP 首包、节点绕过、DNS 截断重试、并发和重载。QUIC 测试核对初始出站数据包及标记，不依赖外部节点。进程和测试程序各需超过 2100 个可用文件描述符。

### Linux UDP 透明代理（RR1c）

在上面的路由器配置中设置 `inbound.tproxy_port`（测试用 7893，默认 0 关闭）。`inbound.ipv6: true` 额外开启 IPv6 UDP 监听，TCP REDIRECT 仍限 IPv4。监听端口、标记和资源上限的变化需要重启。防火墙和策略路由由外部配置，守护进程不会自动安装规则。

可在 `inbound` 下按需覆盖以下默认值。

```yaml
udp_limits:
  clients: 2048
  local_clients: 256
  routes: 4096
  destinations: 2048
  direct_sockets: 4096
  queue_bytes: 8388608
```

- 客户端按源 IP 和端口计数，路径按客户端和目标地址对计数。`routes` 是全局上限，`destinations` 是每客户端上限。其他宿主仍使用 256 个 UDP 路径许可。同一客户端的同地址族 DIRECT 路径通常共用一个出口端口，只接受已登记对端的回复。
- RR1g 队列对照与验收采用每目标独立的先入先出队列。单目标上限为 512 包、768 KiB，取先达到的限制。RR1h 起，同一源 IP 的所有 UDP 源端口和目标合计最多 1 MiB（`queueLimits.deviceBytes`）。IPv4 映射地址按 IPv4 计。全局 `queue_bytes` 同时约束待发送包和回包，默认 8 MiB。待发送包按负载和内部地址头的合计长度计费，最小计费量为 128 字节或全局上限中的较小值。大包受字节限制，小包也不能无限积压。超过限制丢弃新包。多个目标同时占满设备预算，或者自定义的全局上限过低时，其他路径仍可能受影响。
- 网关每分钟仅在 DNS 错误或 UDP 队列丢弃增加时记录一次汇总（info/debug）。rssAnonBytes 和 rssPeakBytes 分别是匿名常驻内存和常驻内存峰值。路径双向空闲 120 秒后回收。路由器每个 DIRECT 目标的回包队列为 128 包，共享的透明回包队列为 512 包。成功重载策略会清空 UDP 路径，下一包重新匹配，已有 NAT 映射可能变化。
- 仅 Linux router 构建在原 System 分配器上计数。`rustHeapLiveBytes` 为尚未释放的 Rust 全局分配请求字节，`rustHeapLiveBlocks` 为块数，`rustHeapPeakBytes` 为进程启动以来的请求字节峰值。已包含缓存、容器预留容量及采样自身的临时对象，不包含线程栈、原生库独立分配、直接 mmap 或分配器开销。各计数独立采样，RSS 与存活字节之差不能直接当作碎片大小。
- 在控制器 `/metrics` 或 `/status` 中查看 `tproxyUDP` 和 `directUDPSockets`。新字段 `queueLimits` 给出实际配置，`queueWait` 的 `dequeued`、`totalUs`、`maxUs`、`over100ms` 统计已取出待发送包的数量、累计等待微秒、最长等待微秒和等待至少 100 ms 的包数。建连前的等待单列在 routeSetupWait（packets 和 maxUs），两项都不含取出后的网络写入时间。取消的任务释放预算，不计作已取出。队列耗尽时观察 `queueDropped` 与 `queueDrops` 各分项。目标包数或字节达限计入 `routeFull`，设备字节达限计入 `deviceFull`，全局字节达限计入 `byteBudget`。`refusedCached` 统计命中 5 秒拒绝缓存的包数，缓存最多 4,096 对源和目标地址，重载清空。命中缓存的 QUIC 拒绝仍计入 `quicBlocked`。已移除试验版本的 `startup*` 字段。
- 透明回包按启用的协议族各使用一个 UDP 原始套接字，要求 CAP_NET_RAW、透明代理和 SO_MARK 权限。只在核对会话代次后发送，按原目标地址设置 PKTINFO，UDP 头和校验和由 smoltcp 构造，IP 头由 Linux 生成。套接字接收过滤器丢弃入站副本。端口不需要独占，`replyMode=pktinfo`。发送遇到 EAGAIN 时计入 `replyBusy`，其余回包错误计入 `replyErrors`。检查 `replySent`、`replyPort41641Sent` 和 `lastReplyError`，成功发送计数不代表客户端已收到。
- 在 RR1a 的隔离 Linux 环境中启用 IPv6，运行 `python3 rust-core/tests/router_udp.py .build/router/approuted-rs-linux-arm64`。设置 `RR1_TEST_BURST=1` 可追加每批 32 到 512 包的突发测量。脚本用临时网络命名空间验证双栈通配端口冲突、透明收发、SOCKS5、设备规则、UDP/443 分流、自回环、重载、容量限制和 300 个并存目标。真实 NAT 类型、长连接与吞吐量留待 R66S 验收。

### Linux 局域网服务与控制器（RR1d）

仅 `router` 特性的 Linux 守护进程开启下列行为。样例见 [router_gateway.py](tests/router_gateway.py)，其中的地址、密钥和上游仅用于一次性网络命名空间。构建命令和测试环境见 RR1a、RR1b。生产切换已于 2026-12-17 完成，长期验收见 RR1 真机验收清单。

- **局域网 DNS**　默认 `dns.listen: ':1053'`，在 IPv6 可用的 Linux 上同时接收 IPv4、IPv6 的 UDP 和 TCP 查询。可显式指定 IP，端口至少 1024。UDP 回包最多 1232 字节。网关为 TCP DNS 长连接和 UDP DNS 请求分别保留 64 个并发名额。仅回环请求可使用完整的 /32 或 /128 ECS 提供设备地址，向上游转发前清除 ECS。支持 `dns.hosts` 的单 IP 映射和 30 秒 TTL。默认过滤 HTTPS/SVCB，AAAA 过滤默认跟随 `!inbound.ipv6`，两者可分别覆盖。
- **解析路径**　`direct_servers` 接受最多四个明确的非本机 IP 和端口。严格查询跳过直连试探，无法代理时返回 SERVFAIL。普通 MATCH 查询可用 `cn_ip_fallback` 指定的 IP 规则集确认国内响应，默认 `geoip-cn`，空字符串禁用。代理 DNS 用 `remote_doh`，支持 `https://IP/dns-query` 和 `tcp://IP:端口`。路由器默认使用 `https://1.1.1.1/dns-query`。三端保留原解析策略。
- **控制器与 SOCKS5**　默认控制器地址为 `127.0.0.1:9091`，必须设置非空 `controller.secret`。仅静态页面 `/`、`/ui`、`/ui/*` 可匿名 GET，API 要求 Bearer 密钥，同时接受配置的 `controller.base_path` 前缀。可选 `inbound.socks_listen` 按来源 IP 应用设备策略，仅支持无认证 CONNECT。若监听局域网，须由外部防火墙限定可信来源。
- **管理**　`GET /router/config` 返回脱敏配置，`GET /router/devices` 合并 dnsmasq 租约和设备名，单地址设备名优先。`GET /router/availability` 返回 UTC+8 七天逐小时数据。每分钟探测本机 DNS，配置 SOCKS 后也经它探测 Gstatic。首次取样后写盘，此后每 15 分钟保存一次。停止服务时也会保存。管理页内存字段 `memAlloc`、`memSys` 取自进程 RSS 和虚拟内存。今日流量由内核的共享账本按系统时区统计，重启后保留（PL2-M2），最多每 15 分钟写一次，停止服务和 WAN 变化时立即写入。
- **重载**　SIGHUP 或 `POST /reload` 重新读取 YAML，失败保留旧策略。重启项保留运行值，字段名见 `/router/config.restartRequired`。使用 `PUT /router/mode` 和请求体 `{"mode":"rule"}` 切换到规则模式，另支持 `global`、`direct`。整份策略发布会重建 UDP 路径。单独更换组成员时按组和协议关闭旧路径，保留无关连接。
- **磁盘和订阅**　Rust 状态写到 `home_dir/rust/`，包括出站模式、选择（`selections.v2.json`）、今日流量（`traffic.v1.json`）、Fake-IP 日志、订阅和规则缓存、可用性及崩溃记录。OpenWrt 的 `/var` 在内存盘上，`home_dir` 应放在闪存（R66S 用 `/etc/approuted/state`），位于内存盘时启动日志会提示。可读取 Go 的模式、选择和可用性历史作为初始值，不覆盖 Go 文件。远端订阅可用 HTTPS 或 HTTP，外部规则集要求 HTTPS。订阅间隔缺省为 86400 秒，约每分钟检查到期情况。已有缓存先用缓存，未缓存的远端来源在启动时下载并校验。`-check` 和 `-print-dns-mode` 不下载，缺少缓存时仅能验证静态部分，`-check` 会明确提示。启动时下载或编译失败不会报告就绪。
- **防火墙**　守护进程用 `nft -f -` 更新已有的 `inet approuted node_bypass_v4`，集合未就绪时每 2 秒重试。每 30 秒只读检查其他代理规则和进程。冲突且本机 UDP 异常活跃时，本机会话上限临时降至最多 16，查询失败保留上次已知冲突。基础 nftables、策略路由和 dnsmasq 仍由外部配置。

在同一个隔离测试环境中运行下列命令。第二条命令中的 Go 参考程序可从 `core/` 用 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags approute_no_tailscale -o ../.build/router/rr1d-go ./cmd/approuted` 构建。带第二个二进制参数时仅运行 Go 端的共同字段检查。设置 `RR1_TEST_CONFLICT=1` 可单独加测真实冲突规则下 64 条本机 UDP 会话触发限额以及冲突清除后的恢复，约需一分钟。

```sh
RR1_TEST_HISTORY=1 python3 -B rust-core/tests/router_gateway.py .build/router/approuted-rs-linux-arm64
python3 -B rust-core/tests/router_gateway.py .build/router/approuted-rs-linux-arm64 .build/router/rr1d-go
```

### 客户端构建

- macOS 使用 `scripts/build.sh`。默认的 `APPROUTE_MACOS_CORE=APPROUTE_RUST_CORE` 把 Rust 代理和 [rust-tailnet](../rust-tailnet/README.md) 合成一个静态库，内置 Tailscale 和 ICMP 线路识别也用 Rust。使用 `scripts/build.sh APPROUTE_MACOS_CORE=APPROUTE_GO_CORE` 构建原 Go/V2 版本，它自带 tsnet 和 V2/lineprobe。两种构建的头文件和静态库分目录保存。iOS 见[独立构建说明](../docs/ios-sideload.md)。
- 运行 `scripts/test-rust-macos.sh` 验证扩展链接、桌面端控制器、内置规则、切网、256 条并发 UDP 路径下的增强 DNS、重启恢复、内核的订阅刷新、旧缓存迁移和临时 Tailscale 网络。测试独立进程使用专用构建标签和临时目录，不安装系统扩展，不登录现有账户。
- macOS 的 Tailscale 地址范围为 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48`。开启时按目标地址交给内置节点，失败不回退到物理网络。Rust 版的身份保存在内核目录下的 `tailscale-rust/`，Go 版沿用 `tailscale/`，两者互不读写。增强模式通过本机节点的设备列表回答所属 MagicDNS 域的地址查询。仅 Tailscale 模式不下载订阅。
- Mac 的内置和自定义内网域名使用非严格模式直连规则。系统补充解析器的域名仅影响 DNS 和已决定直连的 TCP 连接，不自动获得直连权限。动态更新清除 DNS 缓存。标记为可回退的应用策略优先使用指定目标，在自动选择组连续两轮探测失败后可改用健康成员，最后直连。严格策略不会放宽为直连，选中拒绝的组保持拒绝。缺失目标和空组会报告给界面。
- iOS 和 Android 的 Rust 宿主通过 `ArCoreOptions` 同时注册 Tailscale 拨号器和 MagicDNS 回调，热更新时继续绑定同一会话。Tailscale 地址段优先交给内置节点，Android 应用拦截仍生效。隧道 DNS 在 Fake-IP 和 AAAA 过滤之前查询本地设备缓存。完整的本网络设备名不走公共解析。关闭 VPN 后注销回调所属会话，密钥留在本机。参见 [iOS](../docs/ios-sideload.md) 和 [Android](../Android/README.md)。
- Android 仅提供 arm64-v8a。JNI 访问宿主的应用归属查询，应用策略无法判定时拒绝。按包名强制代理时要求“节点选择”实际选中代理。仍由 VpnService 配置系统接口并排除本应用。
- Android 的导入、导出、旧选择迁移、订阅增删、连接历史和统计使用 Rust。Keystore、系统应用归属和 VPN 生命周期保留在 Kotlin。加密备份沿用 MIG1，使用 PBKDF2-SHA256 和 AES-256-GCM。无密码导出不携带节点正文、分享链接或订阅密钥。订阅可用 HTTPS 或 HTTP，外部规则集只允许 HTTPS。
- macOS 支持带 token 的连接事件、路由诊断、受支持 Clash 子集的导入预览和规则集探测。Apple 与 Android 支持外部文本和 YAML 规则集，加载时由宿主显式提供。部分 Clash 字段仍不支持。
- Mac 在原内核目录沿用 `fakeip.v2`，手动选择和今日流量存在 `selections.v2.json`、`traffic.v1.json`。旧的 `selections.v1.json`、`traffic.json` 由内核并入新文件，写入成功后删除。订阅和外部规则集由内核的订阅源保存在同一目录，按设置的周期更新，手动更新的订阅不定时下载，离线时不下载。没有可用节点的新正文不替换上次可用的配置。PL2-M3 之前扩展自己写的 `mac-subscriptions/`、Go 的 `subscriptions/`、`rulesets/` 和旧键的规则缓存在启动时导入内核，能读的都导入，全部读到并写入后删除，有读不出的就全部保留到下次。
- Mac 透明代理对发往 53 端口的 UDP 使用单独配额。网络接口变化时按本地地址清理连接，主要网络变化时关闭旧连接并刷新 DNS、UDP、QUIC 和线路探测状态。iOS 和 Android 的 TUN 端口绑定由各自的包隧道管理。

## 让现有 App 使用 Rust 关键词索引

在原有构建环境中设置 `APPROUTE_RUST_KEYWORDS=1`。对应脚本只链接关键词库，关闭 Rust proxy feature，不创建第二个网络运行时。以下示例把实验产物与默认构建分开。

```sh
APPROUTE_MACOS_CORE=APPROUTE_GO_CORE APPROUTE_RUST_KEYWORDS=1 APPROUTE_CORE_OUTPUT=.build/check-mac scripts/build-core.sh
APPROUTE_RUST_KEYWORDS=1 APPROUTE_CORE_OUTPUT=.build/check-ios scripts/build-core-ios.sh
```

macOS、iOS 已分别链接测试程序。正常构建时省略 APPROUTE_CORE_OUTPUT。只有连续域名规则段里至少有 32 条关键词，且该段没有正则或通配符时才启用索引。精确匹配、后缀、原始顺序、AND 条件及续查仍由 V2 协调。Rust 构建索引失败时保留 Go 的逐条判断。Linux/OpenWrt 现有纯 Go 构建保持不变。

## 控制构建目录大小

本项目关闭开发和测试配置的增量编译与调试信息。常规验证使用 release 构建，复用现有依赖。只运行主机命令时不构建其他平台。默认的关键词库构建继续与主库分开，防止静态库相互覆盖。

从 AppRoute 根目录运行以下命令，第一行预览。等构建、测试和压测结束后再执行第二行。保留各平台的发布产物、源码、评测数据、全局 Cargo 依赖及 Rust 工具链。下一次构建需要重新编译被清理的依赖。

```sh
python3 scripts/trim-rust-cache.py
python3 scripts/trim-rust-cache.py --apply
```

清理范围限于本项目 `rust-core/target` 内的编译中间文件、临时测试程序和 Zig 编译缓存，以及可选的本地 Go 压测缓存 `.build/rust-go-cache`。不清理系统默认 Go 缓存。

## 验证

`scripts/build-rust-core.sh` 在 Apple Silicon、iOS 和 Android ARM64 发布构建后运行 `scripts/check-rust-stack.py`。脚本读取优化产物，发现超过 128 KiB 的单个函数栈帧就停止打包。它识别 LLVM 常见的立即数栈分配和逐页探测循环，无法给出整条调用链的栈峰值。发布测试另在 512 KiB 线程上执行真实回环拨号。

```sh
scripts/test-rust-core.sh --native
scripts/test-rust-macos.sh
scripts/test-rust-ios.sh
scripts/build-rust-android.sh
# 先在 Android 工程完成 :app:compileDebugKotlin
scripts/test-rust-jni.sh
(cd rust-core && python3 -B tests/interop.py)
# 仅复测本轮协议
(cd rust-core && python3 -B tests/interop.py ss22 hops chain hysteria2 tuic vmess reality vision xudp)
# 额外验证 Go 索引和原内核
scripts/test-rust-core.sh

```

JNI 联调使用本机 JDK、Kotlin 编译产物和模拟网卡。基准额外使用 Python 3 生成临时 Go 构建覆盖文件。Cargo.lock 固定依赖。[依赖清单](DEPENDENCIES.md)按四个目标平台生成，区分独立内核和关键词库。更新 Cargo.lock 后运行 `python3 scripts/rust-dependencies.py` 并检查差异。现有 Go 许可检查不覆盖 Cargo，分发 Rust 产物前还需核对并附上适用的许可文本。

### 移动端验证

在移动端测试命令前加 `MOBILE_TEST=modules`，可切换为[模块测试](tests/mobile_modules.c)，通过生产 ABI 验证 cron、模块内脚本存储、热加载、手动面板和停用。Android 另有[调试 APK 测试](../scripts/test-android-modules.sh)，在模拟器直接加载应用类和 JNI，验证示例文件的参数、路由优先级、HTTP 响应与模式切换。

从仓库根目录运行。Android 先构建 arm64 Rust 库。真机和模拟器脚本单独运行 [C 测试程序](tests/mobile.c)，不安装 App、不接管网络。若 iOS 模拟器原本已关机，结束后会将它关机。每一轮重新创建内核，完成 10 次热更新、100 条 TCP 和 1,000 个 UDP 回环报文，并核对事件及流量计数。ROUNDS 可取 1 至 100。

```sh
scripts/build-rust-android.sh
scripts/test-rust-mobile.sh android emulator-5554
ROUNDS=100 scripts/test-rust-mobile.sh android-device "$ANDROID_SERIAL"
scripts/test-rust-mobile.sh ios "$SIMULATOR_UDID"
```

使用 [移动端会话容量短测](tests/mobile_capacity.c) 时，Apple 走批量包接口，Android 走非阻塞文件描述符。测试同时保持 256 条 TCP 和 256 条 UDP，校验双向数据以及 1,024 次 DNS 查询，然后注入内存压力、恢复正常档位，并验证满载回收。测试只访问本机回环。Apple 记录测试进程的物理内存峰值，Android 记录峰值 RSS。模拟器数值不代表真机的 VPN 进程。

```sh
MOBILE_TEST=capacity scripts/test-rust-mobile.sh ios "$SIMULATOR_UDID"
MOBILE_TEST=capacity scripts/test-rust-mobile.sh android emulator-5554
```
