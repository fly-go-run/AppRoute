# V2：逐步替换成不含 GPL 的 Go 内核

状态：R0–R10 已完成（2026-10-10/11），本文保留为设计记录，正文仍是 2026-10-09 计划阶段的写法；现行状态见 `docs/specs/V2-R9-S8-R10-validation.md`。owner 的方向：内核用 Go 自研，把 GPL 的部分**一块一块替换**，不另起炉灶再整体切换；可能只在官网发 Developer ID 版，但要随时能上 Mac App Store。本计划经 GPT（codex-advisor）两轮复核，采纳的修改已写进正文，分歧见第 6 节。

## 0. 原则

- **逐个击破，产品始终可用。** 新组件写在 `V2/`，是独立的 Go 包，用自己的类型和接口（标准库连接、自己的回调），不 import mihomo，不暴露 `C.Metadata`，也不把 mihomo 对象藏在 `any` 里。`core/engine` 用一层适配器（必要时加一个小的 mihomo 钩子）把新组件接进去，替掉 mihomo 对应的那块。每换一块，受影响的正常路径和网络不变量都要验证，owner 照常日用。
- **混合方案：调度器重新写，提前开工。** 叶子组件（规则数据、匹配器、协议、组、DNS）逐个接进 mihomo 替换；TCP/UDP 调度这个枢纽不去拆 mihomo 的 tunnel，而是在 V2 里重新写，在第一个新协议能用之后就做端到端试用，再把已替换的组件逐个接上，最后接管。某个组件如果要深改 mihomo 的好几个子系统才能接进去，就不走适配器，直接接到新调度器上验证，不为过渡架构再造框架。
- **适配器是工程边界，不是法律隔离。** 只要构建里还链接着 mihomo，整个扩展就是 GPL 组合作品；分目录、分 module 都改变不了这一点。所以中途的任何构建都不能对外上架。实现 mihomo 接口的适配器和钩子算过渡代码，最后全部删掉。V2 里独立原创的包从第一天起就可以用非 GPL 许可证。
- **借鉴可以，照抄不行（owner，2026-10-09）。** 自研也是站在前人的基础上：mihomo、sing-box、Xray、anytls-go 等开源实现（包括 GPL 的）都可以读，可以理清它们的思路、边界情况和踩过的坑，必要时也可以反编译别的客户端看它的做法。落到 V2 的代码由我们按自己的设计重新写：不复制代码，不对着别人的文件逐行或逐函数改写。我们不宣称 clean-room，靠的是自己的 spec、测试和提交历史说明代码是独立写的。`core/engine` 里我们写的代码可以带进 V2，但要逐个文件确认没有夹带 GPL 代码，再替换其中调用 mihomo 的部分（例如 `profile.go` 用了 mihomo 的 trie，`preview.go` 调它的路由，`decisions.go` 依赖它的 tracker）。测试夹具同样检查。
- **许可证闸门从第一天开始。** `V2/go.mod` 不能 require 任何 GPL / LGPL / AGPL 模块，也不能 require mihomo 和 `github.com/sagernet/*`。CI 用 `go-licenses` 检查**实际发布的构建**（CGO=1、发布用的 build tags、darwin/arm64 的 c-archive），并扫描拷进来的源码和打包的数据。白名单：MIT、BSD-2/3、Apache-2.0、ISC、MPL-2.0、CC0、Unlicense；数据另有 CC BY 4.0。
- **对 Swift 一侧的改动尽量小。** C ABI（`core/approutecore.h`）不变。App 还在用 REST 控制器（`App/Logic/ControllerClient.swift`：`/proxies`、切组、测速、`/connections`、规则集查询与刷新、`/version`），V2 保留这一个子集，返回同样的 JSON。默认配置、旧 profile、规则集缓存和快照要做迁移（见 §1 第 14 项），不是换个编译开关就完事。
- **性能对标原来，不只是功能能用（owner，2026-10-09）。** 每替换一块，都要和 mihomo 原来那块在同样的真实负载下比性能（基准测试含适配层的开销），新的不能更慢，目标是更快；做不到的情况要说明原因，不能悄悄合并。
- **对照 mihomo 的修复（owner，2026-10-09）。** mihomo 经过大量实际使用的考验，修过很多边界问题，我们的测试未必覆盖得到。协议内部直接用的是参考实现（Xray、Hysteria 官方库），修复随上游来；要对照的是**我们自己写的集成层**：关闭和半关闭、唤醒阻塞的读写、超时和取消、首包与组的并发拨号、网络变化后重置会话、UDP 按目的地、链式入口拨号，以及规则、策略、DNS 这些我们自研的部分。读 mihomo 对应的实现和提交历史，列出修复：我们是否已覆盖、是否相关；相关又缺的，把思路用到我们自己的代码里并补测试（不复制代码）。按普通用户影响分轻重，交付里附一张对照表。
- **更好的设计可以推翻文档（owner，2026-10-09）。** spec 和本计划写的设计（数据结构、接缝位置、替换顺序、用哪个依赖）都只是当时的最佳判断。实现时发现开源项目或其他客户端有更先进的设计、更好的性能，就提出来并改文档，不为了符合文档而放弃它。要有依据（基准测试、对方的做法、取舍说明），由 orchestrator 更新 spec 后照新设计做。不能推翻的只有网络不变量、许可证闸门和「不复制代码」。
- **验收看行为，不看握手。** 每个替换步骤都对照一张「行为契约矩阵」（§5），并在签名的真机扩展上跑真实数据路径。`PreviewRoute` 双内核对照有用，但证明不了真实拨号、UDP 回包和 DNS 没有泄漏。

## 1. 需要我们自己开发的

「来源」一栏说明有没有我们自己的代码可以带过来（带之前都要过来源审查）。

| # | 模块 | 内容 | 来源 |
|---|---|---|---|
| 1 | C ABI、REST 子集、生命周期 | `approutecore.h` 全部函数；generation 预约、取消、被新启动取代；TCP 和 UDP 的事件契约（TCP 每流最多两个，UDP 每条关联一个加一个最终事件，最终事件不丢）；源端口占用；FD 和字符串的所有权；错误分类；App 用到的 REST 子集；崩溃日志 | `core/main.go`、`lifecycle.go`、`decisions.go` 的格式 |
| 2 | 配置模型与原子提交 | profile（组、规则集、自定义规则、DNS、Tailscale）直接编译成内部结构，不再生成 mihomo YAML；先完整校验再一次发布，失败不动正在运行的版本；没变的节点保留连接；选择恢复；离线时的待应用选择；fake IP 的「只还原不发放」模式 | `profile.go`、`apply.go`、`pending.go` |
| 3 | 规则引擎 | DOMAIN / SUFFIX / KEYWORD / REGEX / WILDCARD、IP-CIDR(6)、GEOIP（落到规则集）、RULE-SET、PROCESS-NAME / PATH（含 WILDCARD、REGEX）、IN-USER / IN-NAME、DST-PORT / SRC-PORT、NETWORK、AND / OR / NOT、MATCH；规则和出口在同一把锁下一起发布 | 新写 |
| 4 | 规则集 | 先输出成现有加载器能读的文本格式，V2 调度器接管后再换自己的二进制格式；内置快照；后台更新（原子写、校验后才提交、错误里不带 URL）；空集拒绝 | `rulesets.go` 的状态和 secret URL 处理 |
| 5 | 策略组 | select / url-test / fallback；健康检查（懒检查、新鲜度、离线不检查、全死后加快复查）；组内并发拨号快速故障转移；选择变化回调，切换时关闭经过旧成员的连接；TCP 和 UDP 分别选成员（最快的 TCP 节点不支持 UDP 时，UDP 用别的成员）；严格模式的约束落在**实际出口**上（永不 DIRECT，组被切到 DIRECT 也拦截）；回退顺序 目标 → 自动选择 → DIRECT；落地节点不进自动选择 | `choices.go`、`recheck.go`、`config.go` 的策略 |
| 6 | TCP 调度（新写） | 从 socket pair 接流，带进程、路径、IN-USER、严格标记、系统解析地址、IPv6 zone；嗅探（TLS SNI、HTTP Host、QUIC SNI）；fake IP 还原，无映射不拨号；局域网例外；首包提前写给并发拨号的每个候选；链式入口只发入口握手，事件记录胜出的入口；连接跟踪与字节统计 | 新写；嗅探可参考 MPL 代码 |
| 7 | UDP | 每个新目的地都匹配规则；每个出口一条关联，共享的 DIRECT 关联也逐目的地检查；60 秒空闲重建、300 秒结束；目标是代理时拒绝 UDP/443；节点不支持 UDP 时给 `udp-unsupported`，绝不 DIRECT | `udp.go` 已经自己做了每目的地匹配和每出口关联，带过来后去掉 `ResolveRoute`、`C.PacketConn` 和 tracker 依赖 |
| 8 | DNS | 三条边界分开写清：严格流的 DNS（DoH 经出口，每次查询重新检查出口）、节点服务器的引导解析、普通系统 DNS；跟随系统 DNS（网络变化后重读）；UDP / TCP / DoH / DoT 上游；缓存；分离 DNS 与内网域名；53 端口劫持；fake IP 池（发放、还原、持久化、回滚由同一份映射状态负责）；`AppRouteCoreDNSExchange` | `dns.go`、`enhanced.go`、`intranet.go` 的策略 |
| 9 | 出站与链式代理 | DIRECT、REJECT；统一的出站接口（拨号、首包、取消、UDP、会话重置、是否支持 UDP）；两跳链式代理；网络变化时重置 QUIC 会话 | `chains.go` 的规则；协议本身用依赖（§2） |
| 10 | 节点来源 | 订阅下载（可走代理）；Clash YAML `proxies:`；base64 分享链接（mihomo 的 `common/convert` 是 GPL，要自己写）；Shadowrocket 的 VLESS 写法；按服务器地址认出改名节点；原子更新；日志和错误里不出现订阅 URL 和凭据 | `subscriptions.go`、`renames.go`、`localsources.go`、`import_clash.go`（Shadowrocket 写法的分享链接已由 `V2/node` 接管，`sharelink_shadowrocket.go` 已不存在） |
| 11 | 网络变化 | 连通性状态、网络指纹、同一网络保留连接、换网关闭连接、恢复探测、安静窗口、后台检查总开关 | `network.go` |
| 12 | 试算与统计 | `PreviewRoute`（不拨号、不留跟踪）；今日流量（代理 / 直连） | `preview.go`、`traffic.go` |
| 13 | Tailscale | 基于上游 `tsnet` 写出站。现在用的 metacubex 分支有上游没有的拨号、解析和 Netstack 接口，所以这是移植，要提前试 | `tailscale.go` 的配置和状态 |
| 14 | 规则数据与迁移 | 内置规则集换成许可证清楚的数据，自己编译；`DefaultProfile.swift` 不再写 GPL 来源的 URL 和 `.mrs`；旧 profile、缓存、快照的迁移 | 新写 |
| 15 | 合规 | 许可证闸门；`THIRD_PARTY.md` 改成新清单；App 里的「致谢」页列出完整许可证文本、版权与 NOTICE、版本、MPL 源码获取方式、数据署名 | 新写 |

**协议 × 传输矩阵。** 现在的导入接受 VLESS 的 tcp / http / h2 / ws / grpc / xhttp 传输。V2 第一批做 VLESS（TCP + Reality + Vision、XUDP）和 Hysteria 2（TCP、UDP），这是 owner 的订阅在用的；SS（AEAD、2022）、Trojan、VMess 和 VLESS 的 ws / grpc / h2 / xhttp 在第二批。没做的组合在导入时明确列为不支持，不悄悄丢掉。

不在范围：mihomo YAML 全量兼容、我们不用的协议和规则类型（SSR、Snell、TUIC、IP-ASN、SUB-RULE、UID、DSCP 等）。

## 2. 可以用宽松许可证依赖的

2026-10-09 核实：直接读的 LICENSE 文件；Xray、REALITY、Hysteria 的依赖闭包用 `go list -deps`（darwin/arm64，CGO 关）跑过。tsnet 的闭包只看了它的 `depaware.txt` 和 Tailscale 自己的许可证清单。真正引入前，每个依赖都固定提交，再按 §0 的闸门检查实际发布构建。

### 2.1 协议

| 依赖 | 许可证 | 用来做什么 | 怎么用 |
|---|---|---|---|
| XTLS/Xray-core | MPL-2.0 | VLESS、Vision 流控、XUDP、VMess、Shadowsocks AEAD 与 2022（Xray 自己写的，没用 sagernet/sing）、Trojan、各种传输 | **先做原型再定用法**：Xray 的出站要跑在它自己的 `core.Instance`、policy、session、`buf` / `pipe` 上，Vision 还要识别具体的 TLS / Reality 类型并读内部缓冲，不是拷几个编码文件就行。先试一个裁剪过的 `core.Instance`，只当协议执行器，看我们能不能控制出口、DNS、链式拨号、取消和会话重置；能，就保留上游结构；不能，再抽出最小依赖闭包。不自己实现 Vision 和 Reality。MPL 的义务：分发时所有用到的 MPL 源码（改过和没改过的）都要能获取，并告知获取方式 |
| XTLS/REALITY | MPL-2.0（含 Go 的 BSD-3 部分） | Reality 客户端握手 | 它 require 了 `juju/ratelimit`（LGPL-3.0 加静态链接例外），只用于服务端的回落限速。fork 一份去掉服务端和这个依赖，固定版本，保留来源和改动差异，和真实服务端做互通测试 |
| apernet/hysteria `core/client`、`extras/obfs` | MIT | Hysteria 2 客户端（TCP、UDP、重连、Brutal）、Salamander 混淆 | 作为模块引入；不要 `extras/outbounds` |
| apernet/quic-go、quic-go/quic-go | MIT | QUIC | Hysteria、Xray 的依赖 |
| refraction-networking/utls | BSD-3 | 模拟浏览器 TLS 指纹 | Reality、Vision 需要 |
| cloudflare/circl、lukechampine.com/blake3 | BSD-3、MIT | Reality 的 ML-DSA 验证、SS2022 和 XUDP 的哈希 | 随协议引入 |
| golang.org/x/crypto、x/net | BSD-3 | 加密原语、网络工具 | 作为模块引入 |

没有宽松许可证的成熟实现：TUIC v5、AnyTLS（主流实现都是 GPL；anytls-go 没有许可证文件）。**AnyTLS 要做（owner 2026-10-09；现在的内核已支持，订阅里有 AnyTLS 节点）**：依据 anytls-go 仓库 `docs/` 里公开的协议文档和 URI 格式自己写，可以读现有实现理清细节，但不复制代码（anytls-go 没有许可证文件，代码不能拿来用），TLS 部分用 uTLS，和真实服务端做互通测试。TUIC 暂不做。

### 2.2 网络与基础库

| 依赖 | 许可证 | 用来做什么 |
|---|---|---|
| miekg/dns | BSD-3 | DNS 报文、上游查询 |
| tailscale/tailscale `tsnet` | BSD-3 | 内置 Tailscale（上游版本） |
| gvisor `pkg/tcpip` | Apache-2.0 | tsnet 的用户态协议栈 |
| WireGuard/wireguard-go | MIT | 以后做 WireGuard 节点时用 |
| go4.org/netipx | BSD-3 | IP 区间集合（也可只用标准库 `net/netip`） |
| go.yaml.in/yaml/v3 | MIT 加 Apache-2.0 | 读 Clash YAML 和订阅 |
| google/go-licenses | Apache-2.0 | 许可证闸门（构建时用，不进二进制） |

不要用：Jigsaw-Code/outline-sdk 的 `x/` 子模块（依赖 GPL 的 psiphon-tunnel-core）。

### 2.3 规则与地理数据

现在内置的 MetaCubeX meta-rules-dat 是 GPL-3.0，它的上游 Loyalsoldier v2ray-rules-dat 也是 GPL-3.0；blackmatrix7 ios_rule_script 是 GPL-2.0 且附加「禁止转载」；lazy_group 那份规则是 CC BY-SA 加上 GFWList 的 LGPL。这些都**不能打包进对外分发的 App**。

| 来源 | 许可证 | 用法 |
|---|---|---|
| v2fly/domain-list-community | MIT | 内置域名规则集全部从它编译：cn、geolocation-!cn、google、apple、microsoft、github、telegram、netflix、youtube、spotify、disney、hbo、category-ai-cn、category-ai-!cn。编译器要处理 include、属性过滤和 full / domain / regexp / keyword 四种条目 |
| APNIC delegated stats | 可自由下载使用（免责条款） | 算出中国大陆 IP 段（IPv4 区间和 IPv6）。它是地址分配登记，不是物理位置，和原来的 GeoIP 结果不会完全一致 |
| 服务官方公布的地址段 | 各自的条款，逐个记录 | Telegram（cidr.txt）这类有官方列表的直接用；Google 的 goog.json 不等于「谷歌服务」，要评估后再用 |
| DB-IP Lite | CC BY 4.0 | 以后需要国家级 GeoIP 时用，「致谢」页署名 |

不能用：MaxMind GeoLite2（EULA 禁止未经同意向第三方提供）、17mon/china_ip_list（CC BY-NC-SA，禁止商用）。chnroutes2 和 IPinfo Lite 是 CC BY-SA，APNIC 能算出来就不用。

已知差异：`geolocation-!cn` 是社区整理的「在大陆没有接入点」的集合，不是 `cn` 的补集，也不是 GFWList，不能假定和 Meta 的数据一致；Netflix 的 IP 集暂时没有替代来源（只靠域名）。换源时按 owner 常用的服务做一轮命中回归，保留现有优先级（AI 两组、GitHub 排在 Microsoft 前），差异列出来给 owner 看。用户自己添加的规则集 URL 照旧在运行时下载，App 不内置、不推荐具体的 GPL 来源。

## 3. 替换顺序

每一步都是一个独立的 feature（spec、实现、评审、合并），做完 owner 照常日用。顺序从最独立、风险最低的开始。

| 步 | 替换什么 | 怎么接 | 这一步验收（只验受影响的部分） |
|---|---|---|---|
| R0（已完成）| 骨架 | `V2/go.mod`、许可证闸门（检查实际发布构建）、V2 自己的领域类型（连接元数据、事件、出站接口） | 闸门在 CI 能拦住一个故意加的 GPL 依赖 |
| R1（已完成）| 内置规则数据 | V2 的编译器从 v2fly 和 APNIC 生成规则集，先输出成现有加载器能读的文本格式；`DefaultProfile.swift` 换 URL；旧 profile 和缓存迁移 | 常用服务命中回归；和 Meta 数据的差异清单经 owner 认可 |
| R2（已完成）| 规则匹配器 | 在 mihomo 的匹配入口加钩子调用 V2 匹配器；代理查找、组展开、UDP 能力检查、fake IP 还原这些职责保留；规则和出口仍在同一把锁下发布 | 规则相关的行为测试全绿；`PreviewRoute` 双内核对照无差异 |
| R3（已完成）| 协议，逐个 | 先做 Xray 裁剪 `core.Instance` 原型并定用法（§2.1）；然后 Hysteria 2 → VLESS/Reality/Vision/XUDP → AnyTLS（我们自己按协议文档写），每个包成适配器挂在 mihomo 现有的组下面；首包、取消、UDP、链式入口都要适配 | 每个协议：和真实服务端互通、TCP 与 UDP、网络变化后会话重置、链式代理 |
| R4（已完成）| V2 调度器开工 | 第一个新协议能用后，V2 的 TCP/UDP 调度器就开始最小端到端试用（单独构建，不替换日用版本），之后每步替换的组件同时接到它上面 | 严格模式在签名扩展上抓包无直连 |
| R5（已完成）| 策略组与健康检查 | 先通过适配器接进 mihomo；深改太多就只接到 V2 调度器 | 严格出口、组切 DIRECT 拦截、回退顺序、快速故障转移、TCP/UDP 分别选成员、离线不检查 |
| R6（已完成）| DNS 与 fake IP | 上游解析可以先单独替换；fake IP 的发放、还原、持久化必须整体一起换 | 严格流 DoH 经出口、53 端口劫持、增强模式开关、换网后重读系统 DNS |
| R7（已完成）| Tailscale | 上游 tsnet 的出站；可以和 R3–R6 并行，越早验证越好 | tailnet 访问、直连应用不进 tailnet、日志无密钥 |
| R8（已完成）| 第二批协议与传输 | 目标是覆盖机场和自建节点的主流 96%–98%，不像 mihomo / 小火箭那样大而全（owner，2026-10-09；参照 Surge 6.9.1 与小火箭 2.2.92 安装包里的协议清单：Surge 不支持 VLESS / Reality，传输只有 ws）。R8a：SS（AEAD、2022）、Trojan、VMess（AEAD）；R8b：VLESS / VMess / Trojan 的 ws 与 xhttp 传输；R8c：TUIC v5、SOCKS5、HTTP 代理出站。不做：grpc、h2、httpupgrade、mkcp、quic 传输，SSR，SS 插件与旧流加密，VMess alterId > 0，sing-mux，Hysteria 1、WireGuard、Snell、Juicity、Mieru 等小众协议 | 导入时不支持的组合明确列出 |
| R9（已完成）| V2 调度器接管 | 默认构建用 V2 调度器，适配层和 mihomo 不再参与构建；就地改 `core/engine`，回退靠 `pre-r9` 标签、保留的签名构建和状态备份（回退演练已由 owner 于 2026-10-11 取消，改为先自用两到四周；owner，2026-10-09；分步见 `docs/specs/V2-R9-standalone.md`） | §5 的完整矩阵；`bench.py` 分项对比（见 §5） |
| R10（已完成）| 删除 mihomo | 原计划等一个里程碑周期没有回退需求后再删；owner 于 2026-10-10 决定直接执行，已在 c300069f 删除 `core/third_party/mihomo`、适配层和 Meta 规则数据 | §5 的退出条件 |

注意：日用版本在 R9 之前始终是「mihomo 加上已替换的组件」，这期间所有网络不变量照旧由现有测试守着。V2 调度器在 R4–R8 期间是单独的试用构建（当时用 build tag `v2dispatch`，R9 S1 起默认构建就是 V2 调度器，该 tag 已删）。R4 的试用构建是「新 TCP 调度 + 现有 UDP / DNS」：UDP 和 DNS 继续由现有的、已经满足网络不变量的实现承接（GPT 复核，2026-10-09）；R4b 起 UDP 的决定与关联也走 V2 的会话（`V2/dispatch/udp.go`），DNS 劫持仍是现有实现；任何失败都不能新增交还系统（`handleNewFlow` 返回 false）的捷径。

## 4. App Store 准备（和内核是两条线）

不含 GPL 只是上架的前提之一，其余的另列：

- **打包不用改**：TN3134 里透明代理的系统扩展两种分发方式都支持（app extension 只能走 App Store）；DNS 代理在 macOS 上是系统扩展。现在的两个 provider 不用拆。
- **签名与分发**：Developer ID 和 Mac App Store 各自的 entitlement 和描述文件；Developer ID 需要公证。
- **沙盒**：主 App 目前没有开沙盒，`project.yml` 里还依赖绝对路径和读根目录的临时例外。要尽早做一次沙盒签名的原型，确认共享状态、日志、Keychain 和来源应用识别在沙盒里都能用，不要到最后才发现。
- **致谢页**：§1 第 15 项。
- **审核核验项**：隐私说明、审核用的演示节点、审核指南 5.4 对 VPN 类 App 的要求（组织开发者账号、各地区的许可）。能用 NE API 分发不等于一定过审。

## 5. 验收与退出条件

**行为契约矩阵**（每一步只验受影响的行，R9 和 R10 验全部）：严格 / 拦截 / 禁止联网、组切 DIRECT、回退顺序、局域网例外、UDP 多目的地与 UDP/443、DNS 与 fake IP、睡眠与换网（同网保留、换网关闭）、更新失败保留旧配置、节点改名与消失、链式代理、解释链（每个流有应用、规则、策略、出口）、日志无凭据。旧测试里断言 mihomo 内部实现的部分改写成行为断言再移植。

**真实路径**：签名扩展上的严格模式抓包（物理网卡上不能有严格应用的流量直接出去）、真实会议和 STUN、多次睡眠恢复。

**性能**：同网、同节点、同规则，分项比较首字节 p95、失败率、单连接吞吐、扩展 CPU 和内存，各自设门槛，不用一个「不差于 10%」概括。

**删除 mihomo 的条件**：最终 c-archive 的实际依赖闭包里没有 GPL / LGPL / AGPL；适配层不再参与构建；内置数据和它的更新来源都已替换（R1 已完成内置默认；Clash 导入里 `GEOSITE` / `GEOIP` 行的规则集 URL 和 geodata 镜像已改为 approute-rules）；上面的矩阵全部通过。

## 6. 和 GPT 的分歧

两轮复核的修改基本都采纳了：REST 子集保留、混合方案、协议先做原型再定用法、UDP / DNS 不拖到最后、来源审查不叫 clean-room、App Store 单列一条线。没有实质分歧。

## 2026-10-10 R9 / R10 实施状态

S8 原生 candidate、事务发布、GEO 目录迁移和 core 构建闭包迁移已实现；R10 删除 vendored mihomo 和无调用者旧 C 入口。发布与 DNS3 故障注入按 owner 要求暂缓。验证证据见 docs/specs/V2-R9-S8-R10-validation.md。严格模式 owner pktap 抓包仍是正式验收前置条件，不能把整个 R9 标成已验收。原 R10 等一个里程碑周期的排期，由 owner 本次直接执行 R9/R10 的决定替代，保留旧 revision 与签名包供回退。

2026-10-11 续测：签名版 202610110021 包含本地 DNS SERVFAIL 修复；仅自建节点的正常路径、fake-IP 发放与重启恢复，以及 IPv4 正常严格/组切 DIRECT/拦截场景的 owner pktap 抓包已留证。失败状态窗口（节点不可达、内核不可用）已由 FC1 验证通过；A→B→A→B 回退演练已由 owner 取消（先自用两到四周）；仍未关闭的是 IPv6 验收（测试环境无可用 IPv6 路由）和 DNS 卡顿根因。当前状态与续测表见 `docs/specs/V2-R9-S8-R10-validation.md`。
