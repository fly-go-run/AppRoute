# AppRoute 自定义模块

| 平台 | 打开模块页 | 功能 |
| --- | --- | --- |
| macOS | 规则 → 模块 | 分流、策略组绑定、路由试算。默认 Rust 内核支持 HTTP、脚本、任务与面板 |
| iOS | 设置 → 自定义模块 | 分流、策略组绑定。默认 Rust 隧道扩展支持 HTTP、脚本、任务与面板 |
| Android | 添加节点后，概览 ⋮ → 设置 → 自定义模块 | 支持分流、策略组绑定、HTTP、脚本、任务与面板 |

点「添加模块…」，从文件导入、粘贴源码，或填写 HTTPS 链接后点「下载」。GitHub 文件预览页返回 HTML，请使用 Raw 地址。下载不跟随重定向。导入默认停用。遇到不支持的区段或选项时，先根据编辑器提示修正源码。

## 试用

1. 选择[示例文件](examples/Development.sgmodule)，将 `PROXY` 绑定到本机的「节点选择」或其他已有策略组。
2. 添加后模块默认关闭。打开开关，确认出站模式为「规则」。
3. macOS 启动代理后，在模块上方试算下表的域名。试算使用模拟目的地址，不需要这些域名上线。

| 输入 | 预期命中 |
| --- | --- |
| `dev.example.test` | 第 6 行，直连 |
| `metrics.example.test` | 第 7 行，拦截 |
| `api.example.test` | 第 8 行，使用绑定的策略组 |

上表假设没有更靠前的规则或内置例外。macOS 可拖动排序，iOS 点「编辑」排序，Android 在每行的 ⋮ 菜单里点「上移」或「下移」。同一请求按列表自上而下匹配，模块先于手写和导入的普通规则。应用策略、严格模式和系统例外保留原有优先级。全局、直连及仅 Tailscale 模式不使用模块分流。关闭模块后，新连接恢复原有规则。既有长连接可能继续使用原路径。

## 支持范围

- 支持 `.sgmodule`、`.module` 的 `[Rule]` 子集。单份文件为 UTF-8 文本，最大 256 KB。支持 `#!name`、`#!desc`、`#!version` 等描述信息。
- 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`RULE-SET` 和 HTTPS 直链的 `DOMAIN-SET`。网段和 RULE-SET 可以加 `no-resolve`。
- 目标支持 `DIRECT`、`REJECT` 及已有策略组。导入时确认外部策略名称和本地组的对应关系。修改或删除已绑定的组前，先重选绑定或停用对应模块。
- `RULE-SET` 可以引用已有规则集，也可以使用 HTTPS 直链。远端内容应为每行一条无动作的匹配条件，例如 `DOMAIN,metrics.example.test`。启用后由内核按已有规则集机制下载和缓存。首次加载需要网络，离线保存后要等下次启动才能确认下载结果。
- `DOMAIN-SET` 采用内核的 domain 文本规则集格式。模块专用的远程地址只进入运行配置，不写入基础规则。
- 支持 `#!arguments=host:demo.example.test,label:示例`，正文用 `{{{host}}}` 引用。编辑器可改值和重置，保留更新后仍存在的同名参数。参数会直接替换正文中的占位符，修改脚本参数后请重新核对源码。
- 暂不支持新增节点、策略组、兜底规则、Host/DNS 覆盖、通配符解密或证书导入。支持范围是 Surge 与 Shadowrocket 常见语法的子集。

## 更新和恢复

通过链接导入后，可在编辑器中手动检查更新。下载到草稿，核对源码、规则和依赖，再保存。保留上一次保存前的版本，包括参数、策略组绑定和远程脚本。点「恢复上一版」并保存即可切回。更换本地文件会清除原模块的更新地址。

模块留在当前设备。macOS 系统代理配置包含运行副本和原始内容，本机备份把模块存入钥匙串。iOS 使用受保护的应用组文件和 VPN 配置。Android 使用 Keystore 加密的独立私有文件。模块不随 `.approute` 文件导出或跨设备同步。源码和参数可能包含带令牌的地址，分享前请检查。

## 任务、脚本和面板

导入 [Tasks.sgmodule](examples/Tasks.sgmodule)，启用后在规则模式下启动内核。无需本地代理端口。模块每分钟在自己的会话存储里增加一次计数，面板定期读取。点击「运行」可立即运行对应任务。编辑参数 `label` 可修改面板前缀。

| 入口 | 约定 |
| --- | --- |
| `[Script]` | 支持 `type=generic`、`cron`、`http-request` 和 `http-response`。路径可为 `inline:名称` 或 HTTPS 直链。带逗号的参数值请用双引号 |
| `cronexp` | 本地时间，五个数字字段，支持星号、列表、范围和步长。六字段仅支持首项为 0。启动时会检查当前分钟，休眠或关闭期间不补跑 |
| `[Panel]` | 通过 `script-name` 关联一个 generic 脚本。读取 `$done({title,content})` 的文本。也可直接填写 title 和 content。update-interval 为秒，0 表示手动，正值最短按 30 秒，最长一天 |
| 脚本 API | 完成后调用一次 `$done`，可从回调或 Promise 中调用。支持 `$argument`、`$script.name`、`$cronexp`、面板的 `$trigger` 和基础 `$input`。`$notification.post` 在任务面板显示文字，不发送系统通知 |
| 会话存储 | `$persistentStore.read/write/remove` 在同一模块的 QuickJS 任务间共享。声明联网域名后，任务和流量改写脚本使用独立存储，每个模块至多 64 个键，共 32 KiB。相同模块配置热加载保留数据。停止内核、退出规则模式或改变执行配置会清空 |

引用远程脚本时，点「下载脚本」，展开核对代码，再保存。每个模块至多 8 个脚本直链，展开后合计不超过 256 KiB。不会在后台下载新代码。更新源码、参数或脚本需要重新授权。仍需校验的 JavaScript 和正则表达式以实际内核结果为准，离线保存后可能在启动时发现问题。

任务只在内核运行期间调度，iOS 需要 VPN 隧道运行，Android 在应用前台持有内核时也能运行。最多同时启用 32 个任务和 128 条 HTTP 操作。默认使用 QuickJS，兼容配置中的 engine=auto/jsc、timeout、max-size 和 script-update-interval 字段。资源上限和手动更新策略由 AppRoute 统一决定。

## 异步联网与 WebView

导入 [AsyncPanel.sgmodule](examples/AsyncPanel.sgmodule)，核对其对 www.apple.com 的直连规则和联网权限。确认启用后在规则模式运行，打开模块页，分别点击两个面板的「运行」。第一个使用回调显示 HTTP 状态和字符数，第二个使用 WebView 的 DOMParser 读取 Apple 公开测试页。页面正常时，第二个面板显示 `200 · Success`。该示例有一条直连规则，影响该域名的新连接。测试完成后可停用它。

```ini
[AppRoute]
network-hosts = www.apple.com

[Script]
status = type=generic, script-path=inline:probe

[Script Source]
probe = $httpClient.get("https://www.apple.com/library/test/success.html", (err, res, data) => $done({content:err || String(res.status)}))
```

| 功能 | 实际范围 |
| --- | --- |
| 权限 | 必须在模块里为 `network-hosts` 填写最多 8 个完整公网域名。未声明时请求被拒绝。脚本下载地址、HTTP 调试主机和 MITM 主机不会自动授权联网 |
| `$httpClient` | 独立的 generic 和 cron 任务支持 get、head、post、put、patch、delete、options 和 request。参数可为 URL 或含 url、headers、body、timeout 的对象。回调为 `(error, response, data)`，成功时 error 为 null，response 含 status、statusCode 和 headers。省略回调可等待 Promise |
| 异步 | 支持 Promise、async 函数、基础 `fetch` 文本及 JSON 响应、有限的 setTimeout 与 clearTimeout。一次运行最多 4 个请求和 8 个延时回调，每个回调最多延时 2 秒。按队列依次处理，不保证并行或浏览器计时精度 |
| WebView | `type=generic, engine=webview` 在模块页前台使用 WKWebView 或 Android WebView。可手动触发或按面板间隔刷新。任务可解析 DOM，输出文字，不能加载远程页面。脚本存储仅限当前面板的本次页面会话。进入后台或离开模块页后，自动刷新暂停 |
| 请求约束 | 通过 Rust 路由内核发起，限 HTTPS 443，正常校验证书，检查并固定解析后的公网 IP。不跟随重定向。禁止 Cookie、Authorization、Host、代理认证、传输分帧等敏感头。请求正文上限 32 KiB，响应为未压缩 UTF-8 文本，上限 128 KiB，单次请求最长 8 秒 |
| 不支持 | HTTP 请求和响应改写脚本没有联网客户端或浏览器。WebView 不用于后台 cron、流量脚本或跨站登录。暂不支持二进制模式、指定代理策略、跳过证书校验、异步系统 API 和任意磁盘读写 |

已有模块的迁移通常需要添加 `[AppRoute]` 的 `network-hosts`、把相对脚本路径换成 HTTPS 直链或内联源码，并核对授权。如果代码依赖用户登录态或系统权限，执行可能失败。远程脚本和模块更新仍需人工审阅。面板内容、脚本参数和会话存储可能包含隐私信息，请只授权可信目的地。

语法参考 [Surge 参数](https://manual.nssurge.com/profile/module.html)、[Cron](https://manual.nssurge.com/scripting/cron.html)、[Generic](https://manual.nssurge.com/scripting/generic.html) 、[JavaScript API](https://manual.nssurge.com/scripting/api.html) 和 [Shadowrocket 社区手册](https://github.com/LOWERTOP/Shadowrocket/wiki#模块)。

## HTTP 调试

三个平台的 Rust 内核可以处理显式发往**本地代理端口**的 HTTP 请求。此功能适用于自有或获授权的开发环境。普通透明代理、SOCKS5 和未带调试标记的 HTTPS 隧道继续按原路径转发。只在「规则」模式启用 HTTP 操作。

### 快速验证

1. 在 macOS 设置中开启「本地代理端口」，或在移动端断开 VPN 后在模块页开启「本地代理端口」，记下端口。下面以 7890 为例。如果正在运行的内核不允许更改端口，请先关闭代理再设置。
2. 在模块页添加 [HTTPDebug.sgmodule](examples/HTTPDebug.sgmodule)。也可在编辑器使用「本地 HTTP 响应」模板，仅测试 HTTP。
3. 查看源码，核对主机和脚本权限，确认后开启模块，再启动代理。修改启用中的 HTTP 模块后需要重新确认。源码中可能含有敏感 URL 或数据，避免导入不可信脚本。
4. 针对示例文件，执行以下测试。请求在本机得到响应，不需要真实的外部测试服务器。

```sh
proxy=http://127.0.0.1:7890
curl --noproxy '' --proxy "$proxy" http://demo.example.test/hello
curl --noproxy '' --proxy "$proxy" http://demo.example.test/script
curl --noproxy '' --proxy "$proxy" -i http://demo.example.test/old
```

第一个请求返回 Hello, AppRoute，第二个返回含 method 和 result 的 JSON，第三个返回 302。访问 /blocked 会返回 403。使用内置模板时，测试地址改为 http://example.test/hello。

### 只为一次客户端调用指定调试证书

需同时满足以下条件。

- 模块的 [MITM] 段列出准确的主机名。仅限 443 端口，不支持通配符。
- 调试客户端在 CONNECT 请求上发送 X-AppRoute-Debug: 1。隧道中的 TLS SNI 和 HTTP 主机名必须与 CONNECT 一致。
- 客户端为该次调用明确指定当前调试证书。证书是短期自签名服务器证书，私钥只保留在内核内存中。无需安装根证书或修改系统信任。请勿关闭证书校验。

```sh
proxy=http://127.0.0.1:7890
cert=$(mktemp)
curl --noproxy '*' -fsS "$proxy/.well-known/approute-debug.pem" -o "$cert" &&
curl --http2 --noproxy '' --proxy "$proxy" --proxy-header 'X-AppRoute-Debug: 1' \
  --cacert "$cert" https://demo.example.test/hello
```

macOS 也可以在模块页点击「导出调试证书…」，保存 PEM 文件供客户端使用。证书最长有效 24 小时。内核重启或更改模块执行配置时会生成新证书，请重新导出。过期后可以先停用再启用模块，导出新证书。同机进程能读取公钥证书和其中的调试域名。使用结束后可以删除临时证书文件。内核对实际 HTTPS 上游仍执行独立证书校验。

### 支持的语法

| 段 | 能力 |
| --- | --- |
| [AppRoute] | http-hosts 指定明确的 HTTP 主机名或 IPv4 地址。缺省时仅从以 ^http:// 开头、点号转义且以斜杠结束主机名的固定表达式提取明文主机，启用前可查看范围 |
| [MITM] | hostname 指定 HTTPS 调试域名，可以带 %APPEND% 前缀。每个模块单独限制范围 |
| [URL Rewrite] | 完整 URL 的正则匹配、同源路径替换 header、301/302/307/308 重定向、reject、reject-200、reject-dict、reject-array |
| [Header Rewrite] | http-request 或 http-response，支持 header-add、header-del、header-replace |
| [Body Rewrite] | http-request 或 http-response，单对正则与替换文本，支持捕获组引用 |
| [Map Local] | data-type=text、data、可选 status-code，仅返回内联文本 |
| [Script] | type=http-request 或 http-response，pattern、可选 requires-body=1、script-path=inline:名称 或 HTTPS 直链 |
| [Script Source] | AppRoute 专用。每行一个「名称 = JavaScript 源码」，与 [Script] 一一引用 |

以下片段可与自有测试服务配合验证。

```ini
[AppRoute]
http-hosts = api.example.test

[URL Rewrite]
^http://api\.example\.test/v1/(.*)$ http://api.example.test/v2/$1 header

[Header Rewrite]
http-request ^http://api\.example\.test/ header-add X-Debug enabled
http-response ^http://api\.example\.test/ header-del X-Internal

[Body Rewrite]
http-response ^http://api\.example\.test/v2/ pending ready

[Script]
upper = type=http-response, pattern=^http://api\.example\.test/v2/, requires-body=1, script-path=inline:upper

[Script Source]
upper = $done({body: $response.body.toUpperCase()})
```

- 分流拒绝和严格模式优先。每个阶段按入口 URL 选择匹配操作，按模块和原文顺序执行。本地响应和重定向直接结束请求。响应阶段按改写后的 URL 匹配。正则由 Rust regex 执行，不支持环视和模式内反向引用。
- 每次脚本调用使用新的 QuickJS 上下文，HTTP 脚本还可使用 $request、$response。请求脚本可修改同源 URL、允许的请求头和正文，或通过 response 返回本地响应。响应脚本可修改状态、允许的响应头和正文。headers 按字段合并，null 删除。Cookie、Authorization、Host、传输分帧等字段受限。路径、查询串和正文仍可能包含敏感数据。
- HTTP 改写脚本不提供文件、外部网络、系统命令、定时器或磁盘持久化接口。每次运行的堆预算为 12 MiB，iOS 为 4 MiB，中断检查时间预算为 80 毫秒。只使用自己审阅过的源码。执行失败返回 502。
- 仅匹配正文操作时读取正文，上限 512 KiB，iOS 为 128 KiB，要求未压缩 UTF-8，不支持范围响应。超限返回 413，格式不支持返回 415。请求处理超过 40 秒返回 504，连接最长 5 分钟。客户端支持 HTTP/1.1 和 HTTPS 调试下的 HTTP/2，上游使用 HTTP/1.1。此路径不支持 HTTP/3、WebSocket 升级或跨域透明转发。
- 首版语法参考 [Surge URL Rewrite](https://manual.nssurge.com/http/url-rewrite.html)、[Header Rewrite](https://manual.nssurge.com/http/header-rewrite.html)、[Body Rewrite](https://manual.nssurge.com/http/body-rewrite.html) 和 [Map Local](https://manual.nssurge.com/http/map-local.html)。AppRoute 的主机授权、调试标记和内联脚本格式为本地扩展。
