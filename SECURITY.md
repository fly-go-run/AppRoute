# 安全与隐私

[English](SECURITY.en.md)

## 隐私

AppRoute 不收集数据，没有分析、崩溃上报和后台统计。连接记录和日志只保存在设备上，里面可能有域名、IP 和设备信息，分享前请检查。

默认规则会用到一次额外的 DNS 查询。没有分类的域名如果解析到境外地址并将走代理，AppRoute 可能向国内公共 DNS（119.29.29.29、180.76.76.76）或当前网络的 DNS 再查一次，对方会看到这个域名。严格模式的应用、拦截的连接和内网域名不补查。在 Linux 和 OpenWrt 上，把 `dns.cn_ip_fallback` 设为空字符串可以关闭，见 [Rust 内核文档](rust-core/README.md)。

## 节点和密码

Mac 和 iPhone 用系统钥匙串和受保护的配置存储，Android 用应用私有存储和 Android Keystore。

含有节点或订阅的 `.approute` 文件要设置强密码。不要公开订阅地址、路由器的 YAML 配置、备份文件和 Tailscale 身份目录。

[自定义模块](docs/route-modules.md)能读取和修改匹配的请求。启用前先看清脚本的来源、作用范围和更新地址。

## 严格模式

打开严格模式的应用不会改走直连。节点断开、内核重启、切换网络或休眠唤醒时，它的连接会关闭，并记下原因。

局域网、链路本地和组播地址例外，它们始终直连，路由器、NAS、打印机和隔空投送才能正常使用。设为「拦截」的应用不受这条例外影响。

## 系统扩展

macOS 只向系统扩展提供连接所属的应用。AppRoute 使用 `NETransparentProxyProvider`，以及可选的 `NEDNSProxyProvider`，不修改系统代理设置。

## 卸载

1. 打开「设置 → 高级」，在「系统扩展」一行点「移除…」。
2. 退出 AppRoute，把它移到废纸篓。
3. 需要清除日志和缓存时，运行 `rm -rf "/Library/Application Support/AppRoute"`。

`systemextensionsctl list` 可以查看扩展是否已经移除。

## 报告漏洞

流量泄漏、密码泄露和权限问题，请通过 GitHub 的 [Security Advisories](https://github.com/fly-go-run/AppRoute/security/advisories/new) 私下报告，不要发在公开的 Issue 里。附上复现步骤，诊断信息先去掉个人内容。
