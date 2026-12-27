# 安全与隐私说明（Security & Privacy）

代理软件接管设备网络流量，因此透明、可审计与最小权限是 AppRoute 的核心设计原则。

## 隐私与凭证安全

- **零遥测**：AppRoute 不包含任何分析 SDK、崩溃上报服务或后台统计。
- **凭证与导出**　Apple 客户端使用系统钥匙串和受保护的配置存储。Android 使用应用私有存储及 Android Keystore。导出含节点或订阅的 `.approute` 文件时请设置强密码。不要公开订阅地址、路由器 YAML、备份文件或 Tailscale 身份目录。
- **自定义模块**　脚本和改写可能接触匹配的请求或响应。启用前检查脚本来源、作用域与更新地址。详见[模块说明](docs/route-modules.md)。
- **国内 DNS 补查**　使用默认规则时，未分类的域名如果解析到境外地址并将走代理，内核可能向国内公共 DNS（119.29.29.29、180.76.76.76）或当前网络的 DNS 补查一次。对方会看到这个域名。严格代理、拦截和内网域名不补查。Linux 和 OpenWrt 把 `dns.cn_ip_fallback` 设为空字符串可关闭，详见 [Rust 内核文档](rust-core/README.md)。
- **诊断信息**　日志和连接记录可能包含域名、IP 和设备信息。分享前检查并脱敏。
- **透明的内置规则集**：默认分流规则集来源于公开仓库 [approute-rules](https://github.com/fly-go-run/approute-rules)（每日由 GitHub Actions 从 v2fly、APNIC、Google、Telegram 等公开上游构建），可在本地离线运行，也可按需替换为自己的规则集。

## 网络安全不变量

- **严格模式 Fail-Closed**：标记为严格代理的应用在节点不可用、内核重启、网络切换或休眠唤醒时不会回退直连，而是关闭连接并记录原因。
- **局域网直连例外**：目标 IP 属于私有局域网、链路本地或组播地址的流量直接交回系统（拦截应用除外），以保证路由器、NAS、打印机及 Apple Continuity / AWDL 正常工作。
- **自身流量隔离**：系统扩展与嵌入式内核的出站连接显式排除在透明代理之外，避免路由回环。

## 为什么需要 System Extension 以及如何彻底卸载

AppRoute 使用 macOS 官方的 `NETransparentProxyProvider`（以及可选的 `NEDNSProxyProvider`）系统扩展来在不修改系统代理设置、不依赖进程表轮询的情况下获取连接所属应用。

如需彻底移除 AppRoute：

1. 在 AppRoute 内打开 **设置 → 高级**，在 **系统扩展** 一行点击 **移除…** 并确认（会自动停止代理、关闭按需连接与 DNS 代理，并请求 macOS 卸载扩展）。
2. 退出 AppRoute，并将 `/Applications/AppRoute.app` 移到废纸篓。
3. （可选）清理本地日志与缓存：
   ```sh
   rm -rf "/Library/Application Support/AppRoute"
   ```
4. （可选）检查系统扩展是否已清理干净：
   ```sh
   systemextensionsctl list
   ```

## 报告安全漏洞

如果你发现了流量泄漏（尤其是破坏严格模式 Fail-Closed 不变量的场景）、凭证泄露或权限边界问题，请**不要**在公开 Issue 中直接披露可利用细节，请通过仓库的 GitHub Security Advisories（Private Vulnerability Reporting）提交报告，并尽量附带复现步骤与脱敏后的诊断信息。
