# 安全与隐私说明（Security & Privacy）

代理软件接管设备网络流量，因此透明、可审计与最小权限是 AppRoute 的核心设计原则。

## 隐私与凭证安全

- **零遥测**：AppRoute 不包含任何分析 SDK、崩溃上报服务或后台统计。
- **凭证本地加密存储**：
  - 节点密码、UUID、分享链接与订阅 URL 仅保存在 macOS 系统钥匙串（Keychain）或受保护的系统配置中，绝不写入明文配置文件或日志。
  - `.approute` 配置导出在包含节点或订阅地址时要求设置密码，并在本地加密后写出。
  - iOS / macOS 之间的 iCloud 同步采用端到端 AES-256-GCM 加密，主密钥仅存放在用户自己的 iCloud Keychain 中。
- **元数据日志**：运行日志、事件日志和导出的诊断包（`设置 → 高级 → 诊断信息`）仅记录连接元数据、规则命中结果和网络状态，不包含流量载荷、密码或含令牌的订阅地址。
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
