# Linux / OpenWrt 软路由部署指南（`rabbod`）

`rabbod` 是零依赖的静态 Linux 守护进程（支持 `linux/amd64` 与 `linux/arm64`）。当前版本仅构建 Rust 内核，支持以下功能。

- TCP `REDIRECT` + UDP `TPROXY`（`nftables`）透明代理
- 可选局域网 `SOCKS5` 入口
- Smart DNS / Fake-IP 分流与防泄漏严格目标保护
- 按局域网设备命名与分流策略
- 内嵌 Web UI（支持节点切换、测速、连接查看与一键更新规则集）

---

## 1. 获取二进制

| 版本 | ARM64（R66S、树莓派等） | AMD64（x86_64） |
| --- | --- | --- |
| Rust | [ARM64](https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/rabbod-rs-linux-arm64) | [AMD64](https://github.com/fly-go-run/Rabbo/releases/download/v0.3.0/rabbod-rs-linux-amd64) |

从 [v0.3.0 发布页](https://github.com/fly-go-run/Rabbo/releases/tag/v0.3.0) 下载同名 `.sha256` 文件，在下载目录执行 `sha256sum -c 文件名.sha256`。Rust 文件名含 `-rs-`。安装前请准备节点和控制器密钥，按第 5 节验证配置。下文的服务文件以 `rabbod` 为程序名。

如需从源码自行交叉编译，请先安装第 5 节列出的工具和对应的 Rust target，然后在仓库根目录执行以下命令。

```sh
scripts/build-router.sh                         # 同时编译 amd64 和 arm64
ARCHS=arm64 scripts/build-router.sh             # 仅编译 arm64
```

源码编译产物位于 `.build/router/rabbod-rs-linux-<arch>`。

---

## 2. 准备配置与离线规则快照

1. 将二进制复制到路由器（`/usr/local/bin/rabbod` 或 OpenWrt 的 `/usr/bin/rabbod`）并 `chmod +x`。
2. 复制 [config.example.yaml](config.example.yaml) 到 `/etc/rabbod/config.yaml` 并填入你的订阅或节点链接：
   ```sh
   mkdir -p /etc/rabbod /var/lib/rabbod /usr/share/rabbod/rulesets   # OpenWrt 改用 /etc/rabbod/state，见第 4 节
   chmod 600 /etc/rabbod/config.yaml
   ```
3. （可选）将仓库内 `TransparentProxy/RuleSets/*` 复制到 `/usr/share/rabbod/rulesets/` 作为首次启动离线兜底快照。

---

## 3. 通用 Linux（systemd）运行

```sh
cp deploy/linux/rabbod.service /etc/systemd/system/rabbod.service
systemctl daemon-reload
systemctl enable --now rabbod
```

- 仅需作为局域网 SOCKS5 网关或测试节点时，无需配置 `nftables`。
- 如需开启全网段透明代理，可参考 `deploy/linux/openwrt/nftables.sh` 调整 `LAN_IF`、`REDIR_PORT`、`TPROXY_PORT` 与 `FWMARK`。

---

## 4. OpenWrt / iStoreOS（procd + nftables + dnsmasq）

OpenWrt 的 `/var` 是指向内存盘 `/tmp` 的链接，重启后清空。在 YAML 中设置 `home_dir: /etc/rabbod/state`，手动选择、今日流量和订阅缓存才能在重启后保留。Rust 版在闪存上每 15 分钟最多写一次流量，停止服务和 WAN 变化时立即写入。数据目录位于内存盘时，启动日志会给出提示。

新安装使用 `real-ip` 和默认规则时，`dns.cn_ip_fallback` 默认为 `geoip-cn`。普通未分类域名的 A 查询可能先发给直连 DNS，最多等待 900 毫秒。符合条件时采用国内应答，再由 `RULE-SET,geoip-cn,DIRECT` 决定直连。严格查询不做这次试探。需要避免这次查询时可显式设置 `cn_ip_fallback: ""`。升级保留已有配置，空字符串仍表示关闭。自定义规则需同时检查 IP 规则集和分流顺序，详见 [R66S 验证步骤](../r66s/README.md)。

升级时请使用同一版本的二进制、启动脚本、守护脚本和防火墙脚本。守护脚本从当前进程获取启动时的 DNS 模式。修改 `dns.mode` 后需要重启服务，热加载会保留原模式。

启动时会向本机的 rabbod DNS 和 dnsmasq 分别查询 A 记录。探测先尝试 `baidu.com`，失败后尝试 `example.com`。收到可用地址后才会写入 `/tmp/rabbod.ready`。如果 dnsmasq 重启失败或探测持续失败，守护脚本会撤回接管规则和 DNS 转发配置。可用 `logread -e rabbod` 查看失败原因。

`deploy/linux/openwrt/` 提供带有崩溃自动回滚保护的 OpenWrt 服务脚本（如果 `rabbod` 异常退出，会立即撤回 `nftables` 与 `dnsmasq` 接管规则，确保局域网自动恢复直连不断网）：

```sh
install -m 755 deploy/linux/openwrt/nftables.sh /usr/share/rabbod/nftables.sh
install -m 755 deploy/linux/openwrt/rabbod-run.sh /usr/share/rabbod/rabbod-run.sh
install -m 755 deploy/linux/openwrt/rabbod.init /etc/init.d/rabbod
install -m 644 deploy/linux/openwrt/AGENTS.md /etc/rabbod/AGENTS.md
/etc/init.d/rabbod enable
/etc/init.d/rabbod start
```

`rabbod ctl status` 查看运行状态，`rabbod ctl why <域名>` 解释一个目标怎么走、哪一步失败。这组命令也能修改设置，改动存在 `config.yaml` 旁的 `managed.json`，到期没有 `keep` 就自动撤回。输出 JSON，供 Agent 通过 SSH 使用；`rabbod ctl guide` 是完整说明。

示例控制器默认监听回环地址。可通过本机端口转发或受保护的反向代理打开 Web UI。设置非空的 `controller.secret`。如需局域网直连，显式配置可从 LAN 和回环访问的控制器监听地址，并在防火墙限制访问来源。

网关配置的 `dns.listen` 应为 `:1053` 或 `[::]:1053`，以同时接收 dnsmasq 的回环转发和 LAN 的 IPv4、IPv6 重定向。当前脚本默认 TCP REDIRECT 7894、UDP TPROXY 7893。升级前核对实际 YAML 与服务环境，旧示例使用过 7895。

## 5. Rust 路由器内核

已下载 Rust 二进制可跳过编译。自行构建时，请安装 Rust 对应的 musl 目标。跨平台构建还需 Zig，ARM64 栈检查需要 Python 3 和 LLVM 工具。在仓库根目录执行以下命令。

```sh
rustup target add aarch64-unknown-linux-musl
scripts/build-rust-core.sh router arm64
```

AMD64 使用 `x86_64-unknown-linux-musl` 和 `router amd64`。产物为 `.build/router/rabbod-rs-linux-<arch>` 与同名 `.sha256` 文件。构建脚本用 `rust-lld` 链接 musl 并在裁剪符号前验证 mallocng。

将候选程序单独复制到设备，校验文件后先运行 `-config /etc/rabbod/config.yaml -check`。需要验证实际连接时使用 `-shadow`，DNS、SOCKS5 和控制器分别监听回环端口 21053、21080 和 29091。此模式需要出站标记权限，不接管局域网。验证后停止影子进程，保留原程序和配置备份，再安排服务切换。Rust 版状态保存在独立的 `home_dir/rust/` 目录。详见 [Rust 内核文档](../../rust-core/README.md)。
