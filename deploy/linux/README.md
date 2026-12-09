# Linux / OpenWrt 软路由部署指南（`approuted`）

`approuted` 是基于 AppRoute 同一套 Go V2 内核编译的零依赖静态 Linux 守护进程（支持 `linux/amd64` 与 `linux/arm64`），提供：

- TCP `REDIRECT` + UDP `TPROXY`（`nftables`）透明代理
- 可选局域网 `SOCKS5` 入口
- Smart DNS / Fake-IP 分流与防泄漏严格目标保护
- 按局域网设备命名与分流策略
- 内嵌 Web UI（支持节点切换、测速、连接查看与一键更新规则集）

---

## 1. 获取二进制

推荐直接从 [GitHub Releases](https://github.com/fly-go-run/AppRoute/releases/latest) 下载对应架构的静态二进制：

- `approuted-linux-amd64`（x86_64 软路由 / Linux 主机）
- `approuted-linux-arm64`（ARM64 软路由，如 NanoPi / 树莓派 / ARM64 OpenWrt）

如需从源码自行交叉编译（例如启用内置 Tailscale），在仓库根目录执行：

```sh
scripts/build-router.sh                         # 同时编译 amd64 和 arm64
ARCHS=arm64 scripts/build-router.sh             # 仅编译 arm64
APPROUTED_WITH_TAILSCALE=1 scripts/build-router.sh  # 编入内置 Tailscale (tsnet)
```

源码编译产物位于 `.build/router/approuted-linux-<arch>`。

---

## 2. 准备配置与离线规则快照

1. 将二进制复制到路由器（`/usr/local/bin/approuted` 或 OpenWrt 的 `/usr/bin/approuted`）并 `chmod +x`。
2. 复制 [config.example.yaml](config.example.yaml) 到 `/etc/approuted/config.yaml` 并填入你的订阅或节点链接：
   ```sh
   mkdir -p /etc/approuted /var/lib/approuted /usr/share/approuted/rulesets
   chmod 600 /etc/approuted/config.yaml
   ```
3. （可选）将仓库内 `TransparentProxy/RuleSets/*` 复制到 `/usr/share/approuted/rulesets/` 作为首次启动离线兜底快照。

---

## 3. 通用 Linux（systemd）运行

```sh
cp deploy/linux/approuted.service /etc/systemd/system/approuted.service
systemctl daemon-reload
systemctl enable --now approuted
```

- 仅需作为局域网 SOCKS5 网关或测试节点时，无需配置 `nftables`。
- 如需开启全网段透明代理，可参考 `deploy/linux/openwrt/nftables.sh` 调整 `LAN_IF`、`REDIR_PORT`、`TPROXY_PORT` 与 `FWMARK`。

---

## 4. OpenWrt / iStoreOS（procd + nftables + dnsmasq）

`deploy/linux/openwrt/` 提供带有崩溃自动回滚保护的 OpenWrt 服务脚本（如果 `approuted` 异常退出，会立即撤回 `nftables` 与 `dnsmasq` 接管规则，确保局域网自动恢复直连不断网）：

```sh
install -m 755 deploy/linux/openwrt/nftables.sh /usr/share/approuted/nftables.sh
install -m 755 deploy/linux/openwrt/approuted-run.sh /usr/share/approuted/approuted-run.sh
install -m 755 deploy/linux/openwrt/approuted.init /etc/init.d/approuted
/etc/init.d/approuted enable
/etc/init.d/approuted start
```

启动后访问 `http://<路由器IP>:9091` 即可打开内嵌 Web UI 管理节点、设备策略与规则集。
