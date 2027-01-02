# Security and privacy

[简体中文](SECURITY.md)

## Privacy

AppRoute collects no data. It has no analytics, crash reporting or background statistics. Connection records and logs stay on the device. They can contain domains, IP addresses and device details, so check them before you share them.

The default rules can make one extra DNS query. When an unclassified domain resolves to an address outside mainland China and would use a proxy, AppRoute may look it up again through a public DNS server in mainland China (119.29.29.29 or 180.76.76.76) or the DNS server of the current network. That server sees the domain. Apps in strict mode, blocked connections and intranet domains are never looked up again. On Linux and OpenWrt, set `dns.cn_ip_fallback` to an empty string to turn this off. See the [Rust engine](rust-core/README.md) (in Chinese).

## Nodes and passwords

Mac and iPhone use the system keychain and protected configuration storage. Android uses private app storage and the Android Keystore.

Set a strong password for any `.approute` file that contains nodes or subscriptions. Never publish subscription URLs, router YAML files, backups or the Tailscale identity directory.

[Custom modules](docs/route-modules.md) can read and change the requests they match. Check where a script comes from, what it applies to and where it updates from before you turn it on.

## Strict mode

An app in strict mode never falls back to a direct connection. When the node goes down, the engine restarts, the network changes or the Mac wakes from sleep, its connections are closed and the reason is recorded.

Local network, link-local and multicast addresses are an exception. They always connect directly, so routers, NAS devices, printers and AirDrop keep working. Apps set to Block do not get this exception.

## System extension

macOS tells only a system extension which app opened a connection. AppRoute uses `NETransparentProxyProvider` and, optionally, `NEDNSProxyProvider`. It does not change the system proxy settings.

## Uninstalling

1. Open **Settings → Advanced** and click **Remove** next to **System extension**.
2. Quit AppRoute and move it to the Trash.
3. To delete logs and caches, run `rm -rf "/Library/Application Support/AppRoute"`.

`systemextensionsctl list` shows whether the extension is gone.

## Reporting a vulnerability

Report traffic leaks, exposed passwords and permission problems privately through GitHub [Security Advisories](https://github.com/fly-go-run/AppRoute/security/advisories/new), not in a public issue. Include the steps to reproduce, and remove personal details from any diagnostics.
