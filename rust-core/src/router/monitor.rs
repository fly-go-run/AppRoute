//! OpenWrt host services. Only the dedicated Rabbo bypass set is writable.
use super::{
    config::{address, Config},
    udp_pool::Stats,
};
use crate::{control::NetworkChange, desktop, engine::State, policy::Policy, wire};
use chrono::{DateTime, Timelike, Utc};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Handle,
    sync::Notify,
    task::spawn_blocking,
    time::{sleep, timeout},
};

#[derive(Clone, Copy, Default, serde::Deserialize, serde::Serialize)]
struct Hour {
    total: u64,
    failed: u64,
    slow: u64,
}
type History = BTreeMap<String, BTreeMap<String, [Hour; 24]>>;
pub(crate) struct Monitor {
    pub sync: Notify,
    pub conflicts: RwLock<Value>,
    file: PathBuf,
    history: Mutex<History>,
}
/// The availability history (dates, hours, `availability.json`) stays on
/// fixed UTC+8, as the Go daemon wrote it and the dashboard labels it
/// (北京时间). Only today's traffic follows the system zone (PL2 D4), in
/// the shared ledger (src/traffic.rs).
fn beijing(ms: u64) -> DateTime<Utc> {
    DateTime::from_timestamp(ms as i64 / 1000 + 8 * 3600, 0).unwrap_or_default()
}

fn dates(t: DateTime<Utc>) -> Vec<String> {
    (0..7)
        .map(|i| (t - chrono::Duration::days(i)).date_naive().to_string())
        .collect()
}

impl Monitor {
    pub(super) fn new(cfg: &Config) -> Self {
        let file = cfg.home().join("availability.json");
        let history = desktop::read(&file, 1 << 20)
            .or_else(|_| desktop::read(&cfg.home_dir.join("availability.json"), 1 << 20))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        Self {
            file,
            history: Mutex::new(history),
            sync: Notify::new(),
            conflicts: RwLock::new(json!({"severity":"none"})),
        }
    }
    fn record(&self, name: &str, success: bool, slow: bool) {
        self.record_at(crate::control::now(), name, success, slow)
    }
    fn record_at(&self, ms: u64, name: &str, success: bool, slow: bool) {
        let time = beijing(ms);
        let dates = dates(time);
        let mut h = self.history.lock().unwrap();
        h.retain(|day, _| dates.contains(day));
        let hour = &mut h
            .entry(dates[0].clone())
            .or_default()
            .entry(name.into())
            .or_default()[time.hour() as usize];
        hour.total = hour.total.saturating_add(1);
        if !success {
            hour.failed = hour.failed.saturating_add(1)
        } else if slow {
            hour.slow = hour.slow.saturating_add(1)
        }
    }
    pub(crate) fn availability(&self) -> Value {
        json!({"dates":dates(beijing(crate::control::now())),"days":*self.history.lock().unwrap()})
    }
    pub(super) fn save(&self) {
        if let Ok(bytes) = serde_json::to_vec(&*self.history.lock().unwrap()) {
            if desktop::write(&self.file, &bytes).is_err() {
                eprintln!("rabbod: cannot persist availability")
            }
        }
    }
}

pub(super) fn crash_log(home: PathBuf) {
    let file = home.join("crash.log");
    if file.exists() {
        eprintln!("rabbod: previous panic recorded in {}", file.display());
    }
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Do not persist payloads which may contain raw configuration.
        let text = format!(
            "{} panic at {:?}\n{}",
            crate::control::now(),
            info.location(),
            std::backtrace::Backtrace::force_capture()
        );
        let _ = desktop::write(&file, text.as_bytes());
        default(info);
    }));
}

fn nft(args: &[&str], input: Option<&str>) -> Option<String> {
    let mut cmd = Command::new("nft")
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(data) = input {
        if cmd.stdin.take()?.write_all(data.as_bytes()).is_err() {
            let _ = cmd.kill();
            let _ = cmd.wait();
            return None;
        }
    }
    let out = cmd.wait_with_output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}
/// Whether the LAN's traffic is handed to the daemon: the table its
/// supervisor adds and removes.
pub(super) fn intercepts() -> bool {
    nft(&["-t", "list", "table", "inet", "rabbod"], None).is_some()
}
fn bypass(p: &Policy) -> String {
    let mut text = String::from("flush set inet rabbod node_bypass_v4\n");
    if let Some(t) = super::Table::of(p) {
        let mut ips: Vec<_> = t
            .ips
            .read()
            .unwrap()
            .iter()
            .filter(|ip| ip.is_ipv4())
            .map(ToString::to_string)
            .collect();
        ips.sort();
        if !ips.is_empty() {
            text.push_str(&format!(
                "add element inet rabbod node_bypass_v4 {{ {} }}\n",
                ips.join(", ")
            ));
        }
    }
    text
}
fn active(dump: &str) -> bool {
    let mut depth = 0i32;
    for line in dump.lines().map(str::trim) {
        let line = line.split('#').next().unwrap_or("");
        if depth == 0 && !line.starts_with("chain ") {
            continue;
        }
        if !line.starts_with("type ")
            && ["tproxy ", "redirect to :", "meta mark set", " mark set "]
                .iter()
                .any(|part| line.contains(part))
        {
            return true;
        }
        depth =
            (depth + line.matches('{').count() as i32 - line.matches('}').count() as i32).max(0);
    }
    false
}
fn tables() -> Option<Vec<String>> {
    let dump = nft(&["list", "tables"], None)?;
    let mut out = BTreeSet::new();
    for line in dump.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let ["table", family, name, ..] = fields.as_slice() else {
            continue;
        };
        if !matches!(
            name.to_ascii_lowercase().as_str(),
            "passwall"
                | "passwall2"
                | "openclash"
                | "homeproxy"
                | "nikki"
                | "mihomo"
                | "clash"
                | "shellclash"
                | "shellcrash"
                | "dae"
                | "daed"
                | "shadowsocksr"
                | "ssrplus"
                | "vssr"
        ) {
            continue;
        }
        if active(&nft(&["list", "table", family, name], None)?) {
            out.insert(format!("{family} {name}"));
        }
    }
    Some(out.into_iter().collect())
}
fn process(text: &str) -> Option<String> {
    let s = text.to_ascii_lowercase().replace('\0', " ");
    if s.contains("rabbod") || s.contains("tailscaled") {
        return None;
    }
    for (key, label) in [
        ("passwall2", "PassWall2"),
        ("passwall", "PassWall"),
        ("openclash", "OpenClash"),
        ("homeproxy", "HomeProxy"),
        ("nikki", "Nikki"),
        ("/shellclash/", "ShellCrash"),
        ("/shellcrash/", "ShellCrash"),
    ] {
        if s.contains(key) {
            return Some(label.into());
        }
    }
    let name = s.split_whitespace().next()?.rsplit('/').next()?;
    matches!(
        name,
        "sing-box" | "mihomo" | "clash" | "clash-meta" | "xray" | "v2ray" | "dae" | "daed"
    )
    .then(|| name.into())
}
fn processes() -> BTreeSet<String> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
        .filter_map(|e| fs::read(e.path().join("cmdline")).ok())
        .filter_map(|bytes| process(&String::from_utf8_lossy(&bytes)))
        .collect()
}
fn assess(
    previous: &Value,
    tables: Option<Vec<String>>,
    procs: BTreeSet<String>,
    surge: bool,
) -> Value {
    let failed = tables.is_none();
    let tables = tables.unwrap_or_else(|| {
        serde_json::from_value(previous["activeTables"].clone()).unwrap_or_default()
    });
    let critical = !tables.is_empty();
    let protect = critical && (surge || (failed && previous["protectionActive"] == true));
    let (severity, summary) = if critical {
        (
            "critical",
            if protect {
                "检测到冲突规则，本机 UDP 会话已临时限流"
            } else {
                "检测到其他透明代理规则，请检查代理插件"
            },
        )
    } else if !procs.is_empty() {
        ("warning", "检测到其他代理进程，请检查透明代理设置")
    } else {
        ("none", "")
    };
    json!({"severity":severity,"summary":summary,"checkedAt":crate::control::now()/1000,"probeFailed":failed,
        "activeTables":tables,"processes":procs,"protectionActive":protect})
}
fn sample(stats: Option<&Arc<Stats>>, last: &mut Option<u64>) -> bool {
    let Some(stats) = stats else { return false };
    let counts = &stats.snapshot(json!({}))["tproxyUDP"];
    let drops =
        counts["rejectedLocal"].as_u64().unwrap() + counts["loopbackDropped"].as_u64().unwrap();
    last.replace(drops).is_some_and(|n| drops > n) || counts["localActive"].as_u64().unwrap() >= 64
}
fn local(mut addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    addr
}
async fn gstatic(prep: &crate::platform::SocketPrep, addr: SocketAddr) -> io::Result<bool> {
    let mut s = wire::connect_tcp(prep, &[local(addr)]).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut header = [0; 4];
    s.read_exact(&mut header[..2]).await?;
    if header[..2] != [5, 0] {
        return Ok(false);
    }
    let host = "www.gstatic.com";
    s.write_all(&[5, 1, 0]).await?;
    s.write_all(&wire::encode(host, 443)).await?;
    s.read_exact(&mut header).await?;
    if header[..3] != [5, 0, 0] {
        return Ok(false);
    }
    wire::address(&mut s, header[3]).await?;
    s.read_u16().await?;
    let (tls, name) = crate::secure::tls_client(host, "").map_err(io::Error::other)?;
    let mut s = tls.connect(name, s).await?;
    s.write_all(
        b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n",
    )
    .await?;
    s.flush().await?;
    let mut status = [0; 13];
    s.read_exact(&mut status).await?;
    Ok(matches!(&status, b"HTTP/1.1 204 " | b"HTTP/1.0 204 "))
}

/// The WAN as the router's core sees it (PL2 M4): the interface of the main
/// table's default route and that interface's addresses.
#[derive(Clone, Debug, PartialEq)]
struct Wan {
    interface: String,
    addresses: BTreeSet<IpAddr>,
}

/// The interface of the best default route in `/proc/net/route`, else in
/// `/proc/net/ipv6_route` (never loopback, an unreachable or a down route).
fn default_interface(route: &str, route6: &str) -> Option<String> {
    const UP: u32 = 0x1;
    const REJECT: u32 = 0x200;
    let hex = |v: &str| u32::from_str_radix(v, 16).ok();
    let v4 = route
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            let (name, dest, flags, metric, mask) =
                (f.first()?, f.get(1)?, f.get(3)?, f.get(6)?, f.get(7)?);
            (*dest == "00000000" && *mask == "00000000" && hex(flags)? & (UP | REJECT) == UP).then(
                || {
                    (
                        metric.parse::<u32>().ok().unwrap_or(u32::MAX),
                        name.to_string(),
                    )
                },
            )
        })
        .min();
    let v6 = || {
        route6
            .lines()
            .filter_map(|line| {
                let f: Vec<_> = line.split_whitespace().collect();
                let (dest, len, metric, flags, name) =
                    (f.first()?, f.get(1)?, f.get(5)?, f.get(8)?, f.get(9)?);
                (dest.bytes().all(|b| b == b'0')
                    && *len == "00"
                    && *name != "lo"
                    && hex(flags)? & (UP | REJECT) == UP)
                    .then(|| (hex(metric).unwrap_or(u32::MAX), name.to_string()))
            })
            .min()
    };
    v4.or_else(v6).map(|(_, name)| name)
}

fn wan() -> Option<(Wan, Vec<IpAddr>)> {
    let route = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let route6 = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let interface = default_interface(&route, &route6)?;
    let all = super::tproxy::addresses().ok()?;
    let addresses = all
        .iter()
        .filter(|(name, _)| *name == interface)
        .map(|(_, ip)| *ip)
        .collect();
    Some((
        Wan {
            interface,
            addresses,
        },
        all.into_iter().map(|(_, ip)| ip).collect(),
    ))
}

/// The `change` level for the WAN `next` (None: no default route, offline).
/// `last` is the last online WAN, `online` what the core was told last.
/// None: nothing to tell.
fn wan_change(last: Option<&Wan>, online: bool, next: Option<&Wan>) -> Option<NetworkChange> {
    let Some(next) = next else {
        return online.then_some(NetworkChange::Offline);
    };
    match last {
        // The first WAN is the baseline the core started on.
        None => (!online).then_some(NetworkChange::Path),
        Some(last) if last.interface != next.interface => Some(NetworkChange::Other),
        Some(last) if last.addresses != next.addresses => Some(NetworkChange::Path),
        Some(_) => (!online).then_some(NetworkChange::Same),
    }
}

/// Tells the core about WAN changes through the hosts' `network` request:
/// 1 when the default route is gone, 2 when the WAN interface's addresses
/// changed (a PPPoE redial), 3 when the default route moved to another
/// interface, 0 when the same WAN is back.
fn watch_wan(rt: &Handle, state: &Arc<State>) {
    let s = state.clone();
    rt.spawn(async move {
        let mut last: Option<Wan> = None;
        let mut online = true;
        loop {
            let Ok(next) = spawn_blocking(wan).await else {
                return;
            };
            let (next, all) = next.unzip();
            if let Some(change) = wan_change(last.as_ref(), online, next.as_ref()) {
                let mut req = json!({"op":"network","online":change != NetworkChange::Offline,"change":change as u64});
                if change == NetworkChange::Path {
                    req["addresses"] = json!(all.unwrap_or_default());
                }
                match s.network(&req, &Handle::current()) {
                    Ok(reply) => eprintln!(
                        "rabbod: network {} (WAN {}), kept {}, closed {}",
                        ["same", "offline", "address changed", "interface changed"]
                            [change as usize],
                        next.as_ref().map_or("none", |w| w.interface.as_str()),
                        reply["kept"],
                        reply["closed"]
                    ),
                    Err(e) => eprintln!("rabbod: network event rejected: {e}"),
                }
                online = change != NetworkChange::Offline;
            }
            if next.is_some() {
                last = next;
            }
            sleep(Duration::from_secs(5)).await;
        }
    });
}

pub(super) fn sync_bypass(p: &Policy) -> bool {
    nft(&["-f", "-"], Some(&bypass(p))).is_some()
}
pub(super) fn start(rt: &Handle, state: &Arc<State>, initial_sync: bool) {
    watch_wan(rt, state);
    let s = state.clone();
    rt.spawn(async move {
        let g = super::gateway::of(&s).unwrap();
        let m = &g.monitor;
        let mut last = None;
        loop {
            if let Ok((tables, procs)) = spawn_blocking(|| (tables(), processes())).await {
                let surge = sample(g.tproxy.get(), &mut last);
                let mut prev = m.conflicts.write().unwrap();
                let next = assess(&prev, tables, procs, surge);
                if next["severity"] != prev["severity"]
                    || next["protectionActive"] != prev["protectionActive"]
                {
                    if let Some(msg) = next["summary"].as_str().filter(|s| !s.is_empty()) {
                        eprintln!("rabbod: {msg}");
                    }
                }
                *prev = next;
                if let Some(stats) = g.tproxy.get() {
                    stats.emergency(prev["protectionActive"] == true);
                }
            }
            sleep(Duration::from_secs(30)).await;
        }
    });
    let s = state.clone();
    rt.spawn(async move {
        let m = &super::gateway::of(&s).unwrap().monitor;
        let mut ok = initial_sync;
        loop {
            tokio::select! {
                _ = m.sync.notified()=>{},
                _ = sleep(Duration::from_secs(if ok{300}else{2}))=>{}
            }
            let policy = s.policy.read().unwrap().clone();
            let synced = spawn_blocking(move || sync_bypass(&policy))
                .await
                .unwrap_or(false);
            if ok && !synced {
                eprintln!("rabbod: nft bypass unavailable, retrying");
            }
            ok = synced;
        }
    });
    let s = state.clone();
    rt.spawn(async move {
        let g = super::gateway::of(&s).unwrap();
        let mut n = 0u64;
        let mut previous = (0u64, 0u64);
        loop {
            sleep(Duration::from_secs(60)).await;
            // At most one aggregate line per minute. Never include hosts or addresses.
            let p = s.policy.read().unwrap().clone();
            let errors = p.dns.lan.as_ref().map_or(0, |lan| {
                lan.counts.errors.load(std::sync::atomic::Ordering::Relaxed)
            });
            drop(p);
            let dropped = g.tproxy.get().map_or(0, |stats| {
                stats.snapshot(json!({}))["tproxyUDP"]["queueDropped"]
                    .as_u64()
                    .unwrap_or_default()
            });
            let dns = errors.checked_sub(previous.0).unwrap_or(errors);
            let udp = dropped.saturating_sub(previous.1);
            previous = (errors, dropped);
            if (dns != 0 || udp != 0) && g.cfg.read().unwrap().log_level != "warning" {
                eprintln!("rabbod: interval dns_errors={dns} udp_queue_drops={udp}");
            }
            n += 1;
            let due = g.cfg.read().unwrap().due();
            if due && g.reload(&s, None, true).await.is_err() {
                eprintln!("rabbod: subscription refresh failed, keeping previous policy");
            }
            if n.is_multiple_of(5) {
                let p = s.policy.read().unwrap().clone();
                p.refresh_bypass().await;
                g.monitor.sync.notify_one();
            }
        }
    });
    let s = state.clone();
    rt.spawn(async move {
        let g = super::gateway::of(&s).unwrap();
        // The instance's sockets never change across reloads.
        let Ok(caps) = s.resolver().map(|d| d.caps.clone()) else {
            return;
        };
        let (dns, socks) = {
            let cfg = g.cfg.read().unwrap();
            (
                local(address(&cfg.dns.listen).unwrap()),
                address(&cfg.inbound.socks_listen).ok(),
            )
        };
        let mut n = 0;
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Allow readiness checks to finish before the first background probe.
        sleep(Duration::from_secs(10)).await;
        loop {
            tick.tick().await;
            let start = Instant::now();
            let ok = matches!(
                spawn_blocking({
                    let caps = caps.clone();
                    move || super::probe_at(&caps.socket, dns)
                })
                .await,
                Ok(Ok(()))
            );
            g.monitor.record(
                "本机 DNS",
                ok,
                start.elapsed() >= Duration::from_millis(500),
            );
            if let Some(addr) = socks {
                let start = Instant::now();
                let ok = matches!(
                    timeout(Duration::from_secs(8), gstatic(&caps.socket, addr)).await,
                    Ok(Ok(true))
                );
                g.monitor.record(
                    "外网 · Gstatic",
                    ok,
                    start.elapsed() >= Duration::from_secs(2),
                );
            }
            if n % 15 == 0 {
                g.monitor.save()
            }
            n += 1;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wan_is_the_default_routes_interface() {
        let route =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            br-lan\t0064A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
            wan\t00000000\t0101A8C0\t0003\t0\t0\t10\t00000000\t0\t0\t0\n\
            pppoe-wan\t00000000\t01020304\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(default_interface(route, "").as_deref(), Some("pppoe-wan"));
        let down = route.replace(
            "pppoe-wan\t00000000\t01020304\t0003",
            "pppoe-wan\t00000000\t01020304\t0002",
        );
        assert_eq!(default_interface(&down, "").as_deref(), Some("wan"));
        let zeros = "00000000000000000000000000000000";
        let route6 = format!(
            "{zeros} 00 {zeros} 00 {zeros} ffffffff 00000001 00000000 00200200       lo\n\
             {zeros} 00 {zeros} 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wan6\n\
             20010db8000000000000000000000000 40 {zeros} 00 {zeros} 00000100 00000001 00000000 00000001 br-lan\n"
        );
        assert_eq!(
            default_interface("Iface\n", &route6).as_deref(),
            Some("wan6")
        );
        assert_eq!(default_interface("Iface\n", ""), None);
    }

    #[test]
    fn wan_changes_follow_the_network_contract() {
        let wan = |name: &str, ip: &str| Wan {
            interface: name.into(),
            addresses: [ip.parse().unwrap()].into(),
        };
        let a = wan("pppoe-wan", "203.0.113.5");
        // The first WAN is the baseline; nothing changed means nothing to say.
        assert_eq!(wan_change(None, true, Some(&a)), None);
        assert_eq!(wan_change(Some(&a), true, Some(&a)), None);
        assert_eq!(wan_change(Some(&a), true, None).map(|v| v as u64), Some(1));
        assert_eq!(wan_change(Some(&a), false, None), None);
        assert_eq!(
            wan_change(Some(&a), false, Some(&a)).map(|v| v as u64),
            Some(0)
        );
        assert_eq!(wan_change(None, false, Some(&a)).map(|v| v as u64), Some(2));
        let redial = wan("pppoe-wan", "203.0.113.9");
        assert_eq!(
            wan_change(Some(&a), true, Some(&redial)).map(|v| v as u64),
            Some(2)
        );
        assert_eq!(
            wan_change(Some(&a), false, Some(&redial)).map(|v| v as u64),
            Some(2)
        );
        let other = wan("wwan0", "198.51.100.7");
        assert_eq!(
            wan_change(Some(&a), true, Some(&other)).map(|v| v as u64),
            Some(3)
        );
        assert_eq!(
            wan_change(Some(&a), false, Some(&other)).map(|v| v as u64),
            Some(3)
        );
    }

    #[test]
    fn conflicts_ignore_inert_tables_and_preserve_protection_on_probe_errors() {
        assert!(!active("set tproxy {\n elements = { 1 }\n}\nchain a {\n type filter hook prerouting priority mangle;\n # redirect to :1\n}"));
        assert!(active(
            "chain a {\n ip daddr { 1, 2 } udp dport 443 tproxy ip to :7893\n}"
        ));
        assert_eq!(
            process("/usr/bin/xray\0-c\0/tmp/etc/passwall2/conf"),
            Some("PassWall2".into())
        );
        assert_eq!(process("/usr/sbin/tailscaled"), None);
        let warn = assess(
            &Value::Null,
            Some(vec![]),
            BTreeSet::from(["mihomo".into()]),
            true,
        );
        assert_eq!(warn["severity"], "warning");
        assert_eq!(warn["protectionActive"], false);
        let crit = assess(
            &warn,
            Some(vec!["inet passwall".into()]),
            BTreeSet::new(),
            true,
        );
        let failed = assess(&crit, None, BTreeSet::new(), false);
        assert_eq!(failed["probeFailed"], true);
        assert_eq!(failed["protectionActive"], true);
        let clear = assess(&failed, Some(vec![]), BTreeSet::new(), false);
        assert_eq!(clear["severity"], "none");
        assert_eq!(clear["protectionActive"], false);
        let stats = Stats::new(Default::default());
        stats.emergency(true);
        let s = stats.snapshot(json!({}));
        assert_eq!(s["tproxyUDP"]["maxLocal"], 16);
        assert_eq!(s["tproxyUDP"]["maxTotal"], 2048);
        stats.emergency(false);
        assert_eq!(stats.snapshot(json!({}))["tproxyUDP"]["maxLocal"], 256);
    }

    fn monitor(name: &str) -> (Monitor, PathBuf) {
        let base = std::env::temp_dir().join(format!("rabbo-{name}-{}", std::process::id()));
        let mut cfg = Config::default();
        cfg.home_dir = base.clone();
        fs::create_dir_all(cfg.home()).unwrap();
        (Monitor::new(&cfg), base)
    }
    // 2026-12-17 15:59:30 UTC, 23:59:30 in UTC+8.
    const BEFORE_MIDNIGHT: u64 = 1_797_523_170_000;

    #[test]
    fn availability_stays_utc8() {
        let (m, base) = monitor("hours");
        let after = BEFORE_MIDNIGHT + 30 * 60_000;
        m.record_at(after, "dns", true, false);
        let h = m.history.lock().unwrap();
        // 00:29:30 on 2026-12-18 in UTC+8, whatever the system zone.
        assert_eq!(h["2026-12-18"]["dns"][0].total, 1);
        assert_eq!(h.len(), 1);
        drop(h);
        assert_eq!(
            m.availability()["dates"][0],
            beijing(crate::control::now())
                .format("%Y-%m-%d")
                .to_string()
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn availability_keeps_seven_days_and_does_not_count_failures_as_slow() {
        let home = std::env::temp_dir().join(format!("rabbo-history-{}", std::process::id()));
        let mut cfg = Config::default();
        cfg.home_dir = home;
        fs::create_dir_all(cfg.home()).unwrap();
        let m = Monitor::new(&cfg);
        m.history
            .lock()
            .unwrap()
            .insert("2000-01-01".into(), Default::default());
        m.record("dns", false, true);
        m.record("dns", true, true);
        m.save();
        let v = Monitor::new(&cfg).availability();
        assert_eq!(v["dates"].as_array().unwrap().len(), 7);
        assert!(v["days"]["2000-01-01"].is_null());
        let rows = v["days"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|d| d["dns"].as_array().unwrap())
            .collect::<Vec<_>>();
        for (k, n) in [("total", 2), ("slow", 1), ("failed", 1)] {
            assert_eq!(rows.iter().map(|v| v[k].as_u64().unwrap()).sum::<u64>(), n);
        }
        fs::remove_file(&m.file).unwrap();
        fs::remove_dir(cfg.home()).unwrap();
        fs::remove_dir(cfg.home_dir).unwrap();
    }
}
