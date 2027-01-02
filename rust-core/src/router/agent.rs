//! What `rabbod ctl` asks the running daemon (AG1, docs/specs/
//! AG1-agent-access.md): `POST /ctl` with the request line the macOS command
//! sends its app, answered with the same object. Reads only. A field is
//! written here by name or it is not in the output: servers, SNI, links,
//! subscription addresses and the secret have no place to come from, and
//! everything that is not a fixed token goes through `clean`.
use super::{config::Entry, gateway::Gateway, monitor, Table};
use crate::{
    engine::State,
    group::Target,
    policy::{Exit, Flow, Node, Policy, Protocol},
};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

pub(super) const VERSION: u64 = 1;
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 1000;
/// As on the Mac (`DelayFreshness`): an older result is marked outdated.
const FRESH_MS: u64 = 10 * 60_000;

#[derive(Debug, PartialEq)]
pub(super) struct Failure {
    pub code: &'static str,
    message: String,
    hint: Option<String>,
    /// Only for `ambiguous`: each can be given back as the argument.
    candidates: Vec<String>,
}

impl Failure {
    pub fn new(code: &'static str, message: &str, hint: &str) -> Self {
        Self {
            code,
            message: message.into(),
            hint: Some(hint.into()),
            candidates: Vec::new(),
        }
    }
    fn usage(message: &str, command: &Command) -> Self {
        Self::new("bad_request", message, &command.usage())
    }
    pub fn json(&self) -> Value {
        let mut error = json!({"code":self.code,"message":self.message,"hint":self.hint});
        if !self.candidates.is_empty() {
            error["candidates"] = json!(self.candidates)
        }
        json!({"ok":false,"error":error})
    }
}

/// One command: what `help` prints and what both ends accept.
pub(super) struct Command {
    pub name: &'static str,
    /// Its name on the wire and in the usage line.
    pub argument: Option<(&'static str, &'static str)>,
    /// The same, `None` for a switch.
    pub options: &'static [(&'static str, Option<&'static str>)],
    pub summary: &'static str,
}

const DEVICE: (&str, Option<&str>) = ("device", Some("设备"));
const LIMIT: (&str, Option<&str>) = ("limit", Some("条数"));
const fn plain(name: &'static str, summary: &'static str) -> Command {
    Command {
        name,
        argument: None,
        options: &[],
        summary,
    }
}
pub(super) const COMMANDS: &[Command] = &[
    plain("guide", "给 Agent 的完整说明"),
    plain("help", "命令列表"),
    plain("version", "版本"),
    plain("status", "接管、内核、网络、默认出口和问题"),
    plain("nodes", "节点和延迟"),
    plain("groups", "策略组、当前选择和成员"),
    plain("rules", "严格目标、自定义规则和规则集"),
    plain("subs", "订阅"),
    plain("devices", "局域网设备和它们的策略"),
    Command {
        name: "connections",
        argument: None,
        options: &[DEVICE, ("host", Some("主机")), LIMIT],
        summary: "当前连接",
    },
    Command {
        name: "test",
        argument: Some(("name", "节点或组")),
        options: &[],
        summary: "测延迟",
    },
    Command {
        name: "why",
        argument: Some(("target", "主机[:端口]")),
        options: &[DEVICE, ("udp", None)],
        summary: "这个目标怎么走、哪一步失败",
    },
];

impl Command {
    pub fn named(name: &str) -> Result<&'static Self, Failure> {
        COMMANDS.iter().find(|c| c.name == name).ok_or_else(|| {
            Failure::new(
                "unknown_command",
                "没有这个命令",
                "运行 rabbod ctl help 查看命令",
            )
        })
    }
    pub fn usage(&self) -> String {
        let mut out = format!("rabbod ctl {}", self.name);
        if let Some((_, label)) = self.argument {
            out += &format!(" <{label}>")
        }
        for (name, label) in self.options {
            out += &label.map_or(format!(" [--{name}]"), |l| format!(" [--{name} <{l}>]"))
        }
        out
    }
}

/// A command whose arguments are valid. The command line makes one before it
/// connects; the daemon makes it again from the request.
#[derive(Debug, PartialEq)]
pub(super) enum Query {
    Status,
    Nodes,
    Groups,
    Rules,
    Subs,
    Devices,
    Connections {
        device: Option<String>,
        host: Option<String>,
        limit: usize,
    },
    Test(String),
    Why {
        host: String,
        port: u16,
        device: Option<String>,
        udp: bool,
    },
}

impl Query {
    pub fn new(name: &str, args: &Map<String, Value>) -> Result<Self, Failure> {
        let command = Command::named(name)?;
        // An argument this version does not know must not be dropped: the
        // answer would be to another question.
        if args.keys().any(|k| {
            command.argument.is_none_or(|a| a.0 != k) && command.options.iter().all(|o| o.0 != k)
        }) {
            return Err(Failure::usage("有不认识的参数", command));
        }
        let text = |key: &str| match args.get(key) {
            None => Ok(None),
            Some(v) => match v.as_str().map(str::trim) {
                Some(s) if !s.is_empty() => Ok(Some(s.to_owned())),
                _ => Err(Failure::usage(&format!("{key} 不能为空"), command)),
            },
        };
        let required = |key: &str| text(key)?.ok_or_else(|| Failure::usage("缺少参数", command));
        Ok(match name {
            "status" => Self::Status,
            "nodes" => Self::Nodes,
            "groups" => Self::Groups,
            "rules" => Self::Rules,
            "subs" => Self::Subs,
            "devices" => Self::Devices,
            "connections" => Self::Connections {
                device: text("device")?,
                host: text("host")?,
                limit: match args.get("limit").map(Value::as_u64) {
                    None => DEFAULT_LIMIT,
                    Some(Some(n)) if (1..=MAX_LIMIT as u64).contains(&n) => n as usize,
                    _ => {
                        let text = format!("--limit 应为 1 到 {MAX_LIMIT}");
                        return Err(Failure::usage(&text, command));
                    }
                },
            },
            "test" => Self::Test(required("name")?),
            "why" => {
                let (host, port) = target(&required("target")?)?;
                Self::Why {
                    host,
                    port,
                    device: text("device")?,
                    udp: match args.get("udp") {
                        None => false,
                        Some(Value::Bool(v)) => *v,
                        _ => return Err(Failure::usage("udp 应为 true 或 false", command)),
                    },
                }
            }
            _ => {
                return Err(Failure::new(
                    "unknown_command",
                    "没有这个命令",
                    "运行 rabbod ctl help 查看命令",
                ))
            }
        })
    }
}

/// `host[:port]`, `[v6][:port]` or a bare IPv6 address; 443 without a port.
fn target(text: &str) -> Result<(String, u16), Failure> {
    let parse = || {
        if let Ok(ip) = text.parse::<IpAddr>() {
            return Some((ip.to_string(), 443));
        }
        let (host, port) = match text.strip_prefix('[') {
            Some(rest) => {
                let (host, rest) = rest.split_once(']')?;
                host.parse::<std::net::Ipv6Addr>().ok()?;
                (host, (!rest.is_empty()).then_some(rest.strip_prefix(':')))
            }
            None => match text.rsplit_once(':') {
                Some((host, port)) => (host, Some(Some(port))),
                None => (text, None),
            },
        };
        let port = match port {
            None => 443,
            Some(port) => port
                .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))?
                .parse()
                .ok()?,
        };
        crate::wire::validate(host, port).ok()?;
        let named = host.parse::<IpAddr>().is_err();
        let labels = host.strip_suffix('.').unwrap_or(host).split('.');
        if named
            && (host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                || labels
                    .into_iter()
                    .any(|l| l.starts_with('-') || l.ends_with('-')))
        {
            return None;
        }
        Some((host.to_owned(), port))
    };
    parse().ok_or_else(|| {
        Failure::new(
            "bad_request",
            "目标无效",
            "只写域名或 IP，可以加端口，例如 example.com:443",
        )
    })
}

/// Text on its way to an agent, which reads it as part of its own context:
/// without control characters, bidirectional overrides and characters that
/// draw nothing, and with every `scheme://…` cut out. Emoji joiners stay.
pub(super) fn clean(text: &str) -> String {
    static BREAKS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\n\r\t\x0B\x0C\x{85}\x{2028}\x{2029}]+").unwrap());
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[[\p{Default_Ignorable_Code_Point}\p{Cc}\p{Cf}]--[\x{200D}\x{FE0E}\x{FE0F}]]")
            .unwrap()
    });
    static ADDRESS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[A-Za-z][A-Za-z0-9+.\-]*://\S*").unwrap());
    let text = BREAKS.replace_all(text, " ");
    let text = HIDDEN.replace_all(text.trim(), "");
    ADDRESS.replace_all(&text, "…").into_owned()
}

/// How the answers name nodes and groups, and how a name given back is
/// found: the plain name, with its subscription only where two read alike.
struct Names {
    labels: BTreeMap<String, String>,
    groups: HashSet<String>,
}

/// A node's own name and its subscription's id (`name · id`).
fn split<'a>(name: &'a str, subs: &HashMap<String, String>) -> Option<(&'a str, String)> {
    let (name, id) = name.rsplit_once(" · ")?;
    Some((name, subs.get(id)?.clone()))
}

impl Names {
    fn new(p: &Policy, subs: &HashMap<String, String>) -> Self {
        let keys = p.nodes.keys().chain(p.groups.keys());
        Self::of(keys, p.groups.keys().cloned().collect(), subs)
    }
    fn of<'a>(
        keys: impl Iterator<Item = &'a String>,
        groups: HashSet<String>,
        subs: &HashMap<String, String>,
    ) -> Self {
        let mut labels: BTreeMap<String, String> = keys
            .map(|k| {
                let plain = split(k, subs).map_or(k.as_str(), |s| s.0);
                (k.clone(), clean(plain))
            })
            .collect();
        let qualified = |k: &str| {
            split(k, subs).map_or_else(|| k.to_owned(), |(name, sub)| format!("{name}（{sub}）"))
        };
        // First the subscription, then the core's own name tells them apart.
        for better in [&qualified as &dyn Fn(&str) -> String, &str::to_owned] {
            let mut seen = HashMap::<String, usize>::new();
            for label in labels.values() {
                *seen.entry(label.clone()).or_default() += 1;
            }
            for (name, label) in &mut labels {
                if seen[label] > 1 {
                    *label = clean(&better(name));
                }
            }
        }
        Self { labels, groups }
    }
    fn label(&self, name: &str) -> String {
        self.labels
            .get(name)
            .cloned()
            .unwrap_or_else(|| clean(name))
    }
    /// The core's name of what `query` names and whether it is a group. An
    /// exact spelling wins over a difference in case; never a partial match.
    fn find(&self, query: &str) -> Result<(&str, bool), Failure> {
        let bare = |label: &str| {
            label
                .split_once('（')
                .map_or(label, |(name, _)| name)
                .to_owned()
        };
        let lower = query.to_lowercase();
        for test in 0..4 {
            let found: Vec<_> = self
                .labels
                .iter()
                .filter(|(name, label)| match test {
                    0 => label.as_str() == query,
                    1 => name.as_str() == query,
                    2 => label != name && bare(label) == query,
                    _ => label.to_lowercase() == lower,
                })
                .collect();
            match found.as_slice() {
                [] => {}
                [(name, _)] => return Ok((name, self.groups.contains(*name))),
                many => {
                    let mut failure = Failure::new(
                        "ambiguous",
                        &format!("有 {} 个同名的节点或组", many.len()),
                        "用 candidates 里的完整名称再试",
                    );
                    failure.candidates = many.iter().map(|(_, l)| l.to_string()).collect();
                    return Err(failure);
                }
            }
        }
        Err(Failure::new(
            "not_found",
            "没有这个节点或组",
            "运行 rabbod ctl nodes 或 rabbod ctl groups 查看名称",
        ))
    }
}

/// The LAN's devices: those of config.yaml, then the DHCP leases.
struct Devices {
    /// Address -> name.
    names: BTreeMap<String, String>,
}

impl Devices {
    fn new(gateway: &Gateway, p: &Policy) -> Self {
        let names = gateway.devices(p);
        let names = names.as_object().into_iter().flatten();
        Self {
            names: names
                .map(|(ip, name)| (ip.clone(), clean(name.as_str().unwrap_or_default())))
                .collect(),
        }
    }
    /// The name its own entry or its lease gives a device, else the one of
    /// the address range it is in.
    fn name(&self, p: &Policy, ip: IpAddr) -> Option<String> {
        self.names
            .get(&ip.to_canonical().to_string())
            .cloned()
            .or_else(|| {
                let device = Table::of(p)?.device(SocketAddr::new(ip, 0))?;
                Some(clean(&device.name)).filter(|n| !n.is_empty())
            })
    }
    fn find(&self, query: &str) -> Result<IpAddr, Failure> {
        if let Ok(ip) = query.parse::<IpAddr>() {
            return Ok(ip.to_canonical());
        }
        let lower = query.to_lowercase();
        let found: Vec<_> = self
            .names
            .iter()
            .filter(|(_, name)| name.to_lowercase() == lower)
            .map(|(ip, _)| ip)
            .collect();
        match found.as_slice() {
            [ip] => Ok(ip.parse().expect("an address the daemon wrote")),
            [] => Err(Failure::new(
                "not_found",
                "没有这个设备",
                "运行 rabbod ctl devices 查看设备，或直接写它的 IP",
            )),
            many => {
                let mut failure = Failure::new(
                    "ambiguous",
                    "有多个设备叫这个名字",
                    "用 candidates 里的 IP 再试",
                );
                failure.candidates = many.iter().map(|ip| ip.to_string()).collect();
                Err(failure)
            }
        }
    }
}

fn list(items: Vec<Value>) -> Value {
    json!({"total":items.len(),"items":items})
}
fn iso(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ms as i64)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
fn known(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(clean)
}
fn protocol(kind: &Protocol) -> &'static str {
    match kind {
        Protocol::Hysteria2 => "Hysteria 2",
        Protocol::Tuic => "TUIC",
        Protocol::Anytls => "AnyTLS",
        Protocol::Trojan => "Trojan",
        Protocol::Vless => "VLESS",
        Protocol::Vmess => "VMess",
        Protocol::Ss => "Shadowsocks",
        Protocol::Socks5 => "SOCKS5",
        Protocol::Http => "HTTP",
    }
}

/// The answer to one request, as `rabbod ctl` prints it.
pub(super) async fn answer(
    gateway: &Gateway,
    state: &Arc<State>,
    p: &Policy,
    body: &[u8],
) -> Value {
    match reply(gateway, state, p, body).await {
        Ok(data) => json!({"ok":true,"data":data}),
        Err(e) => e.json(),
    }
}

/// The command and its arguments. The version is read before anything else:
/// a newer command may well send a shape this daemon does not know.
fn request(body: &[u8]) -> Result<Query, Failure> {
    let bad = |message| Failure::new("bad_request", message, "运行 rabbod ctl help 查看用法");
    let input: Value = serde_json::from_slice(body).map_err(|_| bad("请求不是 JSON 对象"))?;
    match input["v"].as_u64() {
        Some(VERSION) => {}
        None => return Err(bad("请求缺少版本号 v")),
        _ => return Err(mismatch()),
    }
    let command = input["command"]
        .as_str()
        .ok_or_else(|| bad("请求缺少 command"))?;
    match &input["args"] {
        Value::Null => Query::new(command, &Map::new()),
        Value::Object(args) => Query::new(command, args),
        _ => Err(bad("args 不是对象")),
    }
}
pub(super) fn mismatch() -> Failure {
    Failure::new(
        "version_mismatch",
        "rabbod 已更新，运行中的守护程序还是旧版",
        "重启 rabbod 后再试；重启会断开现有连接，先征得用户同意",
    )
}

async fn reply(
    gateway: &Gateway,
    state: &Arc<State>,
    p: &Policy,
    body: &[u8],
) -> Result<Value, Failure> {
    let query = request(body)?;
    let subs: HashMap<String, String> = {
        let cfg = gateway.cfg.read().unwrap();
        let list = cfg.source_list().into_iter();
        list.map(|s| (s.id.clone(), if s.name.is_empty() { s.id } else { s.name }))
            .collect()
    };
    let names = Names::new(p, &subs);
    Ok(match query {
        Query::Status => status(gateway, state, p, &names).await,
        Query::Nodes => nodes(p, &names, &subs, crate::control::now()),
        Query::Groups => groups(p, &names),
        Query::Rules => rules(gateway, p, &names),
        Query::Subs => subscriptions(gateway, state, p),
        Query::Devices => devices(gateway, p, &names),
        Query::Connections {
            device,
            host,
            limit,
        } => {
            let devices = Devices::new(gateway, p);
            let device = device.map(|d| devices.find(&d)).transpose()?;
            let rows = state.book.list(false);
            let rows = rows.as_array().map_or(&[][..], Vec::as_slice);
            connections(rows, p, &names, &devices, device, host, limit)
        }
        Query::Test(name) => {
            let _permit = permit(gateway)?;
            test(state, p, &names, &name).await?
        }
        Query::Why {
            host,
            port,
            device,
            udp,
        } => {
            let _permit = permit(gateway)?;
            let devices = Devices::new(gateway, p);
            let source = device.map(|d| devices.find(&d)).transpose()?;
            why(state, p, &names, &devices, (&host, port, udp), source).await?
        }
    })
}

fn permit(gateway: &Gateway) -> Result<tokio::sync::SemaphorePermit<'_>, Failure> {
    gateway
        .probes
        .try_acquire()
        .map_err(|_| Failure::new("busy", "同时进行的测速和诊断太多", "等前面的命令结束后再试"))
}

async fn status(gateway: &Gateway, state: &State, p: &Policy, names: &Names) -> Value {
    let on = tokio::task::spawn_blocking(monitor::intercepts)
        .await
        .unwrap_or(false);
    let mut problems = Vec::new();
    let mut problem = |kind: &str, text: String, detail: Option<String>| {
        problems.push(json!({"kind":kind,"text":clean(&text),"detail":detail.map(|d| clean(&d))}))
    };
    let (mode, fake) = {
        let cfg = gateway.cfg.read().unwrap();
        if !on && !cfg.shadow {
            problem("notIntercepting", "没有接管局域网流量".into(), None);
        }
        if !cfg.pending.is_empty() {
            let keys = cfg.pending.join(", ");
            problem("restartRequired", "有改动重启后才生效".into(), Some(keys));
        }
        (cfg.mode.clone(), cfg.dns.mode == "fake-ip")
    };
    let online = *state.network.borrow();
    if !online {
        problem("network", "没有网络".into(), None);
    }
    if let Some(text) = gateway.monitor.conflicts.read().unwrap()["summary"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        problem("conflict", text.into(), None);
    }
    for name in &p.missing_targets {
        problem("missingTarget", format!("{name} 已失效"), None);
    }
    if let Some(driver) = state.sources.get() {
        let status = driver.manager().status(Instant::now());
        for sub in status["subscriptions"].as_array().into_iter().flatten() {
            if let Some(text) = failure(&sub["error"]) {
                let name = sub["name"].as_str().unwrap_or_default();
                problem(
                    "subscription",
                    format!("订阅 {name} 无法更新"),
                    Some(text.into()),
                );
            }
        }
    }
    let exit = if mode == "direct" {
        json!({"group":null,"node":"DIRECT"})
    } else {
        let group = p.groups.get(crate::defaults::SELECT);
        json!({"group":crate::defaults::SELECT,"node":group.and_then(|g| leaf(g.exit())).map(|n| names.label(n))})
    };
    let today = state.traffic_days().map(|days| {
        let today = &days["today"];
        json!({"day":today["date"],"proxyBytes":today["proxy"],"directBytes":today["direct"]})
    });
    json!({"on":on,"core":"running","coreError":null,"mode":mode,
        "network":if online{"online"}else{"offline"},"enhancedMode":fake,"exit":exit,
        "problems":list(problems),"today":today})
}

/// Where traffic leaves now; `None` for an exit that is not a node's name.
fn leaf(exit: &Exit) -> Option<&str> {
    match exit.selected() {
        Exit::Proxy(n) => Some(&n.name),
        Exit::Direct => Some("DIRECT"),
        Exit::Reject => Some("REJECT"),
        _ => None,
    }
}

fn nodes(p: &Policy, names: &Names, subs: &HashMap<String, String>, now: u64) -> Value {
    let mut sorted: Vec<&Arc<Node>> = p.nodes.values().collect();
    let order: HashMap<&str, usize> = p
        .order
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    sorted.sort_by_key(|n| {
        (
            order.get(n.name.as_str()).copied().unwrap_or(usize::MAX),
            &n.name,
        )
    });
    let items = sorted.into_iter().map(|n| {
        // A zero delay is a probe that failed (`Node::record_probe`).
        let sample = n.last_probe.lock().unwrap().sample;
        let (word, ms) = match sample {
            None => ("unknown", None),
            Some((_, 0, _)) => ("failed", None),
            Some((_, ms, _)) => ("ok", Some(ms)),
        };
        json!({"name":names.label(&n.name),"type":protocol(&n.kind),
            "source":split(&n.name, subs).map_or("manual".into(), |s| clean(&s.1)),
            "delay":word,"delayMs":ms,"measuredAt":sample.map(|s| iso(s.0)),
            "outdated":sample.map(|s| now.saturating_sub(s.0) > FRESH_MS),"udp":n.supports_udp()})
    });
    live(items.collect())
}
fn live(items: Vec<Value>) -> Value {
    let mut out = list(items);
    out["live"] = json!(true);
    out
}

fn groups(p: &Policy, names: &Names) -> Value {
    let mut sorted: Vec<_> = p.groups.iter().collect();
    sorted.sort_by_key(|(name, _)| {
        let place = p.order.iter().position(|n| n == *name);
        (place.unwrap_or(usize::MAX), *name)
    });
    let items = sorted.into_iter().map(|(name, g)| {
        let v = g.status();
        let members = v["members"].as_array().into_iter().flatten();
        let members = members
            .filter_map(|m| m["name"].as_str())
            .map(|m| names.label(m));
        let empty = p.empty_groups.contains(name);
        json!({"name":names.label(name),"type":v["type"],
            "now":v["selected"].as_str().filter(|_| !empty).map(|n| names.label(n)),
            "members":if empty{Vec::new()}else{members.collect::<Vec<_>>()}})
    });
    live(items.collect())
}

fn rules(gateway: &Gateway, p: &Policy, names: &Names) -> Value {
    let cfg = gateway.cfg.read().unwrap();
    let strict = &cfg.strict_destinations;
    let target = Some(strict.target.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(crate::defaults::SELECT);
    let text = |list: &[String]| list.iter().map(|s| clean(s)).collect::<Vec<_>>();
    let providers = p.providers.read().unwrap();
    // The owner's own RULE-SET lines first, as they match first.
    let defaults = crate::defaults::GATEWAY.rules;
    let lines = cfg.custom.iter().map(String::as_str);
    let mut targets = BTreeMap::new();
    for line in lines.chain(defaults.lines()) {
        let mut fields = line.split(',').map(str::trim);
        if fields.next() == Some("RULE-SET") {
            if let (Some(set), Some(to)) = (fields.next(), fields.next()) {
                targets.entry(set).or_insert(to);
            }
        }
    }
    let sets = cfg.set_names.iter().map(String::as_str).map(|name| {
        let row = &providers[name];
        let time = row["updatedAt"]
            .as_str()
            .filter(|t| !t.starts_with("0001-"));
        let time = time.and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok());
        json!({"name":clean(name),"target":targets.get(name).map(|t| names.label(t)),
            "count":row["ruleCount"].as_u64(),
            "updatedAt":time.map(|t| iso(t.timestamp_millis() as u64)),"error":null})
    });
    json!({"mode":cfg.mode,
        "strict":{"target":names.label(target),"domains":text(&strict.domains),"cidrs":text(&strict.cidrs)},
        "custom":list(cfg.custom.iter().map(|r| json!(clean(r))).collect()),
        "ruleSets":list(sets.collect())})
}

/// The reason in the words the apps use.
fn failure(error: &Value) -> Option<&'static str> {
    match error.as_str()? {
        "download" => Some("下载失败"),
        "parse" => Some("解析失败"),
        _ => Some("更新失败"),
    }
}

fn subscriptions(gateway: &Gateway, state: &State, p: &Policy) -> Value {
    let sources = gateway.cfg.read().unwrap().source_list();
    let status = state
        .sources
        .get()
        .map(|d| d.manager().status(Instant::now()))
        .unwrap_or_default();
    let rows = status["subscriptions"].as_array();
    let items = sources.iter().map(|s| {
        let row = rows
            .and_then(|rows| rows.iter().find(|r| r["id"] == s.id.as_str()))
            .cloned()
            .unwrap_or_default();
        let suffix = format!(" · {}", s.id);
        let url = s.url.parse::<http::Uri>().ok();
        // Servers write 0 for "no quota" and "does not expire".
        let some = |key: &str| row["usage"][key].as_u64().filter(|n| *n > 0);
        json!({"name":clean(if s.name.is_empty(){&s.id}else{&s.name}),
            "host":url.as_ref().and_then(|u| u.host()).map(clean),
            "nodes":p.nodes.keys().filter(|n| n.ends_with(&suffix)).count(),
            "usedBytes":row["usage"]["used"].as_u64(),"totalBytes":some("total"),
            "expiresAt":some("expire").map(|s| iso(s.saturating_mul(1000))),
            "updatedAt":row["updatedAt"].as_u64().map(iso),"error":failure(&row["error"])})
    });
    list(items.collect())
}

fn devices(gateway: &Gateway, p: &Policy, names: &Names) -> Value {
    let known = Devices::new(gateway, p);
    let cfg = gateway.cfg.read().unwrap();
    let row = |name: Option<String>, address: String, entry: Option<&Entry>| {
        let policy = entry.map_or("", |e| e.policy.trim());
        let (word, target) = match policy {
            _ if entry.is_some_and(|e| e.direct) => ("direct", None),
            "" => ("follow", None),
            "DIRECT" => ("direct", None),
            "REJECT" => ("block", None),
            target => ("proxy", Some(names.label(target))),
        };
        json!({"name":name,"address":address,"policy":word,"target":target,
            "strict":entry.is_some_and(|e| e.strict)})
    };
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for e in &cfg.devices {
        let address = clean(e.cidr.trim());
        let single = address.split('/').next().unwrap_or_default().to_owned();
        if !address.contains('/') || address.ends_with("/32") || address.ends_with("/128") {
            seen.insert(single);
        }
        let name = Some(clean(e.name.trim())).filter(|n| !n.is_empty());
        items.push(row(name, address, Some(e)));
    }
    for (ip, name) in &known.names {
        if seen.contains(ip) {
            continue;
        }
        // The first entry whose range has the address, as the rules match.
        let place = ip.parse().ok().and_then(|ip: IpAddr| {
            let table = Table::of(p)?;
            table.devices.iter().position(|d| d.cidr.contains(&ip))
        });
        let entry = place.and_then(|i| cfg.devices.get(i));
        items.push(row(Some(name.clone()), ip.clone(), entry));
    }
    list(items)
}

/// Newest first, as the book lists them.
fn connections(
    rows: &[Value],
    p: &Policy,
    names: &Names,
    devices: &Devices,
    device: Option<IpAddr>,
    host: Option<String>,
    limit: usize,
) -> Value {
    let host = host.map(|h| h.to_lowercase());
    let source = |row: &Value| {
        let ip = row["sourceIP"].as_str()?.parse::<IpAddr>().ok()?;
        Some(ip.to_canonical())
    };
    let name = |row: &Value| known(&row["host"]).or_else(|| known(&row["destinationIP"]));
    let found: Vec<&Value> = rows
        .iter()
        .filter(|r| device.is_none() || source(r) == device)
        .filter(|r| {
            host.as_ref()
                .is_none_or(|h| name(r).is_some_and(|n| n.to_lowercase().contains(h)))
        })
        .collect();
    let items: Vec<_> = found
        .iter()
        .take(limit)
        .map(|r| {
            let rule = [known(&r["rule"]), known(&r["payload"])];
            let rule = rule.into_iter().flatten().collect::<Vec<_>>().join(",");
            let hops = r["chain"].as_array().into_iter().flatten();
            let hops = hops.filter_map(Value::as_str).filter(|s| !s.is_empty());
            let ip = source(r);
            json!({"id":r["id"].as_u64().map(|n| n.to_string()),
                "device":ip.map(|ip| devices.name(p, ip).unwrap_or_else(|| ip.to_string())),
                "address":ip,"host":name(r),"port":r["destinationPort"],"network":r["network"],
                "rule":Some(rule).filter(|s| !s.is_empty()),
                "chain":chain(p, names, r["routeTarget"].as_str(), hops),
                "up":r["up"],"down":r["down"],"start":r["start"].as_u64().map(iso)})
        })
        .collect();
    json!({"items":items,"total":found.len()})
}

/// Outermost group first, without the fallback groups a policy makes for
/// itself (`X · 可回退`).
fn chain<'a>(
    p: &Policy,
    names: &Names,
    target: Option<&'a str>,
    hops: impl Iterator<Item = &'a str>,
) -> Vec<String> {
    let mut out: Vec<String> = target
        .filter(|t| p.groups.contains_key(*t))
        .into_iter()
        .chain(hops)
        .filter(|n| !n.ends_with(" · 可回退"))
        .map(|n| names.label(n))
        .collect();
    out.dedup();
    out
}

async fn test(state: &State, p: &Policy, names: &Names, query: &str) -> Result<Value, Failure> {
    let (name, is_group) = names.find(query)?;
    let exit = p.groups.get(name).filter(|_| is_group).map(|g| g.exit());
    let node = match exit {
        None => p.nodes.get(name),
        Some(exit) => match exit.selected() {
            Exit::Proxy(n) => Some(n),
            _ => None,
        },
    };
    // Named before the measurement: the group may move on while it runs.
    let now = match node {
        Some(n) => Some(n.name.as_str()),
        None => exit.and_then(leaf),
    };
    // A group on DIRECT, or without a member, has no node to measure.
    let (word, ms) = match node {
        None => ("unknown", None),
        Some(node) => {
            let target =
                Target::parse("https://www.gstatic.com/generate_204").expect("a valid address");
            let path = state.probe_path.load(std::sync::atomic::Ordering::Acquire);
            let wait = Duration::from_secs(5);
            let done = tokio::time::timeout(wait, target.check(node, Some(&p.dns))).await;
            let ms = match &done {
                Ok(Ok(ms)) => Some(*ms),
                _ => None,
            };
            node.record_probe(ms, path);
            match done {
                Err(_) => ("timeout", None),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => ("timeout", None),
                Ok(Err(_)) => ("failed", None),
                Ok(Ok(_)) => ("ok", ms),
            }
        }
    };
    let mut out = json!({"name":names.label(name),"delay":word,"delayMs":ms});
    if is_group {
        out["node"] = json!(now.map(|n| names.label(n)));
    }
    Ok(out)
}

async fn why(
    state: &Arc<State>,
    p: &Policy,
    names: &Names,
    devices: &Devices,
    (host, port, udp): (&str, u16, bool),
    source: Option<IpAddr>,
) -> Result<Value, Failure> {
    let no_answer = || Failure::new("no_response", "内核没有给出结果", "稍后再试一次");
    let flow = Flow {
        host,
        port,
        // Without a device: the router itself, which no device policy covers.
        source: Some(SocketAddr::new(source.unwrap_or([127, 0, 0, 1].into()), 0)),
        in_port: None,
        process: "",
        path: "",
        user: "",
        strict: false,
        udp,
        kind: "TUNNEL",
        in_name: if udp { "tproxy" } else { "redirect" },
    };
    let (mut route, rule) =
        tokio::time::timeout(Duration::from_secs(5), crate::rest::preview(p, flow))
            .await
            .map_err(|_| no_answer())?
            .map_err(|_| no_answer())?;
    super::block_quic(&flow, &mut route);
    if !udp {
        let budget = Duration::from_secs(15);
        route = crate::management::diagnose::steps(state, p, flow, false, budget, route)
            .await
            .ok_or_else(no_answer)?;
    }
    let steps = route["steps"].as_array();
    let verdict = verdict(route["outcome"].as_str(), steps.filter(|_| !udp));
    let steps = steps.into_iter().flatten().map(|s| {
        json!({"step":s["step"],"outcome":s["outcome"],"ms":s["ms"].as_u64(),"detail":known(&s["detail"])})
    });
    let group = rule
        .rsplit(',')
        .map(str::trim)
        .find(|s| !s.eq_ignore_ascii_case("no-resolve"));
    let hops = route["candidateChain"].as_array().into_iter().flatten();
    let hops = hops.filter_map(Value::as_str);
    Ok(
        json!({"host":clean(host),"port":port,"network":if udp{"udp"}else{"tcp"},
        "device":source.map(|ip| devices.name(p, ip).unwrap_or_else(|| ip.to_string())),
        "route":{"handling":"core","reason":null,"rule":known(&route["rule"]),"payload":known(&route["payload"]),
            "chain":chain(p, names, group, hops),"outcome":known(&route["outcome"])},
        "steps":steps.collect::<Vec<_>>(),"verdict":verdict}),
    )
}

/// What a diagnosis means, in one word. `steps` is `None` when only the
/// route was asked for. A step or an outcome this does not know is
/// `unknown`, never a guess.
fn verdict(outcome: Option<&str>, steps: Option<&Vec<Value>>) -> &'static str {
    match outcome {
        Some("strict-direct") => return "blocked_by_strict",
        Some("reject") => return "blocked_by_rule",
        _ => {}
    }
    let Some(steps) = steps else {
        return "preview_only";
    };
    let mut answered = false;
    for s in steps {
        let word = |key: &str| s[key].as_str().unwrap_or_default();
        match (word("step"), word("outcome")) {
            ("policy" | "node", "ok") | ("dns", "ok" | "by-node") => {}
            ("target", "ok") => answered = true,
            ("policy", "blocked") => return "blocked_by_rule",
            ("dns", "failed" | "timeout") => return "dns_failed",
            ("node", "timeout" | "unreachable" | "handshake" | "failed") => return "node_failed",
            ("target", "refused" | "timeout" | "tls" | "http5xx" | "failed") => {
                return "target_failed"
            }
            _ => return "unknown",
        }
    }
    if answered {
        "reachable"
    } else {
        "unknown"
    }
}

#[cfg(test)]
#[path = "agent_tests.rs"]
mod tests;
