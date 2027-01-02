use crate::keywords::Keywords;
use crate::rules::{Condition, Definition, Set, Sets};
use serde::Deserialize;
use std::{collections::HashMap, net::IpAddr, sync::Arc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Config {
    version: u8,
    #[serde(default)]
    dns: crate::dns::Config,
    #[serde(default)]
    mixed_port: u16,
    #[cfg(feature = "modules")]
    #[serde(default)]
    http_modules: Vec<crate::http_modules::Module>,
    #[serde(default)]
    nodes: Vec<Node>,
    #[serde(default)]
    chains: Vec<crate::chain::Definition>,
    #[serde(default)]
    groups: Vec<crate::group::Definition>,
    #[serde(default)]
    rule_sets: HashMap<String, Definition>,
    #[serde(default)]
    rule_sources: HashMap<String, (String, String)>,
    rules: String,
    #[serde(default)]
    strict_destinations: crate::dns::StrictConfig,
    #[serde(default)]
    strict: bool,
    /// Host overrides of the target's `Budget`, read at start only.
    #[serde(default)]
    platform: Option<crate::platform::Override>,
    /// The host's time zone for today's traffic (PL2-M2, traffic/zone.rs).
    #[serde(default)]
    time_zone: Option<serde_json::Value>,
}

// Copied together only when the private configuration identity matches on reload.
// The controller gets a transient serial, never a digest of credentials.
#[derive(Clone, Copy)]
pub(crate) struct ProbeHistory {
    pub id: u64,
    pub sample: Option<(u64, u64, u64)>, // completion time, delay, path at start
}

impl Default for ProbeHistory {
    fn default() -> Self {
        use std::sync::{
            atomic::{AtomicU64, Ordering},
            LazyLock,
        };
        static NEXT: LazyLock<AtomicU64> =
            LazyLock::new(|| AtomicU64::new(crate::control::now() * 1000));
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            sample: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Protocol,
    #[serde(default)]
    pub udp: Option<bool>,
    #[serde(default, rename = "dialer-proxy", alias = "dialerProxy")]
    pub dialer: Option<String>,
    #[serde(skip)]
    pub entry: std::sync::OnceLock<Exit>,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub cipher: String,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(skip)]
    pub proxy_tls: Option<crate::secure::ProxyTls>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "ws-opts", alias = "wsOpts")]
    pub ws: Option<crate::websocket::Options>,
    #[serde(default, rename = "xhttp-opts", alias = "xhttpOpts")]
    pub xhttp: Option<crate::secure::xhttp::Options>,
    #[serde(default, rename = "grpc-opts", alias = "grpcOpts")]
    pub grpc: Option<crate::grpc::Options>,
    #[serde(default, rename = "serverName")]
    pub server_name: String,
    #[serde(default, rename = "caDer")]
    pub ca_der: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default, rename = "packet-encoding", alias = "packetEncoding")]
    pub encoding: Option<String>,
    #[serde(default, rename = "reality-opts", alias = "realityOpts")]
    pub reality: Option<crate::reality::Options>,
    #[serde(default, rename = "alterId", alias = "alter-id")]
    pub alter_id: Option<u32>,
    #[serde(default, rename = "global-padding", alias = "globalPadding")]
    pub global_padding: bool,
    #[serde(default, rename = "udp-relay-mode", alias = "udpRelayMode")]
    pub udp_relay_mode: Option<String>,
    #[serde(
        default,
        rename = "congestion-controller",
        alias = "congestionController"
    )]
    pub congestion: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default, rename = "hop-interval", alias = "hopInterval")]
    pub hop_interval: Option<u64>,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default, rename = "obfs-password", alias = "obfsPassword")]
    pub obfs_password: Option<String>,
    #[serde(skip)]
    pub quic: Option<crate::quic::Client>,
    #[serde(skip)]
    pub failures: std::sync::atomic::AtomicU8,
    // Private identity for carrying measurements over an apply. Never log or
    // expose a digest of the node credentials in controller responses.
    #[serde(skip)]
    pub config_id: [u8; 32],
    #[serde(skip)]
    pub(crate) last_probe: std::sync::Mutex<ProbeHistory>,
    #[serde(skip)]
    pub secure: Option<crate::secure::Settings>,
    #[serde(skip)]
    pub keys: Option<Arc<crate::ss::Keys>>,
    #[serde(skip)]
    pub modern: Option<Arc<crate::ss22::Keys>>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[serde(alias = "hy2")]
    Hysteria2,
    Tuic,
    Anytls,
    Trojan,
    Vless,
    Vmess,
    Ss,
    Socks5,
    Http,
}

#[derive(Clone)]
pub enum Exit {
    #[cfg(unix)]
    Tailnet(crate::tailnet::Bridge),
    Lookup,
    Dns,
    StrictDenied,
    Reject,
    Direct,
    Proxy(Arc<Node>),
    Group(Arc<crate::group::Group>),
}

impl Exit {
    pub fn selected(&self) -> &Self {
        let mut value = self;
        while let Self::Group(g) = value {
            value = g.exit()
        }
        value
    }
    pub(crate) fn choice(&self, udp: bool) -> (&Self, Option<Arc<crate::group::Group>>) {
        let mut value = self;
        let mut automatic = None;
        while let Self::Group(group) = value {
            if group.automatic() {
                automatic = Some(group.clone());
            }
            value = if udp {
                group.udp_member()
            } else {
                group.exit()
            };
        }
        (value, automatic)
    }
}

pub(crate) type Route = (Exit, String, Option<Arc<crate::group::Group>>);

#[derive(Clone, Copy)]
pub struct Flow<'a> {
    pub host: &'a str,
    pub port: u16,
    pub process: &'a str,
    pub path: &'a str,
    pub user: &'a str,
    pub strict: bool,
    pub udp: bool,
    pub source: Option<std::net::SocketAddr>,
    pub in_port: Option<u16>,
    pub kind: &'static str,
    pub in_name: &'static str,
}

impl Flow<'_> {
    pub(crate) fn router(&self) -> bool {
        matches!(
            self.in_name,
            "redirect" | "tproxy" | "router-dns" | "router-socks"
        )
    }
    pub(crate) fn transparent(&self) -> bool {
        self.router() || matches!(self.in_name, "native" | "tun")
    }
}

fn outbound_mode(text: &str) -> Option<&'static str> {
    let mut lines = text.lines().map(str::trim);
    if lines.find(|s| *s == crate::builtin::MODE_HEADER || s.starts_with("MATCH,"))?
        != crate::builtin::MODE_HEADER
    {
        return None;
    }
    let mut result = None;
    for s in lines {
        if s == crate::builtin::MODE_FOOTER {
            return result;
        }
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if result.is_some() {
            return None;
        }
        result = Some(match s {
            crate::defaults::MATCH_DIRECT => "direct",
            crate::defaults::MATCH_GLOBAL => "global",
            _ => return None,
        });
    }
    None
}
pub struct Policy {
    /// A gateway's device identities and direct decisions (RR2), set by the
    /// gateway on each policy it compiles.
    pub(crate) inbound: Option<Box<dyn crate::gateway::Inbound>>,
    pub mode: Option<&'static str>,
    #[cfg(feature = "modules")]
    pub http_modules: Option<Arc<crate::http_modules::Engine>>,
    pub country: Option<Arc<Set>>,
    #[cfg(unix)]
    pub tailnet: Option<crate::tailnet::Bridge>,
    pub skipped_nodes: usize,
    pub subscriptions: crate::import::renames::Sources,
    pub empty_groups: std::collections::BTreeSet<String>,
    fallback_lines: std::collections::HashSet<usize>,
    reject_lines: std::collections::HashSet<usize>,
    pub missing_targets: std::collections::BTreeSet<String>,
    pub providers: std::sync::RwLock<serde_json::Value>,
    pub sources: HashMap<String, Arc<crate::rules::Remote>>,
    pub order: Vec<String>,
    pub chains: Vec<serde_json::Value>,
    pub nodes: HashMap<String, Arc<Node>>,
    pub groups: HashMap<String, Arc<crate::group::Group>>,
    pub dns: Arc<crate::dns::Resolver>,
    pub port: u16,
    rules: Vec<(usize, Condition, Exit)>,
    rule_text: String,
    keywords: Option<(Keywords, Vec<(usize, Exit)>)>,
    strict: bool,
    // The rules start with this many lines of the built-in local-network
    // block (`builtin.rs`), or none.
    lan_lines: usize,
    /// The instance's target defaults and host overrides (PL1). Fixed at
    /// start: an update keeps the previous policy's.
    pub platform: crate::platform::Platform,
    /// The host's zone for today's traffic, if its configuration gave one.
    pub time_zone: Option<crate::traffic::Zone>,
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.contains([',', '\r', '\n'])
}

impl Policy {
    /// A gateway flow as its device (RR2 `Inbound::identity`). A gateway
    /// flow must carry its source; other flows pass unchanged.
    pub(crate) fn identify<'a>(&'a self, f: Flow<'a>) -> std::io::Result<Flow<'a>> {
        if !f.router() {
            return Ok(f);
        }
        let source = f.source.ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(match &self.inbound {
            Some(inbound) => inbound.identity(f, source),
            None => f,
        })
    }

    /// Why a non-strict gateway flow goes direct before the rules (RR2
    /// `Inbound::direct`).
    pub(crate) fn gateway_direct(
        &self,
        f: &Flow<'_>,
        address: Option<IpAddr>,
    ) -> Option<&'static str> {
        if !f.router() || f.strict {
            return None;
        }
        self.inbound.as_ref()?.direct(self, f, address)
    }

    pub fn compile(json: &str) -> Result<Self, String> {
        Self::compile_update(json, None)
    }
    /// Compiles a first policy with another target's defaults (conformance
    /// tests); the document's own `"platform"` overrides still apply.
    pub fn compile_for(json: &str, platform: crate::platform::Platform) -> Result<Self, String> {
        Self::compile_on(json, None, None, platform)
    }
    pub fn compile_update(json: &str, previous: Option<&Policy>) -> Result<Self, String> {
        Self::compile_on(json, previous, None, crate::platform::Platform::current())
    }
    /// A host's first policy, on the store the core keeps its state in
    /// (PL2-M1): a node the configuration points at that was renamed while
    /// the core was off, or by an update the host has not saved, moves to
    /// its successor before groups and chains are built, as on a live update.
    pub(crate) fn compile_cold(
        json: &str,
        store: &crate::store::Store,
        base: crate::platform::Platform,
    ) -> Result<Self, String> {
        let remembered = crate::selections::remembered(store);
        Self::compile_on(json, None, Some(&remembered), base)
    }
    fn compile_on(
        json: &str,
        previous: Option<&Policy>,
        remembered: Option<&HashMap<String, crate::import::renames::Endpoint>>,
        base: crate::platform::Platform,
    ) -> Result<Self, String> {
        if json.len() > 8 << 20 {
            return Err("configuration too large".into());
        }
        let (config, report) =
            crate::import::config(json, previous.map(|p| &p.subscriptions), remembered)?;
        let identities: HashMap<_, _> = config["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|node| {
                let name = node["name"].as_str()?.to_owned();
                Some((name, blake3::hash(&serde_json::to_vec(node).ok()?)))
            })
            .collect();
        let mut c: Config = serde_json::from_value(config)
            .map_err(|_| "invalid or unsupported configuration fields")?;
        if c.version != 1 || (1..1024).contains(&c.mixed_port) {
            return Err("invalid version or mixedPort".into());
        }
        // A reload validates the overrides but keeps the running platform.
        let platform = base.with_overrides(&c.platform.take().unwrap_or_default())?;
        let platform = previous.map_or(platform, |p| p.platform);
        let time_zone = match &c.time_zone {
            None => None,
            Some(v) => crate::traffic::Zone::from_host(v, (crate::control::now() / 1000) as i64)?,
        };
        let mut exits = HashMap::from([
            ("DIRECT".to_owned(), Exit::Direct),
            ("REJECT".to_owned(), Exit::Reject),
            ("REJECT-DROP".to_owned(), Exit::Reject),
        ]);
        let order = c.nodes.iter().map(|n| n.name.clone()).collect();
        let chains = crate::chain::prepare(&c.nodes, c.chains)?;
        for mut n in c.nodes {
            if (n.xhttp.is_some() && n.network.as_deref() != Some("xhttp"))
                || (n.network.as_deref() == Some("xhttp") && !matches!(n.kind, Protocol::Vless))
            {
                return Err("XHTTP requires VLESS".into());
            }
            let mut identity = blake3::Hasher::new();
            let mut own = |name: &str| {
                let json = identities.get(name)?;
                identity.update(json.as_bytes());
                identity.update(&[u8::from(report.local_tls_exceptions.contains(name))]);
                Some(())
            };
            own(&n.name).ok_or("missing node identity")?;
            // A landing is measured through its entry: an entry node moved to
            // another server under the same name is another path. An entry
            // group has no configuration here; `same_path` compares its choice.
            let via = chains.get(&n.name);
            via.and_then(|via| own(via));
            if let Some(via) = via {
                identity.update(via.as_bytes());
            }
            n.config_id = identity.finalize().into();
            if n.fingerprint.is_some()
                && (matches!(n.kind, Protocol::Ss)
                    || (matches!(n.kind, Protocol::Http | Protocol::Socks5) && n.tls != Some(true))
                    || n.tls == Some(false)
                    || n.reality.is_some()
                    || !n.ca_der.is_empty())
            {
                return Err("certificate pin requires TLS without a custom CA or REALITY".into());
            }
            if !matches!(n.kind, Protocol::Hysteria2)
                && (n.ports.is_some()
                    || n.hop_interval.is_some()
                    || n.obfs.is_some()
                    || n.obfs_password.is_some())
            {
                return Err("unexpected Hysteria2 parameters".into());
            }
            if !n.flow.is_empty()
                && (!matches!(n.kind, Protocol::Vless)
                    || n.flow != crate::vision::FLOW
                    || n.tls == Some(false)
                    || !matches!(n.network.as_deref(), None | Some("tcp" | "raw")))
            {
                return Err("unsupported VLESS flow or transport".into());
            }
            if n.encoding.as_deref().is_some_and(|v| {
                !matches!(n.kind, Protocol::Vless | Protocol::Vmess)
                    || !(v == "xudp" || v == "none" && n.flow.is_empty())
            }) {
                return Err("invalid packet encoding".into());
            }
            if n.reality.is_some() && !matches!(n.kind, Protocol::Vless) {
                return Err("REALITY requires VLESS".into());
            }
            if n.global_padding && !matches!(n.kind, Protocol::Vmess) {
                return Err("global padding requires VMess".into());
            }
            if n.alter_id
                .is_some_and(|a| a != 0 || !matches!(n.kind, Protocol::Vmess))
            {
                return Err("VMess requires alterId 0".into());
            }
            match n.kind {
                Protocol::Tuic | Protocol::Hysteria2 => {
                    n.quic = Some(crate::quic::Client::compile(
                        &n,
                        report.local_tls_exceptions.contains(&n.name),
                    )?);
                    n.obfs_password = None;
                    n.password = String::new();
                    n.uuid = String::new();
                    n.ca_der = String::new();
                }
                _ if n.udp_relay_mode.is_some() || n.congestion.is_some() => {
                    return Err("invalid QUIC options".into())
                }
                Protocol::Trojan | Protocol::Vless | Protocol::Vmess | Protocol::Anytls => {
                    n.secure = Some(crate::secure::Settings::compile(
                        &n,
                        report.local_tls_exceptions.contains(&n.name),
                    )?);
                    n.password = String::new();
                    n.uuid = String::new();
                    n.ca_der = String::new();
                }
                Protocol::Http | Protocol::Socks5 if n.tls == Some(true) => {
                    if !n.uuid.is_empty()
                        || n.grpc.is_some()
                        || n.network.is_some()
                        || n.ws.is_some()
                        || !n.cipher.is_empty()
                    {
                        return Err("unexpected proxy transport options".into());
                    }
                    n.proxy_tls = Some(crate::secure::ProxyTls::compile(&n)?);
                    n.ca_der.clear();
                    // No encrypted SOCKS UDP relay support. Never send application
                    // datagrams in plaintext for a TLS-configured upstream.
                    n.udp = Some(false);
                }
                _ if !n.uuid.is_empty()
                    || !n.ca_der.is_empty()
                    || !n.server_name.is_empty()
                    || !n.alpn.is_empty()
                    || n.grpc.is_some()
                    || n.network.is_some()
                    || n.ws.is_some()
                    || (n.tls.is_some()
                        && !matches!(n.kind, Protocol::Socks5 | Protocol::Http)) =>
                {
                    return Err("unexpected TLS or UUID configuration".into())
                }
                Protocol::Ss => {
                    n.cipher.make_ascii_lowercase();
                    if n.password.is_empty() || !n.username.is_empty() {
                        return Err("invalid ss node".into());
                    }
                    if n.cipher.starts_with("2022-") {
                        n.modern = Some(Arc::new(crate::ss22::Keys::new(&n.cipher, &n.password)?));
                    } else {
                        n.keys = Some(Arc::new(crate::ss::Keys::new(&n.cipher, &n.password)?));
                    }
                    n.password = String::new();
                }
                _ if !n.cipher.is_empty() => return Err("unexpected cipher".into()),
                _ => {}
            }
            if !valid_name(&n.name)
                || crate::wire::validate(&n.server, n.port).is_err()
                || (n.port == c.mixed_port
                    && (n.server == "127.0.0.1" || n.server.eq_ignore_ascii_case("localhost")))
                || n.username.is_empty() != n.password.is_empty()
                || n.username.len() > 255
                || n.password.len() > 255
                || (matches!(n.kind, Protocol::Http) && n.username.contains(':'))
                || exits
                    .insert(n.name.clone(), Exit::Proxy(Arc::new(n)))
                    .is_some()
            {
                return Err("invalid or duplicate node".into());
            }
        }
        let nodes: HashMap<_, _> = exits
            .iter()
            .filter_map(|(name, exit)| match exit {
                Exit::Proxy(n) => Some((name.clone(), n.clone())),
                _ => None,
            })
            .collect();
        // Require every member to exist. Topological resolution also rejects cycles.
        let mut named = HashMap::new();
        let mut groups = c.groups;
        if groups.len() > 256 {
            return Err("too many groups".into());
        }
        for g in &mut groups {
            if g.exclude_landings(&chains) {
                if !valid_name(&g.name) || exits.insert(g.name.clone(), Exit::Reject).is_some() {
                    return Err("invalid empty group".into());
                }
                g.members.clear();
            }
        }
        groups.retain(|g| {
            !g.members.is_empty()
                || !matches!(exits.get(&g.name), Some(Exit::Reject))
                || g.name == "REJECT"
        });
        while !groups.is_empty() {
            let Some(i) = groups
                .iter()
                .position(|g| g.members.iter().all(|m| exits.contains_key(m)))
            else {
                return Err("unknown group member or cycle".into());
            };
            let g = groups.swap_remove(i);
            if !valid_name(&g.name) || exits.contains_key(&g.name) {
                return Err("invalid or duplicate group name".into());
            }
            let group = Arc::new(crate::group::Group::compile(g, &exits, &platform.budget)?);
            named.insert(group.name.clone(), group.clone());
            exits.insert(group.name.clone(), Exit::Group(group));
        }
        let chains = crate::chain::bind(chains, &nodes, &exits, report.app)?;
        let mut providers = serde_json::json!({});
        let mut sets = Sets::new();
        let mut sources = HashMap::new();
        let mut links = c.rule_sources;
        for (name, definition) in c.rule_sets {
            if !valid_name(&name) {
                return Err("invalid rule set name".into());
            }
            providers[&name] = definition.report(&name);
            let location = definition
                .snapshot
                .as_ref()
                .map(|v| (v.clone(), "text".to_string()))
                .or_else(|| links.remove(&name));
            let behavior = definition.behavior.clone();
            let bundled = definition.snapshot.is_some();
            let interval = definition.interval;
            let mut set = Set::compile(definition).ok_or("invalid rule set")?;
            let apple = behavior == "domain"
                && location
                    .as_ref()
                    .is_some_and(|(url, _)| url == crate::dns::APPLE_URL);
            if let Some((url, format)) = location {
                if !crate::sources::valid_rule_url(&url) {
                    return Err("expected HTTPS rule set".into());
                }
                let remote = Arc::new(crate::rules::Remote::new(
                    url, behavior, format, set, interval, bundled,
                ));
                sources.insert(name.clone(), remote.clone());
                providers[&name]["vehicleType"] = serde_json::json!("HTTP");
                set = Set::Refreshable(remote);
            }
            let set = Arc::new(set);
            if apple {
                c.dns.apple = Some(set.clone());
            }
            sets.insert(name, set);
        }
        if !links.is_empty() {
            return Err("unknown rule source".into());
        }
        let mut rules = Vec::new();
        let mut app_policy = false;
        let mut reject_lines = std::collections::HashSet::new();
        let mut fallback_lines = std::collections::HashSet::new();
        let mut missing_targets = std::collections::BTreeSet::new();

        for (i, line) in c.rules.lines().enumerate() {
            let line = line.trim();
            match line {
                crate::builtin::POLICY_HEADER => app_policy = true,
                crate::builtin::POLICY_FOOTER => app_policy = false,
                _ => {}
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = || format!("invalid or unsupported rule on line {}", i + 1);
            let (cond, target) = Condition::line(line, &sets).ok_or_else(bad)?;
            if matches!(target, "REJECT" | "REJECT-DROP") {
                reject_lines.insert(i);
            }
            let exit = if app_policy {
                let name = target.strip_suffix(" · 可回退").unwrap_or(target);
                if name != target
                    && !matches!(name, "DIRECT" | "REJECT" | "PASS" | "REJECT-DROP" | "")
                    && !name.ends_with(" · 可回退")
                    && matches!(
                        line.split(',').next(),
                        Some("IN-USER" | "PROCESS-PATH" | "PROCESS-PATH-WILDCARD")
                    )
                {
                    fallback_lines.insert(i);
                }
                exits
                    .get(report.sources.moved(name))
                    .cloned()
                    .unwrap_or_else(|| {
                        missing_targets.insert(name.to_owned());
                        Exit::Reject
                    })
            } else {
                exits.get(target).ok_or_else(bad)?.clone()
            };
            rules.push((i, cond, exit));
        }
        // Index keyword rules separately. Merge the first hit by line number
        // with the other rules, preserving order without scanning every word.
        let mut words = Vec::new();
        let mut targets = Vec::new();
        rules.retain(|(line, condition, exit)| {
            if let Condition::Keyword(word) = condition {
                words.push(word.clone());
                targets.push((*line, exit.clone()));
                false
            } else {
                true
            }
        });
        let keywords = if words.is_empty() {
            None
        } else {
            Some((
                Keywords::new(&words).ok_or("keyword index too large")?,
                targets,
            ))
        };
        // The set whose addresses make a proxied name's direct answer
        // domestic (`dns::routing`); a gateway may name its own.
        let country = c
            .dns
            .country_set
            .take()
            .unwrap_or_else(|| crate::defaults::COUNTRY_SET.into());
        Ok(Self {
            #[cfg(unix)]
            tailnet: None,
            inbound: None,
            country: sets.get(&country).cloned(),
            skipped_nodes: report.skipped,
            lan_lines: if report.local_network {
                crate::builtin::LAN_RULE_COUNT
            } else {
                0
            },
            subscriptions: report.sources,
            fallback_lines,
            reject_lines,
            missing_targets,
            empty_groups: report.empty_groups,
            order,
            providers: std::sync::RwLock::new(providers),
            sources,
            chains,
            nodes,
            groups: named,
            port: c.mixed_port,
            #[cfg(feature = "modules")]
            http_modules: crate::http_modules::Engine::compile(c.http_modules, &platform.budget)?,
            dns: Arc::new(crate::dns::Resolver::new(
                c.dns,
                c.mixed_port,
                c.strict,
                c.strict_destinations,
                &exits,
                &platform,
            )?),
            rules,
            mode: outbound_mode(&c.rules),
            rule_text: c.rules,
            keywords,
            strict: c.strict,
            platform,
            time_zone,
        })
    }

    /// The local-network block for a flow that does not run the rules (an app
    /// the host forces to a proxy), with the same result as its rule gives.
    pub(crate) fn local_network(&self, f: &Flow) -> Option<(Exit, String)> {
        if self.lan_lines == 0 {
            return None;
        }
        let ip = f.host.parse::<IpAddr>().ok()?;
        let rule = crate::builtin::lan_rule(ip, f.port)?;
        Some((self.lan_exit(self.dns.protected("", Some(ip))), rule))
    }

    // LAN1: the local network goes direct for every app, strict ones
    // included. Only a destination the owner protected one by one
    // (strictDestinations) stays refused.
    fn lan_exit(&self, protected: bool) -> Exit {
        if protected {
            Exit::StrictDenied
        } else {
            Exit::Direct
        }
    }

    pub fn allows_direct(&self, host: &str) -> bool {
        !self.strict && !self.dns.protected(host, host.parse().ok())
    }
    #[cfg(test)]
    pub fn route(&self, f: &Flow) -> Exit {
        self.decide(f, None)
    }
    #[cfg(test)]
    pub fn decide(&self, f: &Flow, answer: Option<Option<IpAddr>>) -> Exit {
        self.trace(f, answer).0
    }

    pub(crate) fn recheck(&self, f: &Flow, answer: Option<Option<IpAddr>>) -> Exit {
        self.trace(f, answer).0
    }
    // Only the resolving China-direct rule followed by a proxy MATCH is
    // eligible. A custom no-resolve rule, selector, or IP override must win.
    fn country_lines(&self) -> Option<(usize, usize)> {
        let [.., (direct, Condition::Set(set, false), Exit::Direct), (last, Condition::All, _)] =
            self.rules.as_slice()
        else {
            return None;
        };
        Arc::ptr_eq(set, self.country.as_ref()?).then_some((*direct, *last))
    }

    pub(crate) fn country_match(&self, f: &Flow, ip: Option<IpAddr>) -> bool {
        if self.platform.target.country_lookup() == crate::platform::CountryLookup::ConfiguredOnly
            || self.strict
            || f.strict
            || f.router()
            || self.dns.protected(f.host, ip)
        {
            return false;
        }
        let Some((_, last)) = self.country_lines() else {
            return false;
        };
        matches!(self.trace(f, Some(ip)), (Exit::Proxy(_), Some(i), _) if i == last)
    }

    pub(crate) fn country_direct(&self, f: &Flow, ip: IpAddr) -> bool {
        let Some((direct, _)) = self.country_lines() else {
            return false;
        };
        matches!(self.trace(f, Some(Some(ip))), (Exit::Direct, Some(i), _) if i == direct)
    }

    pub(crate) fn explicitly_rejects(&self, f: &Flow, answer: Option<Option<IpAddr>>) -> bool {
        let (exit, line, _) = self.trace(f, answer);
        matches!(exit, Exit::Reject) && line.is_some_and(|i| self.reject_lines.contains(&i))
    }

    pub fn routed(&self, f: &Flow, answer: Option<Option<IpAddr>>) -> Route {
        self.routed_with(f, answer, None)
    }
    /// As `routed` for a named flow whose own destination address is known.
    /// Every IP rule sees that address, `no-resolve` ones included (Go: a
    /// valid Meta.DstIP), unlike `answer`, which is a lookup of the name.
    pub fn routed_at(&self, f: &Flow, own: Option<IpAddr>) -> Route {
        self.routed_with(f, None, own)
    }
    fn routed_with(&self, f: &Flow, answer: Option<Option<IpAddr>>, own: Option<IpAddr>) -> Route {
        let (exit, i, group) = self.trace_at(f, answer, own);
        if let Some(group) = &group {
            group.touch();
        }
        let rule = i
            .and_then(|n| self.rule_text.lines().nth(n))
            .unwrap_or("")
            .chars()
            .take(256)
            .collect();
        (exit, rule, group)
    }
    fn fallback<'a>(
        &'a self,
        primary: &'a Exit,
        udp: bool,
    ) -> (&'a Exit, Option<Arc<crate::group::Group>>) {
        // A selector deliberately set to REJECT must stay closed. A missing
        // policy target is represented separately from an explicit block.
        let (primary_leaf, automatic) = primary.choice(udp);
        if matches!(primary_leaf, Exit::Reject) && !matches!(primary, Exit::Reject) {
            return (primary_leaf, None);
        }
        let usable = |n: &Node| {
            n.failures.load(std::sync::atomic::Ordering::Acquire) < 2 && (!udp || n.supports_udp())
        };
        if matches!(primary_leaf, Exit::Direct)
            || matches!(primary_leaf,Exit::Proxy(n) if usable(n))
        {
            return (
                primary_leaf,
                automatic.or_else(|| self.groups.get(crate::defaults::AUTO).cloned()),
            );
        }
        if let Some(group) = self.groups.get(crate::defaults::AUTO) {
            if let Some(next) = group.healthy_member(usable) {
                return (next, Some(group.clone()));
            }
        }
        (
            &Exit::Direct,
            self.groups.get(crate::defaults::AUTO).cloned(),
        )
    }
    fn trace(
        &self,
        f: &Flow,
        answer: Option<Option<IpAddr>>,
    ) -> (Exit, Option<usize>, Option<Arc<crate::group::Group>>) {
        self.trace_at(f, answer, None)
    }
    fn trace_at(
        &self,
        f: &Flow,
        answer: Option<Option<IpAddr>>,
        own: Option<IpAddr>,
    ) -> (Exit, Option<usize>, Option<Arc<crate::group::Group>>) {
        let ip = f.host.parse::<IpAddr>().ok();
        let known = ip.or(own);
        #[cfg(unix)]
        if let Some(bridge) = self
            .tailnet
            .filter(|_| ip.is_some_and(crate::tailnet::contains))
        {
            return (Exit::Tailnet(bridge), None, None);
        }
        let domain = if ip.is_none() {
            f.host.trim_end_matches('.').to_ascii_lowercase()
        } else {
            String::new()
        };
        // A strict destination is judged by the address too when the flow
        // carries a name and a known answer (a sniffed flow's own address).
        let strict =
            self.strict || f.strict || self.dns.protected(&domain, known.or(answer.flatten()));
        // An address flow can become strict after a DNS hint or SNI.
        let effective;
        let f = if f.router() && strict {
            effective = Flow { strict: true, ..*f };
            &effective
        } else {
            f
        };
        let mut lookup = crate::rules::Lookup {
            ip: known,
            answer,
            pending: false,
            swapped: false,
            disabled: false,
            no_query: strict,
        };
        let enforce = |exit: &Exit, line: usize| {
            if line < self.lan_lines {
                let protected = self.dns.protected(&domain, known.or(answer.flatten()))
                    || self.dns.protected("", own.or(answer.flatten()));
                return (self.lan_exit(protected), Some(line), None);
            }
            let (exit, group) = if !strict && self.fallback_lines.contains(&line) {
                self.fallback(exit, f.udp)
            } else {
                exit.choice(f.udp)
            };
            if matches!(exit, Exit::Direct)
                && (strict || self.dns.protected("", own.or(answer.flatten())))
            {
                (Exit::StrictDenied, Some(line), None)
            } else {
                (exit.clone(), Some(line), group)
            }
        };
        // The block matches by the canonical address, so an IPv4-mapped IPv6
        // destination gets it too. Other IP rules keep their own semantics.
        if let Some(line) = known
            .filter(|_| self.lan_lines > 0)
            .and_then(|ip| crate::builtin::lan_index(ip, f.port))
        {
            return enforce(&Exit::Direct, line);
        }
        let first = self
            .keywords
            .as_ref()
            .and_then(|(idx, targets)| idx.next(domain.as_bytes(), 0).map(|i| &targets[i]));
        for (line, cond, exit) in &self.rules {
            if let Some((pos, target)) = first {
                if pos < line {
                    return enforce(target, *pos);
                }
            }
            let matched = cond.matches(f, &domain, &mut lookup);
            if lookup.pending {
                return (Exit::Lookup, None, None);
            }
            if matched {
                return enforce(exit, *line);
            }
        }
        first.map_or((Exit::Reject, None, None), |(line, target)| {
            enforce(target, *line)
        })
    }

    pub fn preview(&self, f: &Flow, answer: Option<Option<IpAddr>>) -> Option<String> {
        let (exit, line, _) = self.trace(f, answer);
        let mut hops = Vec::new();
        if let Exit::Proxy(n) = &exit {
            if let Ok(Some(entry)) = n.entry_node() {
                hops.push(entry.name.clone());
            }
        }
        let (outcome, chain) = match exit {
            Exit::Lookup | Exit::Group(_) | Exit::Dns => return None,
            #[cfg(unix)]
            Exit::Tailnet(_) => ("proxy", "Tailscale".to_owned()),
            Exit::Direct => ("direct", "DIRECT".to_owned()),
            Exit::StrictDenied => ("strict-direct", "DIRECT".to_owned()),
            Exit::Reject => ("reject", "REJECT".to_owned()),
            Exit::Proxy(n) => {
                let unsupported = f.udp && !n.supports_udp();
                (
                    if n.entry_node().is_err() {
                        "reject"
                    } else if unsupported {
                        "udp-unsupported"
                    } else {
                        "proxy"
                    },
                    n.name.clone(),
                )
            }
        };
        let raw = line
            .and_then(|i| self.rule_text.lines().nth(i))
            .unwrap_or("")
            .trim();
        let mut fields = raw.split(',').map(str::trim);
        let kind = fields.next().unwrap_or("");
        let payload = if kind.eq_ignore_ascii_case("MATCH") {
            None
        } else {
            fields.next()
        };
        if line.is_some_and(|i| self.fallback_lines.contains(&i)) && !f.strict {
            if let Some(group) = raw.rsplit(',').next() {
                hops.insert(0, group.to_owned());
            }
        }
        hops.push(chain);
        let mut report = serde_json::json!({"rule":kind,"payload":payload,"candidateChain":hops,"outcome":outcome});
        if let Some(mode) = self.mode.filter(|_| kind == "MATCH") {
            report["mode"] = serde_json::json!(mode);
        }
        // Use the actual winning line, even if several modules have identical predicates.
        if let Some(source) = line
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| self.rule_text.lines().nth(i))
            .and_then(|s| s.strip_prefix("# Rabbo module "))
            .filter(|s| {
                s.len() <= 48
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b':')
            })
        {
            report["moduleSource"] = serde_json::json!(source);
        }
        Some(report.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn flow(host: &str) -> Flow<'_> {
        Flow {
            host,
            port: 443,
            process: "TestApp",
            udp: false,
            source: Some("10.0.0.5:10020".parse().unwrap()),
            in_port: Some(7890),
            kind: "SOCKS5",
            in_name: "mixed",
            path: "/App/TestApp",
            user: "com.app",
            strict: false,
        }
    }

    #[test]
    fn preview_reports_only_the_winning_module() {
        let cfg = json!({"version":1,"rules":"# Rabbo module a1:7\nDOMAIN,test.invalid,REJECT\n# Rabbo module a2:8\nDOMAIN,test.invalid,DIRECT\nMATCH,DIRECT"});
        let p = Policy::compile(&cfg.to_string()).unwrap();
        let preview = |host: &str| {
            serde_json::from_str::<serde_json::Value>(&p.preview(&flow(host), None).unwrap())
                .unwrap()
        };
        assert_eq!(preview("test.invalid")["moduleSource"], "a1:7");
        assert!(preview("other.invalid").get("moduleSource").is_none());
    }

    #[test]
    fn desktop_policy_health_fallback_recovers_without_relaxing_strict() {
        let cfg = json!({"version":1,"appProfile":{"version":1},
          "shareLinks":"socks5://127.0.0.1:1#first\nsocks5://127.0.0.1:2#second",
          "rules":"# 应用策略（由 Rabbo 生成）\nIN-USER,com.app,first · 可回退\n# 应用策略结束\nMATCH,REJECT"});
        let p = Policy::compile(&cfg.to_string()).unwrap();
        let mut f = flow("test.invalid");
        let primary = &p.nodes["first"];
        let backup = &p.nodes["second"];
        primary.record_health(false);
        assert!(matches!(p.route(&f),Exit::Proxy(n) if n.name=="first"));
        primary.record_health(false);
        assert!(matches!(p.route(&f),Exit::Proxy(n) if n.name=="second"));
        backup.record_health(false);
        backup.record_health(false);
        assert!(matches!(p.route(&f), Exit::Direct));
        f.strict = true;
        assert!(matches!(p.route(&f),Exit::Proxy(n) if n.name=="first"));
        f.strict = false;
        primary.record_health(true);
        assert!(matches!(p.route(&f),Exit::Proxy(n) if n.name=="first"));
    }

    #[test]
    fn strict_blocks_nested_direct() {
        let json = json!({"version":1,"rules":"IN-USER,com.app,outer",
            "groups":[{"name":"outer","type":"select","members":["inner"],"initial":"inner"},
                      {"name":"inner","type":"select","members":["DIRECT"],"initial":"DIRECT"}]});
        let policy = Policy::compile(&json.to_string()).unwrap();
        let mut f = flow("example.org");
        assert!(matches!(policy.route(&f), Exit::Direct));
        f.strict = true;
        assert!(matches!(policy.route(&f), Exit::StrictDenied));
        f.strict = false;
        f.user = "unknown";
        assert!(matches!(policy.route(&f), Exit::Reject));
    }

    #[test]
    fn keywords_preserve_order_with_other_rules() {
        let rules="DOMAIN,early.test,REJECT\nDOMAIN-KEYWORD,test,DIRECT\nDOMAIN-SUFFIX,test,REJECT\nDOMAIN-KEYWORD,late,REJECT";
        let p = Policy::compile(&json!({"version":1,"rules":rules}).to_string()).unwrap();
        assert!(matches!(p.route(&flow("early.test")), Exit::Reject));
        assert!(matches!(p.route(&flow("late.test")), Exit::Direct));
        assert!(matches!(p.route(&flow("late.org")), Exit::Reject));
    }

    #[test]
    fn addresses_ports_and_identity() {
        for (rule, host) in [
            ("IP-CIDR,192.0.2.0/24,DIRECT,no-resolve", "192.0.2.9"),
            ("IP-CIDR6,2001:db8::/32,DIRECT,no-resolve", "2001:db8::1"),
            ("PROCESS-PATH,/app/testapp,DIRECT", "example.org"),
            ("PROCESS-NAME,testapp,DIRECT", "example.org"),
            ("DST-PORT,444-440,DIRECT", "example.org"),
            ("DOMAIN,example.org,DIRECT", "EXAMPLE.ORG."),
            ("DOMAIN-SUFFIX,example.org,DIRECT", "www.example.org"),
        ] {
            let p = Policy::compile(&json!({"version":1,"rules":rule}).to_string()).unwrap();
            assert!(matches!(p.route(&flow(host)), Exit::Direct));
        }
    }

    #[test]
    fn known_siblings_can_decide_before_lookup() {
        let route = |predicate: &str| {
            let cfg = json!({"version":1,"rules":format!("{predicate},DIRECT\nMATCH,REJECT")});
            Policy::compile(&cfg.to_string())
                .unwrap()
                .route(&flow("example.test"))
        };
        assert!(matches!(
            route("OR,((IP-CIDR,192.0.2.0/24),(DOMAIN,example.test))"),
            Exit::Direct
        ));
        assert!(matches!(
            route("AND,((IP-CIDR,192.0.2.0/24),(DOMAIN,no.test))"),
            Exit::Reject
        ));
        assert!(matches!(
            route("NOT,((IP-CIDR,192.0.2.0/24))"),
            Exit::Lookup
        ));
        assert!(matches!(
            route("OR,((NOT,((IP-CIDR,192.0.2.0/24))),(DOMAIN,no.test))"),
            Exit::Lookup
        ));
    }

    #[test]
    fn classical_src_swaps_ports_and_addresses() {
        for (predicate, matched) in [
            ("DST-PORT,10020", true),
            ("SRC-PORT,443", true),
            ("DST-PORT,443", false),
            ("SRC-PORT,10020", false),
            ("IP-CIDR,10.0.0.5/32", true),
            ("SRC-IP-CIDR,192.0.2.1/32", true),
        ] {
            let cfg = json!({"version":1,"ruleSets":{"x":{"behavior":"classical","payload":[predicate]}},"rules":"RULE-SET,x,DIRECT,src\nMATCH,REJECT"});
            let p = Policy::compile(&cfg.to_string()).unwrap();
            assert_eq!(
                matches!(p.route(&flow("192.0.2.1")), Exit::Direct),
                matched,
                "{predicate}"
            );
            // A flow named by a DNS reverse record keeps its address.
            let named = Flow {
                host: "named.test",
                ..flow("192.0.2.1")
            };
            assert_eq!(
                matches!(
                    p.routed_at(&named, "192.0.2.1".parse().ok()).0,
                    Exit::Direct
                ),
                matched,
                "{predicate} by reverse name"
            );
        }
    }

    // PL1-P0 (SN1): a sniffed flow keeps rule order; an earlier no-resolve
    // IP rule for its own address wins over a later rule for its name. The
    // preview hint is a lookup answer instead, which no-resolve rules skip,
    // so tests/conformance cannot check this through ar_core_preview.
    #[test]
    fn a_sniffed_flow_keeps_rule_order_for_its_own_address() {
        let cfg = json!({"version":1,
            "rules":"IP-CIDR,1.1.1.0/24,REJECT,no-resolve\nDOMAIN,sni.test,DIRECT\nMATCH,REJECT"});
        let p = Policy::compile(&cfg.to_string()).unwrap();
        let named = flow("sni.test");
        let own = "1.1.1.1".parse().ok();
        assert!(matches!(p.routed_at(&named, own).0, Exit::Reject));
        assert!(matches!(
            p.routed_at(&named, "9.9.9.9".parse().ok()).0,
            Exit::Direct
        ));
        assert!(matches!(p.trace(&named, Some(own)).0, Exit::Direct));
    }

    #[test]
    fn named_sets_and_logic_respect_order() {
        let c = json!({"version":1,"ruleSets":{
            "domains":{"behavior":"domain","payload":["+.allowed.test",".child.test","a.*.x","exact.test"]},
            "local":{"behavior":"ipcidr","payload":["10.0.0.0/8","10.0.0.1/32","2001:db8::/32"]},
            "other":{"behavior":"classical","payload":["AND,((PROCESS-NAME-WILDCARD,*APP),(DOMAIN-REGEX,^www[0-9]{1,3}[.]test$))"]}
        },"rules":"AND,((RULE-SET,local,src),(NETWORK,TCP),(OR,((DOMAIN,blocked.allowed.test),(DST-PORT,80/90-100)))),REJECT\nAND,((RULE-SET,domains),(SRC-PORT,10000-10050),(IN-TYPE,SOCKS),(NOT,((NETWORK,UDP)))),DIRECT\nRULE-SET,local,DIRECT,no-resolve\nRULE-SET,other,DIRECT\nMATCH,REJECT"});
        let p = Policy::compile(&c.to_string()).unwrap();
        for host in [
            "allowed.test",
            "x.allowed.test",
            "foo.child.test",
            "a.b.x",
            "exact.test",
            "10.255.0.1",
            "2001:db8::3",
            "www13.test",
        ] {
            assert!(matches!(p.route(&flow(host)), Exit::Direct), "{host}")
        }
        for host in [
            "blocked.allowed.test",
            "child.test",
            "toolong.exact.test",
            "a.b.c.x",
            "11.0.0.1",
            "2001:db9::1",
            "www1111.test",
        ] {
            assert!(matches!(p.route(&flow(host)), Exit::Reject), "{host}")
        }
        let mut f = flow("x.allowed.test");
        f.udp = true;
        assert!(matches!(p.route(&f), Exit::Reject));
    }

    #[test]
    fn invalid_logic_and_bad_set_fail_closed() {
        for rule in [
            "RULE-SET,missing,DIRECT",
            "NOT,((DOMAIN,x),(DOMAIN,y)),DIRECT",
            "AND,((DOMAIN,x),),DIRECT",
            "DOMAIN-REGEX,[x,DIRECT",
            "IP-SUFFIX,::1/129,DIRECT",
            "NETWORK,other,DIRECT",
        ] {
            assert!(
                Policy::compile(&json!({"version":1,"rules":rule}).to_string()).is_err(),
                "{rule}"
            );
        }
    }

    #[test]
    fn invalid_configuration_is_rejected_without_echoing_input() {
        for json in [
            json!({"version":1,"rules":"MATCH,secret"}),
            json!({"version":1,"rules":"DOMAIN,secret,DIRECT","unknown":true}),
            json!({"version":1,"rules":"IP-CIDR,192.0.2.0/24,DIRECT,bad-option"}),
            json!({"version":1,"rules":"MATCH,DIRECT","groups":[{"name":"secret","type":"select","initial":"secret","members":["secret"]}]}),
        ] {
            let err = Policy::compile(&json.to_string()).err().unwrap();
            assert!(!err.contains("secret"));
        }
    }
}
