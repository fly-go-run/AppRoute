use super::{Device, Table};
use crate::policy::Policy;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Inbound {
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub udp_limits: super::udp_pool::Limits,
    pub socks_listen: String,
    pub fwmark: u32,
    pub ipv6: bool,
    pub max_flows: usize,
    pub workers: usize,
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Controller {
    pub listen: String,
    pub secret: String,
    pub base_path: String,
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Dns {
    pub listen: String,
    pub mode: String,
    fake_ip_range: String,
    filter_aaaa: Option<bool>,
    block_https_svcb: Option<bool>,
    cn_ip_fallback: Option<String>,
    hosts: std::collections::BTreeMap<String, IpAddr>,
    pub(super) direct_servers: Vec<SocketAddr>,
    remote_doh: Vec<String>,
    reverse_map_ttl: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Entry {
    pub cidr: String,
    pub name: String,
    pub policy: String,
    pub strict: bool,
    pub direct: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Strict {
    pub target: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub interval: i64,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Config {
    pub inbound: Inbound,
    pub controller: Controller,
    pub dns: Dns,
    pub home_dir: PathBuf,
    #[serde(skip)]
    pub shadow: bool,
    #[serde(skip)]
    pub mode: String,
    #[serde(skip)]
    pub pending: Vec<String>,
    #[serde(skip)]
    pub bodies: serde_json::Map<String, Value>,
    #[serde(skip)]
    pub external: serde_json::Map<String, Value>,
    /// The daemon's marked sockets (`HostCaps::router`), set once it runs
    /// online; every policy compiled from this configuration uses them.
    #[serde(skip)]
    pub caps: Option<Arc<crate::platform::HostCaps>>,
    /// The daemon's sources (PL2-M3): cache, backoff and state, kept across
    /// reloads like `caps`.
    #[serde(skip)]
    pub sources: Option<Arc<crate::sources::Manager>>,

    /// The owner's rules the policy in effect was compiled from, whatever
    /// the files say by now.
    #[serde(skip)]
    pub(super) custom: Vec<String>,
    /// The rule sets of the policy in effect: `profile_file` may have changed on disk since.
    #[serde(skip)]
    pub(super) set_names: Vec<String>,
    /// What an agent added (AG1), from managed.json.
    #[serde(skip)]
    pub(super) managed: super::managed::Managed,
    #[serde(skip)]
    files: Files,

    snapshot_dir: PathBuf,
    pub log_level: String,
    pub dhcp_leases: PathBuf,
    profile_file: PathBuf,
    rules_file: PathBuf,
    pub(super) devices: Vec<Entry>,
    pub(super) strict_destinations: Strict,
    nodes: Option<Vec<String>>,
    pub(super) subscriptions: Option<Vec<Subscription>>,
    groups: Option<Vec<Value>>,
    rule_sets: Option<Vec<Value>>,
    intranet_domains: Option<Vec<String>>,
    rules: Option<Vec<String>>,
    use_default_rules: Option<bool>,
}

/// `rules_file` and `profile_file` as they were when this configuration, or
/// the one it was cloned from, first read them: an agent's change and its
/// undo run on the configuration in effect, not on a file being edited.
#[derive(Clone, Default)]
struct Files {
    rules: OnceLock<String>,
    profile: OnceLock<Value>,
}
impl Files {
    fn rules(&self, path: &Path) -> Result<&str, String> {
        if let Some(text) = self.rules.get() {
            return Ok(text);
        }
        let text = fs::read_to_string(path).map_err(|_| "cannot read rules_file")?;
        Ok(self.rules.get_or_init(|| text))
    }
    fn profile(&self, path: &Path) -> Result<&Value, String> {
        if let Some(profile) = self.profile.get() {
            return Ok(profile);
        }
        let data = fs::read(path).map_err(|_| "cannot read profile_file")?;
        let profile: Value = serde_json::from_slice(&data).map_err(|_| "invalid profile_file")?;
        if !profile.is_object() {
            return Err("profile_file must contain an object".into());
        }
        Ok(self.profile.get_or_init(|| profile))
    }
}

pub(super) struct Loaded {
    pub cfg: Config,
    pub policy: Policy,
    /// What a start did without.
    pub fault: Option<super::managed::Fault>,
}

pub(super) fn address(s: &str) -> Result<SocketAddr, String> {
    let raw = if let Some(port) = s.strip_prefix(':') {
        format!("[::]:{port}")
    } else {
        s.to_owned()
    };
    raw.parse::<SocketAddr>()
        .ok()
        .filter(|a| a.port() != 0)
        .ok_or_else(|| "invalid listener address".into())
}

fn prefix(s: &str) -> Result<IpNet, String> {
    let s = s.trim();
    s.parse::<IpNet>()
        .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| "invalid device or strict destination CIDR".into())
}

fn defaults() -> Vec<Value> {
    crate::defaults::GATEWAY.sets()
}

fn ttl(raw: &str) -> Result<u32, String> {
    if raw.is_empty() || raw == "0" {
        return Ok(300);
    }
    let mut rest = raw;
    let mut total = 0u32;
    while !rest.is_empty() {
        let i = rest
            .find(|c: char| !c.is_ascii_digit())
            .ok_or("invalid dns.reverse_map_ttl")?;
        let n: u32 = rest[..i]
            .parse()
            .map_err(|_| "invalid dns.reverse_map_ttl")?;
        let scale = match rest.as_bytes()[i] {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            _ => return Err("invalid dns.reverse_map_ttl".into()),
        };
        total = n
            .checked_mul(scale)
            .and_then(|d| total.checked_add(d))
            .ok_or("invalid dns.reverse_map_ttl")?;
        rest = &rest[i + 1..];
    }
    Ok(if total == 0 { 300 } else { total })
}

impl Config {
    pub fn home(&self) -> PathBuf {
        self.home_dir.join("rust")
    }
    pub(super) fn normalize(&mut self) -> Result<(), String> {
        if self.home_dir.as_os_str().is_empty() {
            self.home_dir = "/var/lib/rabbod".into();
        }
        if self.dhcp_leases.as_os_str().is_empty() {
            self.dhcp_leases = "/tmp/dhcp.leases".into()
        }
        self.log_level = self.log_level.trim().to_ascii_lowercase();
        if self.log_level == "warn" {
            self.log_level = "warning".into();
        }
        if self.log_level.is_empty() {
            self.log_level = "info".into()
        }
        if !matches!(self.log_level.as_str(), "debug" | "info" | "warning") {
            return Err("invalid log_level".into());
        }
        if self.dns.remote_doh.is_empty() {
            self.dns.remote_doh.push("https://1.1.1.1/dns-query".into())
        }
        if self.dns.remote_doh.len() > 8 {
            return Err("too many remote_doh servers".into());
        }
        let i = &mut self.inbound;
        i.udp_limits.validate()?;
        if i.fwmark == 0 {
            i.fwmark = 0x50005733
        }
        if i.fwmark & 0x00ff0000 != 0 || i.fwmark == 0x50005734 {
            return Err("inbound.fwmark conflicts with Tailscale or TPROXY".into());
        }
        if i.workers == 0 {
            i.workers = std::thread::available_parallelism()
                .map_or(2, usize::from)
                .min(32)
        }
        if i.max_flows == 0 {
            i.max_flows = 8192
        }
        if i.workers > 64 || i.max_flows > 1_048_576 {
            return Err("invalid inbound.workers or max_flows".into());
        }
        let d = &mut self.dns;
        if d.mode.is_empty() {
            d.mode = "real-ip".into()
        }
        if !matches!(d.mode.as_str(), "real-ip" | "fake-ip") {
            return Err("invalid dns.mode".into());
        }
        if d.listen.is_empty() {
            d.listen = ":1053".into()
        }
        if d.fake_ip_range.is_empty() {
            d.fake_ip_range = crate::defaults::FAKE_IP_RANGE.into()
        }
        if d.direct_servers.is_empty() {
            d.direct_servers = crate::defaults::GATEWAY_DNS.to_vec()
        }
        let local = super::tproxy::interfaces().map_err(|_| "cannot read local addresses")?;
        if d.direct_servers.len() > 4
            || d.direct_servers.iter().any(|a| {
                local.contains(&a.ip().to_canonical())
                    || a.ip().to_canonical().is_loopback()
                    || a.ip().to_canonical().is_unspecified()
                    || a.port() == 0
            })
        {
            return Err("dns.direct_servers requires 1–4 explicit non-loopback upstreams".into());
        }
        if self.controller.listen.is_empty() {
            self.controller.listen = "127.0.0.1:9091".into()
        }
        Ok(())
    }

    pub fn profile(&self) -> Result<Value, String> {
        let mut profile = self.written_profile()?;
        self.managed.add_groups(&mut profile)?;
        Ok(profile)
    }

    /// The owner's own, without the groups an agent added.
    pub(super) fn written_profile(&self) -> Result<Value, String> {
        if !self.profile_file.as_os_str().is_empty() {
            return Ok(self.files.profile(&self.profile_file)?.clone());
        }
        let mut subs = Vec::new();
        for sub in self.subscriptions.iter().flatten() {
            let id = if sub.id.trim().is_empty() {
                sub.name.trim()
            } else {
                sub.id.trim()
            };
            if id.is_empty() || sub.url.trim().is_empty() {
                continue;
            }
            // Keep -1 (manual) as the apps write it; 0 or absent is the daily default.
            let interval = sub.refresh_interval().map_or(-1, |s| s as i64);
            subs.push(json!({"id":id,"name":sub.name,"interval":interval}));
        }
        let mut sets = self.rule_sets.clone().unwrap_or_default();
        if sets.is_empty() && self.use_default_rules.unwrap_or(true) {
            sets = defaults()
        }
        let mut groups = self.groups.clone().unwrap_or_default();
        for g in &mut groups {
            if let Some(fields) = g.as_object_mut() {
                if let Some(v) = fields.remove("excludefilter") {
                    fields.insert("excludeFilter".into(), v);
                }
            }
        }
        let mut profile = json!({"version":1});
        if !groups.is_empty() {
            profile["groups"] = json!(groups)
        }
        if !sets.is_empty() {
            profile["ruleSets"] = json!(sets)
        }
        if self
            .intranet_domains
            .as_ref()
            .is_some_and(|d| !d.is_empty())
        {
            profile["intranetDomains"] = json!(self.intranet_domains)
        }
        if !subs.is_empty() {
            profile["subscriptions"] = json!(subs)
        }
        Ok(profile)
    }

    /// `rules`, then the lines of `rules_file`.
    pub(super) fn custom_rules(&self) -> Result<Vec<String>, String> {
        let inline = self.rules.iter().flatten().map(|r| r.trim());
        let mut lines: Vec<String> = inline.filter(|r| !r.is_empty()).map(String::from).collect();
        if !self.rules_file.as_os_str().is_empty() {
            let text = self.files.rules(&self.rules_file)?;
            lines.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|r| !r.is_empty() && !r.starts_with('#'))
                    .map(String::from),
            );
        }
        Ok(lines)
    }

    /// The written entry that decides for the device at `ip`: an agent's
    /// policy never replaces it. An entry that only names devices does not.
    pub(super) fn covering(&self, ip: IpAddr) -> Option<&Entry> {
        self.devices.iter().find(|e| {
            (e.strict || e.direct || !e.policy.trim().is_empty())
                && prefix(&e.cidr).is_ok_and(|net| net.contains(&ip))
        })
    }

    /// The rules in the order they match: devices, strict destinations, then
    /// in 规则 mode an agent's rules, the owner's and the defaults.
    pub(super) fn rules(&self, mode: &str) -> Result<(Table, String), String> {
        let mut table = Table::default();
        let mut lines = Vec::new();
        // Ahead of the written ones in the table, where the first that has
        // the address counts: an entry that only names a range may not hide
        // that a device in it is strict.
        let managed = self.managed.devices.iter();
        let managed: Vec<_> = managed
            .filter(|d| self.covering(d.address).is_none())
            .collect();
        for d in &managed {
            let own = self.devices.iter().filter_map(|e| {
                let net = prefix(&e.cidr).ok()?;
                net.contains(&d.address).then_some(e.name.trim())
            });
            table.devices.push(Device {
                cidr: d.address.into(),
                name: own.into_iter().next().unwrap_or_default().into(),
                strict: d.strict,
                direct: false,
                managed: true,
            });
        }
        for e in &self.devices {
            let cidr = prefix(&e.cidr)?;
            if e.strict && e.direct {
                return Err("device cannot be strict and direct".into());
            }
            let name = e.name.trim().into();
            table.devices.push(Device {
                cidr,
                name,
                strict: e.strict,
                direct: e.direct,
                managed: false,
            });
            if !e.policy.trim().is_empty() {
                lines.push(format!("SRC-IP-CIDR,{cidr},{}", e.policy.trim()))
            }
        }
        let device = |d: &&super::managed::Device| {
            format!("SRC-IP-CIDR,{},{}", IpNet::from(d.address), d.policy)
        };
        lines.extend(super::managed::closed(managed.iter().map(device)));
        let strict = &self.strict_destinations;
        let target = if strict.target.trim().is_empty() {
            crate::defaults::SELECT
        } else {
            strict.target.trim()
        };
        for c in &strict.cidrs {
            let net = prefix(c)?;
            let kind = if net.addr().is_ipv6() {
                "IP-CIDR6"
            } else {
                "IP-CIDR"
            };
            lines.push(format!("{kind},{net},{target},no-resolve"));
        }
        for d in &strict.domains {
            let d = d.trim().trim_matches('.').to_ascii_lowercase();
            if !d.is_empty() {
                lines.push(format!("DOMAIN-SUFFIX,{d},{target}"))
            }
        }
        match mode {
            "global" => lines.push(crate::defaults::MATCH_GLOBAL.into()),
            "direct" => lines.push(crate::defaults::MATCH_DIRECT.into()),
            _ => {
                let own = self.managed.rules.iter().cloned();
                lines.extend(super::managed::closed(own));
                lines.extend(self.custom_rules()?);
                if self.use_default_rules.unwrap_or(true) {
                    lines.push(crate::defaults::GATEWAY.rules.into())
                }
            }
        }
        if lines.is_empty() {
            lines.push(crate::defaults::MATCH_GLOBAL.into())
        }
        Ok((table, lines.join("\n")))
    }

    pub fn read(path: &Path, shadow: Option<&Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|_| "cannot read router config")?;
        let mut cfg: Self = serde_yaml_ng::from_str(&raw).map_err(|e| {
            format!(
                "invalid router YAML at line {}",
                e.location().map_or(0, |p| p.line())
            )
        })?;
        cfg.normalize()?;
        if let Some(dir) = shadow {
            cfg.shadow_at(dir)?;
        }
        cfg.validate_listeners()?;
        let mode =
            match fs::read_to_string(cfg.home().join(super::gateway::MODE_FILE)).or_else(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    fs::read_to_string(cfg.home_dir.join(super::gateway::MODE_FILE))
                } else {
                    Err(err)
                }
            }) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                // As with managed.json, no start at all would be worse.
                Err(e) => {
                    eprintln!("rabbod: cannot read outbound-mode ({e}), using rule mode");
                    String::new()
                }
            };
        cfg.mode = match mode.trim() {
            "global" | "direct" => mode.trim(),
            _ => "rule",
        }
        .into();
        let store = crate::sources::Store::open(cfg.home(), None)?;
        cfg.sources = Some(Arc::new(crate::sources::Manager::new(store)));
        Ok(cfg)
    }

    fn validate_listeners(&self) -> Result<SocketAddr, String> {
        let cfg = self;
        let dns = &cfg.dns;
        let listen = address(&dns.listen)?;
        let ctrl = address(&cfg.controller.listen)?;
        if cfg.controller.secret.is_empty()
            || cfg.controller.secret.len() > 1024
            || !cfg.controller.secret.bytes().all(|v| v.is_ascii_graphic())
        {
            return Err("controller.secret required (ASCII)".into());
        }
        let base = &cfg.controller.base_path;
        if !base.is_empty()
            && (!base.starts_with('/')
                || base.contains("..")
                || !base
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b)))
        {
            return Err("invalid controller.base_path".into());
        }
        let i = &cfg.inbound;
        if !cfg.shadow && i.redir_port == 0 {
            return Err("requires IPv4 redir_port".into());
        }
        if !i.socks_listen.is_empty()
            && [i.redir_port, ctrl.port(), listen.port()]
                .contains(&address(&i.socks_listen)?.port())
        {
            return Err("conflicting SOCKS port".into());
        }
        if i.tproxy_port == listen.port() || (!cfg.shadow && i.ipv6 && i.tproxy_port == 0) {
            return Err("invalid UDP TPROXY port or DNS port conflict".into());
        }
        if ctrl.port() == listen.port() || [ctrl.port(), listen.port()].contains(&i.redir_port) {
            return Err("conflicting ports".into());
        }

        if listen.port() < 1024 {
            return Err("DNS port must be at least 1024".into());
        }
        ttl(&dns.reverse_map_ttl)?;
        if dns.mode == "fake-ip" {
            crate::fakeip::Pool::new(&dns.fake_ip_range)?;
        }
        for url in &dns.remote_doh {
            crate::dns::lan::Remote::parse(url)?;
        }
        Ok(listen)
    }

    #[cfg(test)]
    pub fn compile(self, mode: &str) -> Result<Loaded, String> {
        self.compile_after(mode, None)
    }
    /// `previous`: the policy in effect, for its renamed nodes (R1).
    pub fn compile_after(self, mode: &str, previous: Option<&Policy>) -> Result<Loaded, String> {
        let mut cfg = self;
        cfg.mode = mode.to_owned();
        let (mut table, rules) = cfg.rules(mode)?;
        // Outside 规则 mode the file is not part of the policy: a file that
        // cannot be read must not stop a start that does without it.
        cfg.custom = match cfg.custom_rules() {
            Err(e) if mode == "rule" => return Err(e),
            lines => lines.unwrap_or_default(),
        };
        let mut profile = cfg.profile()?;
        let sets = profile["ruleSets"].as_array().into_iter().flatten();
        cfg.set_names = sets
            .filter_map(|d| d["name"].as_str().map(str::to_owned))
            .collect();
        cfg.managed.check(&cfg.set_names)?;
        // Go inserts the intranet block after rendering the host's rule text.
        // Keep the YAML comparison fixture separate from the effective rules.
        let mut intranet = crate::defaults::INTRANET.to_vec();
        for d in profile["intranetDomains"].as_array().into_iter().flatten() {
            let name = d
                .as_str()
                .ok_or("invalid intranet domain")?
                .trim()
                .trim_start_matches("+.")
                .trim_end_matches('.');
            if name.parse::<IpAddr>().is_ok()
                || name.split('.').any(|s| {
                    s.is_empty()
                        || s.len() > 63
                        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err("invalid intranet domain".into());
            }
            if !intranet.contains(&name) {
                intranet.push(name);
            }
        }
        let mut effective = String::new();
        for suffix in &intranet {
            effective.push_str(&crate::builtin::intranet_rule(suffix));
            effective.push('\n');
        }
        effective.push_str(&rules);
        let rules = effective;
        profile["intranetDomains"] = json!(intranet);
        if profile["mixedPort"].as_u64().unwrap_or(0) != 0 {
            return Err("profile mixedPort unsupported in router mode".into());
        }
        let nodes = cfg.nodes.as_deref().unwrap_or_default().join("\n");
        if nodes.trim().is_empty()
            && cfg.profile_file.as_os_str().is_empty()
            && cfg.bodies.is_empty()
        {
            return Err("config requires nodes or profile_file".into());
        }
        let dns = &cfg.dns;
        let listen = cfg.validate_listeners()?;
        // The resolver answers LAN clients as a gateway (RR2).
        let mut resolver = json!({"mobileDNS":true,"upstreams":dns.direct_servers,"hosts":dns.hosts,
            "filterAAAA":dns.filter_aaaa.unwrap_or(!cfg.inbound.ipv6),
            "countrySet":dns.cn_ip_fallback.as_deref().unwrap_or(crate::defaults::COUNTRY_SET),
            "gateway":{"listen":listen,"blockHttpsSvcb":dns.block_https_svcb.unwrap_or(true),"remoteDoh":dns.remote_doh}});
        if dns.mode == "fake-ip" {
            resolver["fakeIpRange"] = json!(dns.fake_ip_range)
        }
        let strict = &cfg.strict_destinations;
        let domains: Vec<_> = strict
            .domains
            .iter()
            .filter(|s| !s.trim().trim_matches('.').is_empty())
            .collect();
        let mut rule_bodies = json!({});
        let mut sources = json!({});
        for item in profile["ruleSets"].as_array_mut().into_iter().flatten() {
            let key = item["name"].as_str().ok_or("missing set name")?.to_owned();
            if let Some(body) = cfg.external.get(&key) {
                rule_bodies[&key] = json!(body.to_string());
                sources[&key] = json!([item["url"], item["format"].as_str().unwrap_or("text")]);
                item["url"] = json!(format!("secret:{key}"));
            }
        }
        // The core puts the local-network block ahead of these rules, so a
        // SOCKS or redirected flow to the LAN goes direct in every mode.
        let mut config = json!({"version":1,"builtinRules":{"platform":"router"},"sourceBodies":cfg.bodies,"ruleBodies":rule_bodies,"ruleSources":sources,
            "allowPartialSources":!cfg.bodies.is_empty(),"appProfile":profile,"rules":rules,"shareLinks":nodes,"dns":resolver,
            "strictDestinations":{"domains":domains,"cidrs":strict.cidrs}});
        // Local YAML nodes are operator-saved links, just like the previous
        // Go daemon's manual nodes. Scope legacy TLS exceptions to their exact
        // text. Never extend this to subscription bodies or drop a bad route.
        let mut manual = Vec::new();
        if nodes.contains("://") {
            for (idx, link) in cfg.nodes.iter().flatten().enumerate() {
                let link = link.trim();
                if link.is_empty() {
                    continue;
                }
                let parsed = crate::import::parse_link(link, true)
                    .ok_or_else(|| format!("invalid manual node at position {}", idx + 1))?;
                manual.push(
                    parsed["name"]
                        .as_str()
                        .ok_or("missing manual node name")?
                        .to_owned(),
                );
            }
            config["allowPartialSources"] = json!(true);
            config["savedManualLinks"] = json!(cfg
                .nodes
                .iter()
                .flatten()
                .map(|s| s.trim())
                .collect::<Vec<_>>());
        }
        let mut policy = cfg.policy_after(&config.to_string(), previous)?;
        let mut seen = std::collections::HashSet::new();
        for (idx, name) in manual.iter().enumerate() {
            if !seen.insert(name) || !policy.nodes.contains_key(name) {
                return Err(format!(
                    "duplicate or unsupported manual node at position {}",
                    idx + 1
                ));
            }
        }
        Arc::get_mut(&mut policy.dns)
            .ok_or("shared DNS during setup")?
            .reverse_ttl = ttl(&dns.reverse_map_ttl)?;
        table.hosts = policy
            .nodes
            .values()
            .map(|n| n.server.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        policy.inbound = Some(Box::new(table));
        Ok(Loaded {
            cfg,
            policy,
            fault: None,
        })
    }

    pub fn redacted(&self) -> Value {
        let i = &self.inbound;
        let d = &self.dns;
        let s = &self.strict_destinations;
        let devices:Vec<_>=self.devices.iter().map(|v|json!({"cidr":v.cidr,"name":v.name,"strict":v.strict,"direct":v.direct,"policy":v.policy})).collect();
        let remote: Vec<_> = d
            .remote_doh
            .iter()
            .map(|u| u.split('?').next().unwrap_or_default())
            .collect();
        json!({"shadow":self.shadow,"redirPort":i.redir_port,"tproxyPort":i.tproxy_port,"socksListen":i.socks_listen,"fwmark":format!("0x{:x}",i.fwmark),
           "ipv6":i.ipv6,"dnsListen":d.listen,"dnsMode":d.mode,"blockHTTPSSVCB":d.block_https_svcb.unwrap_or(true),
           "filterAAAA":d.filter_aaaa.unwrap_or(!i.ipv6),"cnIPFallback":d.cn_ip_fallback.as_deref().unwrap_or(crate::defaults::COUNTRY_SET),
           "directServers":d.direct_servers,"remoteDoH":remote,"controllerListen":self.controller.listen,
           "nodeCount":self.nodes.as_ref().map_or(0,Vec::len),"devices":devices,"strictDomains":s.domains,"strictCIDRs":s.cidrs,
           "strictTarget":if s.target.is_empty(){crate::defaults::SELECT}else{&s.target},"outboundMode":self.mode,"restartRequired":self.pending})
    }

    pub fn pin(&mut self, old: &Config) {
        macro_rules! pin { ($key:literal,$($field:ident).+) => {
            if self.$($field).+ != old.$($field).+{
                self.pending.push($key.to_owned());
                self.$($field).+ = old.$($field).+ .clone();
            }
        }}
        pin!("home_dir", home_dir);
        pin!("inbound.redir_port", inbound.redir_port);
        pin!("inbound.tproxy_port", inbound.tproxy_port);
        pin!("inbound.socks_listen", inbound.socks_listen);
        pin!("inbound.fwmark", inbound.fwmark);
        pin!("inbound.ipv6", inbound.ipv6);
        pin!("inbound.workers", inbound.workers);
        pin!("inbound.max_flows", inbound.max_flows);
        pin!("inbound.udp_limits", inbound.udp_limits);
        pin!("dns.listen", dns.listen);
        pin!("dns.mode", dns.mode);
        pin!("dns.fake_ip_range", dns.fake_ip_range);
        pin!("dns.direct_servers", dns.direct_servers);
        pin!("dns.remote_doh", dns.remote_doh);
        pin!("controller.listen", controller.listen);
        pin!("controller.secret", controller.secret);
        pin!("controller.base_path", controller.base_path);
        self.caps = old.caps.clone();
        self.sources = old.sources.clone();
    }

    /// A policy compiled for this daemon: its sockets carry the daemon's mark.
    pub(super) fn policy(&self, json: &str) -> Result<Policy, String> {
        self.policy_after(json, None)
    }
    fn policy_after(&self, json: &str, previous: Option<&Policy>) -> Result<Policy, String> {
        // A start follows the renames remembered in the state directory
        // before groups and chains are built (PL2-M1).
        let mut policy = match previous {
            Some(_) => Policy::compile_update(json, previous)?,
            None => Policy::compile_cold(
                json,
                &crate::store::Store::open(self.home(), None)?,
                crate::platform::Platform::current(),
            )?,
        };
        if let Some(caps) = &self.caps {
            Arc::get_mut(&mut policy.dns)
                .ok_or("shared DNS during setup")?
                .caps = caps.clone();
        }
        Ok(policy)
    }

    // procd checks before starting. On a cold cache only static inputs can
    // be validated offline. Never install a placeholder node or empty set.
    pub fn check_static(&self) -> Result<(), String> {
        self.rules(&self.mode)?;
        let p = self.profile()?;
        if p["mixedPort"].as_u64().unwrap_or(0) != 0 {
            return Err("profile mixedPort unsupported in router mode".into());
        }
        if self.subscriptions.as_ref().is_none_or(|v| v.is_empty())
            && self.nodes.as_ref().is_none_or(|v| v.is_empty())
            && self.profile_file.as_os_str().is_empty()
        {
            return Err("missing source".into());
        }
        Ok(())
    }
    pub fn summary(&self) -> String {
        format!(
            "nodes={}, devices={}, dns={}, redir={}, tproxy={}, socks={}, controller={}",
            self.nodes.as_ref().map_or(0, Vec::len),
            self.devices.len(),
            self.dns.listen,
            self.inbound.redir_port,
            self.inbound.tproxy_port,
            self.inbound.socks_listen,
            self.controller.listen
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const YAML: &str = include_str!("../../tests/fixtures/rr1.yaml");

    #[test]
    fn go_fixture_rules_profile_and_modes() {
        let mut cfg: Config = serde_yaml_ng::from_str(YAML).unwrap();
        cfg.normalize().unwrap();
        let expected: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/rr1.json")).unwrap();
        assert_eq!(cfg.profile().unwrap(), expected["profile"]);
        let (_, rules) = cfg.rules("rule").unwrap();
        assert_eq!(rules, expected["rules"]);
        for mode in ["global", "direct"] {
            let (_, overridden) = cfg.rules(mode).unwrap();
            assert_eq!(
                rules.lines().take(5).collect::<Vec<_>>(),
                overridden.lines().take(5).collect::<Vec<_>>()
            );
            assert_eq!(overridden.lines().count(), 6);
        }
        assert_eq!(cfg.inbound.fwmark, 0x50005733);
        assert_eq!(cfg.inbound.max_flows, 8192);
        assert_eq!(cfg.dns.direct_servers.len(), 2);
        assert_eq!(cfg.dns.mode, "real-ip");
        let p = cfg.compile("rule").unwrap().policy;
        assert!(p.nodes.contains_key("upstream"));
        let table = Table::of(&p).unwrap();
        assert!(
            !table
                .device("192.0.2.5:123".parse().unwrap())
                .unwrap()
                .strict
        );
        assert!(
            table
                .device("192.0.2.8:123".parse().unwrap())
                .unwrap()
                .strict
        );
    }

    #[test]
    fn country_default_and_explicit_opt_out_agree_with_live_policy() {
        for (setting, expected) in [
            (None, "geoip-cn"),
            (Some(""), ""),
            (Some("custom"), "custom"),
        ] {
            let mut cfg: Config = serde_yaml_ng::from_str(YAML).unwrap();
            cfg.dns.cn_ip_fallback = setting.map(str::to_owned);
            cfg.normalize().unwrap();
            assert_eq!(cfg.redacted()["cnIPFallback"], expected);
            // No provider named "custom" in this fixture. A missing provider
            // must not silently enable the built-in one.
            let loaded = cfg.compile("rule").unwrap();
            assert_eq!(loaded.policy.country.is_some(), setting.is_none());
        }
    }

    #[test]
    fn local_network_goes_direct_ahead_of_rules_in_every_mode() {
        use crate::policy::{Exit, Flow};
        let mut cfg: Config = serde_yaml_ng::from_str(YAML).unwrap();
        cfg.normalize().unwrap();
        cfg.rules = Some(vec![
            "IP-CIDR,10.8.0.0/16,REJECT,no-resolve".into(),
            "IP-CIDR,100.64.0.0/10,REJECT,no-resolve".into(),
        ]);
        for mode in ["rule", "global"] {
            let p = cfg.clone().compile(mode).unwrap().policy;
            for in_name in ["router-socks", "redirect", "tproxy"] {
                let route = |host, port| {
                    p.routed(
                        &Flow {
                            host,
                            port,
                            process: "",
                            path: "",
                            user: "",
                            strict: false,
                            udp: false,
                            source: Some("198.18.7.7:40000".parse().unwrap()),
                            in_port: None,
                            kind: "SOCKS5",
                            in_name,
                        },
                        None,
                    )
                    .0
                };
                assert!(
                    matches!(route("10.8.0.4", 8080), Exit::Direct),
                    "{mode} {in_name}"
                );
                assert!(
                    matches!(route("192.168.1.10", 443), Exit::Direct),
                    "{mode} {in_name}"
                );
                assert!(
                    !matches!(route("10.8.0.4", 53), Exit::Direct),
                    "{mode} {in_name}"
                );
                // Not the local network: the mode's rules decide.
                let other = route("100.64.0.1", 443);
                if mode == "rule" {
                    assert!(matches!(other, Exit::Reject), "{in_name}");
                } else {
                    assert!(!matches!(other, Exit::Direct | Exit::Reject), "{in_name}");
                }
            }
        }
    }

    #[test]
    fn a_strict_device_reaches_the_local_network_in_every_mode() {
        use crate::policy::{Exit, Flow};
        let mut cfg: Config = serde_yaml_ng::from_str(YAML).unwrap();
        cfg.normalize().unwrap();
        cfg.strict_destinations.cidrs.push("192.168.9.0/24".into());
        for mode in ["rule", "global", "direct"] {
            let p = cfg.clone().compile(mode).unwrap().policy;
            for in_name in ["router-socks", "redirect", "tproxy"] {
                for udp in [false, true] {
                    let route = |host| {
                        let f = p
                            .identify(Flow {
                                host,
                                port: 443,
                                process: "",
                                path: "",
                                user: "",
                                strict: false,
                                udp,
                                source: Some("192.0.2.8:40000".parse().unwrap()),
                                in_port: None,
                                kind: "SOCKS5",
                                in_name,
                            })
                            .unwrap();
                        assert!(f.strict, "rr1 marks 192.0.2.8 strict");
                        p.routed(&f, None).0
                    };
                    assert!(
                        matches!(route("192.168.1.10"), Exit::Direct),
                        "{mode} {in_name}"
                    );
                    assert!(
                        matches!(route("::ffff:192.168.1.10"), Exit::Direct),
                        "{mode} {in_name}"
                    );
                    assert!(
                        matches!(route("192.168.9.9"), Exit::StrictDenied),
                        "{mode} {in_name}"
                    );
                    // Not local: a strict device never goes direct.
                    assert!(
                        !matches!(route("198.51.100.9"), Exit::Direct),
                        "{mode} {in_name}"
                    );
                }
            }
        }
    }

    #[test]
    fn gateway_saved_links_are_exact_and_no_node_is_lost() {
        let mut cfg: Config = serde_yaml_ng::from_str(YAML).unwrap();
        cfg.normalize().unwrap();
        let any = "anytls://fixture@192.0.2.55:443?insecure=1&sni=proxy.test#at";
        let nodes = cfg.nodes.as_mut().unwrap();
        nodes.push("hy2://fixture@192.0.2.55:443?insecure=1&mport=443,442-444#hy".into());
        nodes.push(any.into());
        let p = cfg.clone().compile("rule").unwrap().policy;
        assert_eq!(p.nodes.len(), 3);
        assert_eq!(p.skipped_nodes, 0);
        let mut remote = cfg.clone();
        remote.bodies.insert("sub".into(), json!(any));
        assert!(remote.compile("rule").is_err());
        cfg.nodes.as_mut().unwrap().push(any.into());
        assert!(cfg.compile("rule").is_err());
    }

    #[test]
    fn invalid_config_rejected_before_start() {
        for change in [
            YAML.replace("strict: true", "strict: true, direct: true"),
            YAML.replace("7894", "7894\n  fwmark: 0x10000"),
            YAML.replace("7894", "7894\n  workers: 999"),
            YAML.replace("11053", "9091"),
            YAML.replace(
                "listen:",
                "direct_servers: ['[::ffff:127.0.0.1]:53']\n  listen:",
            ),
        ] {
            let mut cfg: Config = serde_yaml_ng::from_str(&change).unwrap();
            assert!(cfg.normalize().and_then(|_| cfg.compile("rule")).is_err());
        }
        assert_eq!(ttl("1m15s").unwrap(), 75);
        assert!(ttl("5x").is_err());
    }

    #[test]
    fn resolver_fallback_is_disabled_in_daemon_process() {
        // The socket policy is immutable for the whole process. Isolate the test.
        if std::env::var_os("RR1_TEST_MARK").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "router::config::tests::resolver_fallback_is_disabled_in_daemon_process",
                ])
                .env("RR1_TEST_MARK", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let cfg = Config {
            caps: Some(Arc::new(crate::platform::HostCaps::new(
                &crate::platform::Platform::current(),
                Some(0x50005733),
            ))),
            ..Config::default()
        };
        let p = cfg
            .policy(r#"{"version":1,"rules":"MATCH,DIRECT"}"#)
            .unwrap();
        // Another instance in the same process keeps its unmarked sockets.
        let other = Policy::compile(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        assert!(other.dns.sockets().allow_system_lookup().is_ok());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert_eq!(
                p.dns.real("localhost", 443).await.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                crate::wire::system_lookup(p.dns.sockets(), "localhost", 53)
                    .await
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
        });
    }
}
