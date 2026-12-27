use crate::{
    engine::State,
    fakeip::Pool,
    platform::{lan_udp, sys},
    wire,
};
use routing::{proxy_query, query_any};
mod country;
pub(crate) mod lan;
#[cfg(unix)]
pub(crate) mod native;
mod routing;
#[cfg(unix)]
mod scoped;
pub(crate) use crate::defaults::APPLE_URL;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use simple_dns::{
    rdata::RData, Name, Packet, PacketFlag as Flags, Question, ResourceRecord, CLASS, OPCODE,
    RCODE, TYPE,
};
use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

const LIMIT: usize = 16384;
const QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const CACHE_SIZE: usize = 256;
// Local-network answers of protected names (`Resolver::guard_answer`):
// clients keep an answer about a minute even when its TTL is lower.
const GUARD_TTL_MIN: u32 = 60;
const GUARD_TTL_MAX: u32 = 86_400;
const GUARDED_ANSWERS: usize = 4096;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Config {
    listen_port: u16,
    secure: Option<SecureConfig>,
    upstream: Option<SocketAddr>,
    upstreams: Vec<SocketAddr>,
    #[serde(rename = "mobileDNS")]
    mobile: bool,
    #[serde(rename = "desktopDNS")]
    desktop: bool,
    split_zones: Vec<String>,
    #[serde(skip)]
    pub apple: Option<Arc<crate::rules::Set>>,
    routes: HashMap<String, SocketAddr>,
    hosts: HashMap<String, IpAddr>,
    fake_ip_range: Option<String>,
    fake_ip_filter: Vec<String>,
    #[serde(rename = "filterAAAA")]
    filter_aaaa: bool,
    tun_servers: Vec<IpAddr>,
    system_domains: Vec<String>,
    /// The rule set whose addresses make a proxied name's direct answer
    /// domestic; `geoip-cn` when absent (`Policy::country`).
    pub(crate) country_set: Option<String>,
    /// Answer LAN clients as a gateway (RR2, `lan.rs`).
    gateway: Option<lan::Config>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct StrictConfig {
    domains: Vec<String>,
    cidrs: Vec<String>,
}

struct Cached {
    inserted: Instant,
    ttl: u32,
    data: Vec<u8>,
}

fn cache_scope(node: Option<&crate::policy::Node>, domestic: bool) -> io::Result<String> {
    Ok(if let Some(n) = node {
        let via = n.entry_node()?.map(|v| v.name.clone()).unwrap_or_default();
        format!("proxy:{}:{}:{}", n.name.len(), n.name, via)
    } else if domestic {
        "domestic".into()
    } else {
        String::new()
    })
}

struct Network {
    upstream: Option<SocketAddr>,
    epoch: u64,
    /// Bumped by each upstream or split-zone update from the host (`network`,
    /// `setSplitDNSZones`), never by a cache flush (`Follow::Since`).
    changes: u64,
    alternates: Vec<SocketAddr>,
    split_zones: Vec<String>,
    cache: HashMap<(String, Vec<u8>), Cached>,
    reverse: HashMap<IpAddr, (Option<String>, Instant)>,
    idle: Vec<Idle>,
    reaping: bool,
}

pub struct Resolver {
    /// The instance's host capabilities (PL1 `HostCaps`): every socket this
    /// resolver, or a dial through it, opens is prepared by them.
    pub(crate) caps: Arc<crate::platform::HostCaps>,
    /// The instance's recovery mechanisms (PL1 class C), fixed at start.
    resilience: crate::platform::Resilience,
    /// The gateway mode: LAN clients, their counters and remote DoH (RR2).
    pub(crate) lan: Option<lan::Lan>,
    apple: Option<Arc<crate::rules::Set>>,
    mobile: bool,
    desktop: bool,
    #[cfg(unix)]
    pub(crate) magic_dns: Option<(u64, crate::tailnet::Dns)>,
    /// Where the instance's DNS listener serves (`listen_address`); fixed
    /// at start with the gateway mode (`keep_pool`).
    pub(crate) listen: Option<SocketAddr>,
    pub(crate) reverse_ttl: u32,
    guarded_domains: Vec<String>,
    guarded_ips: Vec<ipnet::IpNet>,
    // Local-network addresses a protected name answered with, until the
    // answer expires: a flow by such an address is as protected as the name.
    guarded_answers: Mutex<HashMap<IpAddr, (String, Instant)>>,
    strict: bool,
    secure: Option<Secure>,
    pub pool: Option<Arc<Pool>>,
    servers: Vec<IpAddr>,
    // macOS system DNS snapshot, independent of imported policy and shared
    // with in-flight native queries across reloads. Never used for dialing.
    system_resolvers: Arc<Mutex<Vec<IpAddr>>>,
    #[cfg(test)]
    domestic_fixture: std::sync::OnceLock<SocketAddr>,
    routes: Vec<(String, SocketAddr)>,
    network: Arc<Mutex<Network>>,
    hosts: HashMap<String, Vec<IpAddr>>,
    filter: Vec<String>,
    system_domains: Vec<String>,
    filter_aaaa: bool,
    /// Whose network state (upstreams and split zones) this resolver takes
    /// from the one in effect as it replaces it (`keep_pool`).
    follow: Follow,
}

/// The upstreams and split zones a configuration carries are what the host
/// knew when it built it; what it reported since (`network`, split zones)
/// is newer.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Follow {
    /// A host's own configuration, applied at once: its network state.
    No,
    /// Compiled from a stored configuration (a source refresh, src/sources/
    /// host.rs): the live network state always wins.
    Always,
    /// A host's configuration applied after a download (`Host::apply`): the
    /// live state wins if the host reported a change since `NetworkMark`.
    Since(NetworkMark),
}

/// Which resolver, and how many network updates it had (`Network::changes`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct NetworkMark(usize, u64);

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}
fn name(s: &str) -> Result<String, String> {
    let key = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    if key.ends_with('.') || key.parse::<IpAddr>().is_ok() || wire::validate(&key, 53).is_err() {
        return Err("invalid DNS name".into());
    }
    Ok(key)
}
fn matches(host: &str, suffix: &str) -> bool {
    host == suffix || host.strip_suffix(suffix).is_some_and(|s| s.ends_with('.'))
}

fn system_hosts(raw: &[u8], pool: Option<&Pool>) -> HashMap<String, Vec<IpAddr>> {
    let mut records = HashMap::<String, Vec<IpAddr>>::new();
    for line in raw.split(|b| *b == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let Some(ip) = fields.next().and_then(|s| s.parse::<IpAddr>().ok()) else {
            continue;
        };
        let ip = ip.to_canonical();
        if ip.is_multicast()
            || matches!(ip,IpAddr::V4(v4) if pool.is_some_and(|p|p.range.contains(&v4)))
        {
            continue;
        }
        for field in fields {
            if records.len() >= 8192 {
                return records;
            }
            let Ok(alias) = name(field) else { continue };
            let ips = records.entry(alias).or_default();
            if ips.len() < 16 && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    records
}

fn parse(bytes: &[u8]) -> io::Result<Packet<'_>> {
    if bytes.len() < 12 || bytes.len() > LIMIT || bytes[4..6] != [0, 1] {
        return Err(invalid());
    }
    // Bound section counts before the library allocates record vectors.
    let count: usize = bytes[6..12]
        .chunks_exact(2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
        .sum();
    if count > 512 || count * 11 > bytes.len() - 12 {
        return Err(invalid());
    }
    let packet = Packet::parse(bytes).map_err(|_| invalid())?;
    let q = &packet.questions[0];
    if packet.opcode() != OPCODE::StandardQuery
        || q.qclass != CLASS::IN.into()
        || q.unicast_response
        || q.qname
            .as_bytes()
            .any(|part| part.contains(&b'.') || !part.is_ascii())
    {
        return Err(invalid());
    }
    Ok(packet)
}

fn response<'a>(q: &Packet<'a>, code: RCODE) -> Packet<'a> {
    let mut out = Packet::new_reply(q.id());
    out.set_flags(Flags::RECURSION_AVAILABLE);
    if q.has_flags(Flags::RECURSION_DESIRED) {
        out.set_flags(Flags::RECURSION_DESIRED)
    }
    out.questions = q.questions.clone();
    *out.rcode_mut() = code;
    out
}

fn encode(p: Packet<'_>) -> io::Result<Vec<u8>> {
    p.build_bytes_vec_compressed().map_err(|_| invalid())
}

impl Resolver {
    pub(crate) fn new(
        config: Config,
        mixed: u16,
        strict: bool,
        guards: StrictConfig,
        exits: &HashMap<String, crate::policy::Exit>,
        platform: &crate::platform::Platform,
    ) -> Result<Self, String> {
        let guarded_domains = guards
            .domains
            .iter()
            .map(|s| name(s.trim().trim_matches('.')))
            .collect::<Result<_, _>>()?;
        let mut guarded_ips = Vec::new();
        for raw in guards.cidrs {
            let net = if let Some((addr, width)) = raw.trim().split_once('/') {
                let ip: IpAddr = addr.parse().map_err(|_| "invalid strict IP")?;
                let width: u8 = width.parse().map_err(|_| "invalid strict prefix")?;
                // An IPv4-mapped range guards those IPv4 addresses, in either form.
                let (ip, width) = match ip.to_canonical() {
                    v4 @ IpAddr::V4(_) if ip.is_ipv6() && width >= 96 => (v4, width - 96),
                    _ => (ip, width),
                };
                ipnet::IpNet::new(ip, width).map_err(|_| "invalid strict prefix")?
            } else {
                ipnet::IpNet::from(
                    raw.trim()
                        .parse::<IpAddr>()
                        .map_err(|_| "invalid strict address")?
                        .to_canonical(),
                )
            };
            guarded_ips.push(net);
        }
        let listen = listen_address(
            config.listen_port,
            config.gateway.as_ref().map(|g| g.listen),
            mixed,
        )?;
        let port = listen.map_or(0, |a| a.port());
        let pool = config
            .fake_ip_range
            .as_deref()
            .map(Pool::new)
            .transpose()?
            .map(Arc::new);
        let mut hosts = match config
            .desktop
            .then(crate::platform::sys::system_hosts_file)
            .flatten()
        {
            Some(raw) => system_hosts(&raw, pool.as_deref()),
            None => HashMap::new(),
        };
        let mut configured = HashMap::new();
        let mut routes = HashMap::new();
        for (key, ip) in config.hosts {
            if configured.insert(name(&key)?, vec![ip]).is_some()
                || matches!(ip.to_canonical(),IpAddr::V4(ip) if pool.as_ref().is_some_and(|p|p.range.contains(&ip)))
            {
                return Err("invalid DNS hosts entry".into());
            }
        }
        hosts.extend(configured);
        for (key, addr) in config.routes {
            if routes.insert(name(&key)?, addr).is_some() {
                return Err("duplicate DNS route".into());
            }
        }
        if config.upstreams.len() > 4 || (!config.upstreams.is_empty() && config.upstream.is_some())
        {
            return Err("invalid DNS upstream list".into());
        }
        let mut servers = config.upstream.into_iter().chain(config.upstreams);
        let upstream = servers.next();
        let alternates: Vec<_> = servers.collect();
        for server in routes.values().chain(upstream.iter()).chain(&alternates) {
            if server.port() == 0
                || server.ip().is_unspecified()
                || server.ip().is_multicast()
                || (config.mobile
                    && (config.tun_servers.contains(&server.ip())
                        || server.ip().is_loopback()
                        || matches!(server.ip().to_canonical(), IpAddr::V4(ip) if pool.as_ref().is_some_and(|p| p.range.contains(&ip)))))
                || (server.ip().is_loopback() && (server.port() == port || server.port() == mixed))
                || listen == Some(*server)
            {
                return Err("invalid DNS upstream".into());
            }
        }
        let mut routes: Vec<_> = routes.into_iter().collect();
        routes.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
        let filter = config
            .fake_ip_filter
            .iter()
            .map(|s| name(s))
            .collect::<Result<_, _>>()?;
        let system_domains = config
            .system_domains
            .iter()
            .map(|s| name(s.strip_prefix("+.").unwrap_or(s)))
            .collect::<Result<Vec<_>, _>>()?;
        let secure = config
            .secure
            .map(|cfg| Secure::compile(cfg, exits, mixed, port))
            .transpose()?;
        Ok(Self {
            caps: Arc::new(crate::platform::HostCaps::new(platform, None)),
            resilience: platform.resilience,
            #[cfg(unix)]
            magic_dns: None,
            lan: config.gateway.map(lan::Lan::new).transpose()?,
            apple: config.apple,
            desktop: config.desktop,
            mobile: config.mobile,
            listen,
            strict,
            secure,
            pool,
            system_domains,
            reverse_ttl: 300,
            guarded_domains,
            guarded_ips,
            guarded_answers: Mutex::default(),
            servers: config.tun_servers,
            system_resolvers: Arc::default(),
            #[cfg(test)]
            domestic_fixture: Default::default(),
            hosts,
            routes,
            network: Arc::new(Mutex::new(Network {
                idle: Vec::new(),
                reaping: false,
                upstream,
                alternates,
                reverse: HashMap::new(),
                split_zones: config
                    .split_zones
                    .iter()
                    .map(|v| name(v))
                    .collect::<Result<_, _>>()?,
                epoch: 0,
                changes: 0,
                cache: HashMap::new(),
            })),
            filter,
            filter_aaaa: config.filter_aaaa,
            follow: Follow::No,
        })
    }

    pub(crate) fn valid_hint(&self, ip: IpAddr) -> bool {
        self.real_address(ip) && !self.protected("", Some(ip))
    }
    // Not a fake, benchmark-range, unspecified or multicast address.
    pub(crate) fn real_address(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v4) if matches!(v4.octets(),[198,18|19,_,_]) || self.pool.as_ref().is_some_and(|p|p.range.contains(&v4)))
    }
    // An intranet or split-zone name: the built-in private suffixes, a name
    // with its own DNS route or one kept on the system resolver. A sniffed
    // flow to one dials only the app's address (Go: intranetDialAddr).
    pub(crate) fn intranet(&self, host: &str) -> bool {
        self.private_name(host) || self.system_domains.iter().any(|s| matches(host, s))
    }

    // systemDNSDomains may include public suffixes such as apple.com.
    // Only private names and split zones override DNS routing per IN1.
    fn private_name(&self, host: &str) -> bool {
        const SUFFIXES: [&str; 8] = [
            "home.arpa",
            "corp",
            "home",
            "internal",
            "intranet",
            "lan",
            "local",
            "localdomain",
        ];
        !host.contains('.')
            || SUFFIXES.iter().any(|s| matches(host, s))
            || self.routes.iter().any(|(s, _)| matches(host, s))
            || self.filter.iter().any(|s| matches(host, s))
            || self.split(host)
    }
    pub(crate) fn local_source(&self, host: &str) -> bool {
        self.intranet(host) || self.hosts.contains_key(host)
    }
    pub fn protected(&self, host: &str, ip: Option<IpAddr>) -> bool {
        self.guards_name(host) || ip.is_some_and(|a| self.guards_address(a))
    }

    fn guards_name(&self, host: &str) -> bool {
        self.guarded_domains
            .iter()
            .any(|suffix| matches(host, suffix))
    }

    fn guards_address(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.guarded_ips
            .iter()
            .any(|net| net.contains(&ip) || net.contains(&canonical))
            || (crate::builtin::lan_range(canonical).is_some()
                && self
                    .guarded_answers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&canonical)
                    .is_some_and(|(_, until)| *until > Instant::now()))
    }

    /// A protected name answered with a local-network address, which the
    /// reverse map skips: remember the address as protected while a client
    /// may hold the answer (its TTL, at least GUARD_TTL_MIN), so the local
    /// network block never lets a flow by that address go DIRECT.
    pub(crate) fn guard_answer(&self, host: &str, reply: &[u8]) {
        if !self.guards_name(host) {
            return;
        }
        let Ok(answer) = parse(reply) else { return };
        let ttl = answer.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
        let until =
            Instant::now() + Duration::from_secs(ttl.clamp(GUARD_TTL_MIN, GUARD_TTL_MAX).into());
        let found: Vec<IpAddr> = [TYPE::A, TYPE::AAAA]
            .into_iter()
            .flat_map(|kind| self.addresses(&answer, host, kind, 0).unwrap_or_default())
            .map(|a| a.ip().to_canonical())
            .filter(|ip| crate::builtin::lan_range(*ip).is_some())
            .collect();
        if found.is_empty() {
            return;
        }
        let mut map = self
            .guarded_answers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() + found.len() > GUARDED_ANSWERS {
            map.retain(|_, (_, until)| *until > now);
        }
        for ip in found {
            while map.len() >= GUARDED_ANSWERS && !map.contains_key(&ip) {
                // Full of live entries: drop the one that expires first.
                let Some(first) = map.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| *k) else {
                    break;
                };
                map.remove(&first);
            }
            let entry = map.entry(ip).or_insert_with(|| (host.to_owned(), until));
            if entry.1 < until {
                *entry = (host.to_owned(), until);
            }
        }
    }

    pub async fn direct(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if self.prefer_domestic(host) {
            return Ok(self.apple_addresses(host, port, None).await?.0);
        }
        let result = if self.resilience.direct_retry && self.secure.is_none() {
            Box::pin(retry_direct_lookup(|| self.real(host, port))).await
        } else {
            self.real(host, port).await
        };
        let addresses = match result {
            Err(e) if e.kind() == ErrorKind::InvalidData && self.desktop && self.pool.is_some() => {
                // A system lookup can return another tunnel's synthetic A
                // record at exactly the address of a persisted AFIP entry.
                return Box::pin(self.confirm_tunnel_answer(host, port)).await;
            }
            result => result?,
        };
        self.check_direct(&addresses)?;
        Ok(addresses)
    }

    // A DIRECT hostname only. Never relax restore(), accept an arbitrary
    // hint, or overwrite an earlier address-only client's journal binding.
    fn tunnel_resolver(&self, host: &str, ip: IpAddr) -> Option<IpAddr> {
        let IpAddr::V4(v4) = ip.to_canonical() else {
            return None;
        };
        let bit = crate::fakeip::benchmark_bit(v4);
        if bit == 0
            || !self.desktop
            || self.strict
            || self.secure.is_some()
            || self.server(host).ok()?.0.is_some()
            || self.private_name(host)
            || self.hosts.contains_key(host)
            || self.protected(host, Some(ip))
            || !self.pool.as_ref()?.claims(v4)
        {
            return None;
        }
        let servers = self.system_resolvers.lock().ok()?;
        let mut virtuals = servers
            .iter()
            .copied()
            .filter(|addr| matches!(addr, IpAddr::V4(a) if crate::fakeip::benchmark_bit(*a) != 0));
        let server = virtuals.next()?;
        (virtuals.all(|a| a == server)
            && server != ip.to_canonical()
            && matches!(server, IpAddr::V4(a) if crate::fakeip::benchmark_bit(a) == bit)
            && !self.protected("", Some(server)))
        .then_some(server)
    }

    async fn confirm_tunnel_answer(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let host = name(host).map_err(|_| invalid())?;
        if self.strict
            || self.secure.is_some()
            || self.server(&host)?.0.is_some()
            || self.private_name(&host)
            || self.protected(&host, None)
        {
            return Err(invalid());
        }
        let (addr, server) = wire::system_lookup(self.sockets(), &host, port)
            .await?
            .into_iter()
            .find_map(|a| self.tunnel_resolver(&host, a.ip()).map(|s| (a, s)))
            .ok_or_else(invalid)?;
        // Ask only the current virtual resolver. No fallback to the LAN,
        // no cached answer, and no trust in an unrelated additional record.
        let mut id = [0; 2];
        SystemRandom::new().fill(&mut id).map_err(|_| invalid())?;
        let mut q = Packet::new_query(u16::from_be_bytes(id));
        q.set_flags(Flags::RECURSION_DESIRED);
        q.questions.push(Question::new(
            Name::new(&host).map_err(|_| invalid())?,
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        let request = encode(q)?;
        let bytes = timeout(
            QUERY_TIMEOUT,
            upstream(self.upstream(), SocketAddr::new(server, 53), &request),
        )
        .await??;
        let answer = parse(&bytes)?;
        if !Self::confirms_a(&answer, &host, addr.ip())
            || self.tunnel_resolver(&host, addr.ip()) != Some(server)
        {
            return Err(invalid());
        }
        Ok(vec![addr])
    }

    fn confirms_a(answer: &Packet<'_>, host: &str, ip: IpAddr) -> bool {
        answer.rcode() == RCODE::NoError && answer.answers.iter().any(|rr| {
            rr.class == CLASS::IN && rr.name.to_string().eq_ignore_ascii_case(host)
                && matches!(&rr.rdata, RData::A(a) if IpAddr::V4(a.address.into()) == ip.to_canonical())
        })
    }

    pub(crate) fn check_direct(&self, addresses: &[SocketAddr]) -> io::Result<()> {
        if addresses.iter().any(|a| {
            self.protected("", Some(a.ip()))
                || !matches!(self.restore(&a.ip().to_string()), Ok(None))
        }) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    // Keep ordinary macOS hostnames on the previous direct-resolver path.
    // Only intranet/split names and DNS6 are eligible to use a TCP OS hint.
    pub(crate) fn accepts_tcp_hint(&self, host: &str) -> bool {
        !self.desktop || self.private_name(host) || self.prefer_domestic(host)
    }

    pub fn clear_cache(&self) {
        if let Ok(mut net) = self.network.lock() {
            net.epoch = net.epoch.wrapping_add(1);
            net.cache.clear();
            net.reverse.clear();
            net.idle.clear();
        }
    }

    pub(crate) fn set_system_resolvers(&self, servers: Vec<IpAddr>, mut occupied: u8) {
        if let Some(pool) = &self.pool {
            for server in &servers {
                if let IpAddr::V4(ip) = server.to_canonical() {
                    occupied |= crate::fakeip::benchmark_bit(ip);
                }
            }
            pool.avoid(occupied);
        }
        *self
            .system_resolvers
            .lock()
            .unwrap_or_else(|e| e.into_inner()) =
            servers.into_iter().map(|ip| ip.to_canonical()).collect();
    }

    pub(crate) fn update_upstreams(&self, addresses: Vec<String>) -> Result<(), String> {
        if addresses.len() > 4 {
            return Err("invalid DNS upstream list".into());
        }
        let mut servers = Vec::new();
        for address in addresses {
            let server: SocketAddr = address.parse().map_err(|_| "invalid DNS upstream")?;
            let ip = server.ip().to_canonical();
            if server.port() == 0
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || self.servers.contains(&ip)
                || !matches!(self.restore(&ip.to_string()), Ok(None))
            {
                return Err("invalid DNS upstream".into());
            }
            servers.push(server);
        }
        let mut net = self.network.lock().map_err(|_| "unavailable")?;
        let mut servers = servers.into_iter();
        net.upstream = servers.next();
        net.alternates = servers.collect();
        net.changes = net.changes.wrapping_add(1);
        net.reverse.clear();
        net.idle.clear();
        net.epoch = net.epoch.wrapping_add(1);
        net.cache.clear();
        Ok(())
    }

    /// See `Follow::Always`.
    pub(crate) fn follow_live_network(&mut self) {
        self.follow = Follow::Always;
    }

    /// Where this resolver's network state stands now (`follow_network_since`).
    pub(crate) fn network_mark(&self) -> NetworkMark {
        let changes = self.network.lock().map_or(u64::MAX, |n| n.changes);
        NetworkMark(Arc::as_ptr(&self.network) as usize, changes)
    }

    /// See `Follow::Since`.
    pub(crate) fn follow_network_since(&mut self, mark: NetworkMark) {
        if self.follow == Follow::No {
            self.follow = Follow::Since(mark);
        }
    }

    /// The port the instance's DNS listener serves on; 0 for none.
    pub fn port(&self) -> u16 {
        self.listen.map_or(0, |a| a.port())
    }

    pub fn keep_pool(&mut self, old: &Self) -> Result<(), String> {
        // `start` bound the listener, and chose packet info, socket marks and
        // the TCP limit by the gateway mode, once: neither follows an apply.
        if self.listen != old.listen
            || self.gateway() != old.gateway()
            || self.pool.as_ref().map(|p| p.range) != old.pool.as_ref().map(|p| p.range)
        {
            return Err(
                "restart required to change DNS listen address, gateway or fakeIpRange".into(),
            );
        }
        let follow = match self.follow {
            Follow::No => false,
            Follow::Always => true,
            Follow::Since(mark) => old.network_mark() != mark,
        };
        if follow {
            // Under the policy write lock (`State::publish`), so no network
            // request changes the old resolver after this.
            let live = old.network.lock().map_err(|_| "unavailable")?;
            let mut net = self.network.lock().map_err(|_| "unavailable")?;
            net.upstream = live.upstream;
            net.alternates = live.alternates.clone();
            net.split_zones = live.split_zones.clone();
            net.changes = live.changes;
        }
        if let (Some(next), Some(prev)) = (&mut self.lan, &old.lan) {
            next.counts = prev.counts.clone();
        }
        self.pool = old.pool.clone();
        self.system_resolvers = old.system_resolvers.clone();
        // The instance's host capabilities outlive every policy.
        self.caps = old.caps.clone();
        // Clients still hold the answers: keep those of names still protected.
        let now = Instant::now();
        let kept = old
            .guarded_answers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, (host, until))| *until > now && self.guards_name(host))
            .map(|(ip, entry)| (*ip, entry.clone()))
            .collect();
        *self
            .guarded_answers
            .get_mut()
            .unwrap_or_else(|e| e.into_inner()) = kept;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn upstreams(&self) -> (Option<SocketAddr>, Vec<SocketAddr>) {
        let net = self.network.lock().unwrap();
        (net.upstream, net.alternates.clone())
    }

    /// The instance's outbound socket preparation.
    pub(crate) fn sockets(&self) -> &crate::platform::SocketPrep {
        &self.caps.socket
    }

    /// How this instance opens and resends plain DNS queries.
    pub(crate) fn upstream(&self) -> Plain<'_> {
        Plain {
            prep: self.sockets(),
            resend: self.resilience.udp_resend,
        }
    }

    pub fn intercept(&self, host: &str, port: u16) -> bool {
        port == 53
            && !self.servers.is_empty()
            && host
                .parse::<IpAddr>()
                .is_ok_and(|ip| self.mobile || self.servers.contains(&ip))
    }

    pub fn restore(&self, host: &str) -> io::Result<Option<String>> {
        if let Some(pool) = &self.pool {
            if let Ok(addr) = host.parse::<IpAddr>() {
                if let IpAddr::V4(ip) = addr.to_canonical() {
                    if pool.claims(ip) {
                        return pool
                            .restore(ip)
                            .map(Some)
                            .ok_or_else(|| ErrorKind::PermissionDenied.into());
                    }
                }
            }
        }
        Ok(None)
    }

    fn server(&self, host: &str) -> io::Result<(Option<SocketAddr>, u64)> {
        let net = self.network.lock().map_err(|_| invalid())?;
        let server = self
            .routes
            .iter()
            .find(|(s, _)| matches(host, s))
            .map(|(_, a)| *a)
            .or(net.upstream);
        Ok((server, net.epoch))
    }

    // Resolve a real endpoint without sending a synthetic address to the OS.
    // An explicitly configured server never silently falls back to system DNS.
    pub async fn real(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let host = name(host).map_err(|_| invalid())?;
        if let Some(ips) = self.hosts.get(&host) {
            return Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect());
        }
        // Keep explicit local suffixes on the system resolver. For every
        // other name use the same encrypted transport as tunnel DNS, including
        // on failure. Only the proxy endpoint itself needs bootstrap lookup.
        let (server, epoch) = self.server(&host)?;
        if (!self.mobile && self.system_domains.iter().any(|s| matches(&host, s)))
            || (self.secure.is_none() && server.is_none())
        {
            let addresses: Vec<_> = wire::system_lookup(self.sockets(), &host, port).await?;
            if addresses
                .iter()
                .any(|addr| !matches!(self.restore(&addr.ip().to_string()), Ok(None)))
            {
                return Err(invalid());
            }
            return Ok(addresses);
        }
        let mut addresses = Vec::new();
        for kind in [TYPE::A, TYPE::AAAA] {
            let mut q = Packet::new_query(0);
            q.set_flags(Flags::RECURSION_DESIRED);
            q.questions.push(Question::new(
                Name::new(&host).map_err(|_| invalid())?,
                kind.into(),
                CLASS::IN.into(),
                false,
            ));
            let bytes = self.exchange(server, epoch, encode(q)?).await?;
            let answer = parse(&bytes)?;
            if self.resilience.servfail_transient && answer.rcode() == RCODE::ServerFailure {
                return Err(ErrorKind::WouldBlock.into());
            }
            if answer.rcode() != RCODE::NoError {
                break;
            }
            addresses.extend(self.addresses(&answer, &host, kind, port)?);
            if !addresses.is_empty() {
                break;
            }
        }
        if addresses.is_empty() {
            return Err(ErrorKind::NotFound.into());
        }
        Ok(addresses)
    }

    fn addresses(
        &self,
        answer: &Packet<'_>,
        host: &str,
        kind: TYPE,
        port: u16,
    ) -> io::Result<Vec<SocketAddr>> {
        let mut addresses = Vec::new();
        if answer.rcode() != RCODE::NoError {
            return Ok(addresses);
        }
        let mut owner = host.to_owned();
        for _ in 0..8 {
            let alias = answer.answers.iter().find_map(|rr| match &rr.rdata {
                RData::CNAME(n)
                    if rr.class == CLASS::IN
                        && rr.name.to_string().eq_ignore_ascii_case(&owner) =>
                {
                    Some(n.0.to_string())
                }
                _ => None,
            });
            let Some(target) = alias else { break };
            owner = target;
        }
        for rr in &answer.answers {
            if rr.class != CLASS::IN || !rr.name.to_string().eq_ignore_ascii_case(&owner) {
                continue;
            }
            let ip = match &rr.rdata {
                RData::A(a) if kind == TYPE::A => IpAddr::V4(a.address.into()),
                RData::AAAA(a) if kind == TYPE::AAAA => IpAddr::V6(a.address.into()),
                _ => continue,
            };
            if self.restore(&ip.to_string())?.is_some() {
                return Err(invalid());
            }
            addresses.push(SocketAddr::new(ip, port));
        }
        Ok(addresses)
    }

    async fn exchange(
        &self,
        server: Option<SocketAddr>,
        epoch: u64,
        data: Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        self.cached_exchange(server, epoch, data, None, false).await
    }

    async fn cached_exchange(
        &self,
        server: Option<SocketAddr>,
        epoch: u64,
        mut data: Vec<u8>,
        node: Option<Arc<crate::policy::Node>>,
        domestic: bool,
    ) -> io::Result<Vec<u8>> {
        let scope = cache_scope(node.as_deref(), domestic)?;
        let id = [data[0], data[1]];
        data[..2].fill(0);
        let key = (scope, data);
        let (servers, system) = {
            let net = self.network.lock().map_err(|_| invalid())?;
            if net.epoch != epoch {
                return Err(ErrorKind::Interrupted.into());
            }
            if let Some(item) = net.cache.get(&key) {
                let secs = item.inserted.elapsed().as_secs();
                if secs < u64::from(item.ttl) {
                    let mut p = parse(&item.data)?;
                    p.set_id(u16::from_be_bytes(id));
                    for rr in p.answers.iter_mut().chain(&mut p.name_servers) {
                        rr.ttl = rr.ttl.saturating_sub(secs as u32)
                    }
                    return encode(p);
                }
            }
            let mut servers: Vec<_> = server.into_iter().collect();
            let system = server.is_some() && server == net.upstream;
            if system {
                servers.extend_from_slice(&net.alternates);
            }
            (servers, system)
        };
        // The upstream is the system resolver role. On iOS its address list
        // is only a fallback: ask the physical interface's own DNS first.
        let interface = (self.caps.system_dns == crate::platform::SystemDns::ScopedInterface)
            .then(|| self.sockets().interface())
            .flatten()
            .filter(|_| system && node.is_none() && !domestic);
        let mut request = key.1.clone();
        SystemRandom::new()
            .fill(&mut request[..2])
            .map_err(|_| invalid())?;
        let mut bytes = timeout(QUERY_TIMEOUT, async {
            if let Some(node) = node {
                return proxy_query(node, &request, self, epoch).await;
            }
            if domestic {
                #[cfg(test)]
                if let Some(server) = self.domestic_fixture.get() {
                    return query_any(self.upstream(), &[*server], &request).await;
                }
                return query_any(self.upstream(), &crate::defaults::DOMESTIC, &request).await;
            }
            match &self.secure {
                // A TLS/proxy handshake can be much larger than a UDP request.
                // Keep that state out of every plaintext DNS and dial future.
                Some(secure) => Box::pin(secure.exchange(self.sockets(), &request, None)).await,
                None => {
                    #[cfg(unix)]
                    if let Some(index) = interface {
                        if let Some(bytes) = Box::pin(scoped::exchange(index, &request)).await? {
                            return Ok(bytes);
                        }
                    }
                    query_any(self.upstream(), &servers, &request).await
                }
            }
        })
        .await??;
        bytes[..2].copy_from_slice(&id);
        if self.network.lock().map_err(|_| invalid())?.epoch != epoch {
            return Err(ErrorKind::Interrupted.into());
        }
        let packet = parse(&bytes)?;
        // RFC 2308 negative cache entries require an authoritative SOA TTL.
        let negative = packet.answers.is_empty()
            && matches!(packet.rcode(), RCODE::NameError | RCODE::NoError)
            && packet.name_servers.len() == 1
            && matches!(packet.name_servers[0].rdata, RData::SOA(_));
        if bytes.len() <= 2048
            && key.1.len() <= 512
            && (negative || packet.rcode() == RCODE::NoError && packet.name_servers.is_empty())
            && packet.additional_records.is_empty()
            && packet.opt().is_none()
            && packet
                .answers
                .iter()
                .all(|rr| matches!(rr.rdata, RData::A(_) | RData::AAAA(_) | RData::CNAME(_)))
        {
            if let Some(ttl) = packet
                .answers
                .iter()
                .map(|r| r.ttl)
                .chain(packet.name_servers.iter().filter_map(|rr| match &rr.rdata {
                    RData::SOA(soa) => Some(rr.ttl.min(soa.minimum).min(60)),
                    _ => None,
                }))
                .min()
                .filter(|&ttl| ttl > 0)
            {
                let mut net = self.network.lock().map_err(|_| invalid())?;
                if net.epoch != epoch {
                    return Err(ErrorKind::Interrupted.into());
                }
                let cache = &mut net.cache;
                if cache.len() >= CACHE_SIZE {
                    if let Some(k) = cache
                        .iter()
                        .min_by_key(|(_, v)| v.inserted)
                        .map(|(k, _)| k.clone())
                    {
                        cache.remove(&k);
                    }
                }
                cache.insert(
                    key,
                    Cached {
                        inserted: Instant::now(),
                        ttl: ttl.min(600),
                        data: bytes.clone(),
                    },
                );
            }
        }
        Ok(bytes)
    }

    pub async fn answer(&self, data: &[u8], tcp: bool, strict: bool) -> io::Result<Vec<u8>> {
        self.answer_with_limit(data, tcp, strict, 4096, None).await
    }

    // An answer as if this node's DNS had just given it (cached_exchange).
    #[cfg(test)]
    pub(crate) fn prime(&self, node: &crate::policy::Node, query: &[u8], answer: &[u8]) {
        let mut data = query.to_vec();
        data[..2].fill(0);
        let key = (cache_scope(Some(node), false).unwrap(), data);
        let cached = Cached {
            inserted: Instant::now(),
            ttl: 60,
            data: answer.to_vec(),
        };
        self.network.lock().unwrap().cache.insert(key, cached);
    }

    pub(crate) async fn answer_with_limit(
        &self,
        data: &[u8],
        tcp: bool,
        strict: bool,
        udp_limit: usize,
        policy: Option<&crate::policy::Policy>,
    ) -> io::Result<Vec<u8>> {
        let q = parse(data)?;
        if q.has_flags(Flags::RESPONSE) || !q.answers.is_empty() || !q.name_servers.is_empty() {
            return Err(invalid());
        }
        let question = &q.questions[0];
        let host = name(&question.qname.to_string()).map_err(|_| invalid())?;
        // MagicDNS has priority over fake IPs, AAAA filtering and upstream DNS.
        // The host's tsnet uses the hosted control plane (no custom suffixes).
        #[cfg(unix)]
        if let Some((id, lookup)) = self
            .magic_dns
            .filter(|_| host.ends_with(".ts.net") || !host.contains('.'))
        {
            let mut buf = vec![0u8; 4096];
            let n = lookup(
                id,
                data.as_ptr(),
                data.len() as i32,
                buf.as_mut_ptr(),
                buf.len() as i32,
            );
            if n != 0 {
                let Some(reply) = buf.get(..n as usize).filter(|b| valid_reply(&q, b)) else {
                    return encode(response(&q, RCODE::ServerFailure));
                };
                let limit = q
                    .opt()
                    .map_or(512, |o| o.udp_packet_size.clamp(512, 4096) as usize);
                if !tcp && reply.len() > limit.min(udp_limit) {
                    let mut out = response(&q, RCODE::NoError);
                    out.set_flags(Flags::TRUNCATION);
                    return encode(out);
                }
                buf.truncate(n as usize);
                return Ok(buf);
            }
        }
        if let Some(reply) = self.local(&q, &host)? {
            return Ok(reply);
        }
        let mut out = response(&q, RCODE::NoError);
        let strict = self.strict || strict || self.protected(&host, None);
        // smart_answer guards its own answers.
        let smart = self.mobile && self.pool.is_none() && self.secure.is_none() && policy.is_some();
        let raw = if smart {
            self.smart_answer(
                policy.ok_or_else(invalid)?,
                &host,
                data,
                routing::dns_flow(&host, strict),
            )
            .await
        } else if let Some(secure) = &self.secure {
            if strict && secure.node.is_none() {
                return encode(response(&q, RCODE::Refused));
            }
            match timeout(
                QUERY_TIMEOUT,
                Box::pin(secure.exchange(self.sockets(), data, None)),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(ErrorKind::TimedOut.into()),
            }
        } else {
            let (server, epoch) = self.server(&host)?;
            if strict || server.is_none() {
                return encode(response(&q, RCODE::Refused));
            }
            self.exchange(server, epoch, data.to_vec()).await
        };
        let bytes = match raw {
            Ok(b) => b,
            Err(_) => return encode(response(&q, RCODE::ServerFailure)),
        };
        if !smart {
            self.guard_answer(&host, &bytes);
        }
        let max = q
            .opt()
            .map_or(512, |o| o.udp_packet_size.clamp(512, 4096) as usize);
        if !tcp && bytes.len() > max.min(udp_limit) {
            out.set_flags(Flags::TRUNCATION);
            return encode(out);
        }
        Ok(bytes)
    }

    fn gateway(&self) -> bool {
        self.lan.is_some()
    }
    pub fn local_answer(&self, data: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let q = parse(data)?;
        if q.has_flags(Flags::RESPONSE) || !q.answers.is_empty() || !q.name_servers.is_empty() {
            return Err(invalid());
        }
        let host = name(&q.questions[0].qname.to_string()).map_err(|_| invalid())?;
        self.local(&q, &host)
    }

    fn local(&self, q: &Packet<'_>, host: &str) -> io::Result<Option<Vec<u8>>> {
        if host == "use-application-dns.net" {
            return encode(response(q, RCODE::NameError)).map(Some);
        }
        let question = &q.questions[0];
        let kind = question.qtype;
        let fake = self.pool.as_ref().is_some_and(|pool| !pool.suspended())
            && !self.filter.iter().any(|s| matches(host, s));
        let mut out = response(q, RCODE::NoError);
        let block_https = self
            .lan
            .as_ref()
            .map_or(self.filter_aaaa, |l| l.block_https);
        if (self.filter_aaaa && u16::from(kind) == 28)
            || (block_https && matches!(u16::from(kind), 64 | 65))
        {
            return encode(out).map(Some);
        }
        if let Some(ips) = self.hosts.get(host) {
            for &ip in ips {
                let record = match ip {
                    IpAddr::V4(v) if kind == TYPE::A.into() => RData::A(v.into()),
                    IpAddr::V6(v) if kind == TYPE::AAAA.into() => RData::AAAA(v.into()),
                    _ => continue,
                };
                out.answers.push(ResourceRecord::new(
                    question.qname.clone(),
                    CLASS::IN,
                    if self.gateway() { 30 } else { 1 },
                    record,
                ));
            }
            return encode(out).map(Some);
        }
        let ip = if fake && kind == TYPE::A.into() {
            self.pool.as_ref().and_then(|p| p.issue(host))
        } else if fake && matches!(u16::from(kind), 28 | 64 | 65) {
            return encode(out).map(Some);
        } else {
            return Ok(None);
        };
        let Some(ip) = ip else {
            return encode(response(q, RCODE::ServerFailure)).map(Some);
        };
        let record = RData::A(ip.into());
        out.answers.push(ResourceRecord::new(
            question.qname.clone(),
            CLASS::IN,
            1,
            record,
        ));
        encode(out).map(Some)
    }
}

fn valid_reply(query: &Packet<'_>, data: &[u8]) -> bool {
    parse(data).is_ok_and(|p| {
        p.id() == query.id()
            && p.has_flags(Flags::RESPONSE)
            && p.questions[0].qname == query.questions[0].qname
            && p.questions[0].qtype == query.questions[0].qtype
    })
}

// A real lookup can straddle the first network callback after a VPN restart.
// Re-read the current resolver once for a transient failure. A negative DNS
// answer, invalid input or a policy denial must never cause a second lookup.
async fn retry_direct_lookup<F, Fut>(mut lookup: F) -> io::Result<Vec<SocketAddr>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let deadline = tokio::time::Instant::now() + QUERY_TIMEOUT;
    match lookup().await {
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::Interrupted
                    | ErrorKind::WouldBlock
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::NetworkDown
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::TimedOut
                    | ErrorKind::InvalidData
                    | ErrorKind::Other
            ) =>
        {
            let pause = Duration::from_millis(80);
            if tokio::time::Instant::now() + pause >= deadline {
                return Err(e);
            }
            tokio::time::sleep(pause).await;
            tokio::time::timeout_at(deadline, lookup()).await?
        }
        result => result,
    }
}

/// How a resolver's plain DNS sockets are opened and resent.
#[derive(Clone, Copy)]
pub(crate) struct Plain<'a> {
    pub prep: &'a crate::platform::SocketPrep,
    /// `Resilience::udp_resend`.
    pub resend: Option<Duration>,
}

impl Plain<'static> {
    /// No core: unprepared sockets, no resend.
    #[cfg(test)]
    fn unbound() -> Self {
        Self {
            prep: crate::platform::SocketPrep::unbound(),
            resend: None,
        }
    }
}

async fn upstream(plain: Plain<'_>, server: SocketAddr, request: &[u8]) -> io::Result<Vec<u8>> {
    let prep = plain.prep;
    let query = parse(request)?;
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::from_std(prep.outbound_udp(bind, server)?)?;
    socket.connect(server).await?;
    socket.send(request).await?;
    let mut buf = vec![0; LIMIT + 1];
    // One retry on the same connected socket. Keep the original query ID,
    // response validation, DNS server and outer query deadline.
    let mut resend = plain
        .resend
        .map(|after| tokio::time::Instant::now() + after);
    loop {
        let n = if let Some(deadline) = resend {
            match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Ok(result) => result?,
                Err(_) => {
                    resend = None;
                    socket.send(request).await?;
                    continue;
                }
            }
        } else {
            socket.recv(&mut buf).await?
        };
        if n < 12 || buf[..2] != request[..2] || buf[2] & 0x80 == 0 {
            continue;
        }
        if buf[2] & 2 != 0 || n > LIMIT {
            break;
        }
        if valid_reply(&query, &buf[..n]) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
    tcp_upstream(prep, server, request).await
}
async fn tcp_upstream(
    prep: &crate::platform::SocketPrep,
    server: SocketAddr,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    let query = parse(request)?;
    let mut stream = wire::connect_tcp(prep, &[server]).await?;
    stream.write_u16(request.len() as u16).await?;
    stream.write_all(request).await?;
    let n = stream.read_u16().await? as usize;
    if !(12..=LIMIT).contains(&n) {
        return Err(invalid());
    }
    let mut buf = vec![0; n];
    stream.read_exact(&mut buf).await?;
    if !valid_reply(&query, &buf) || buf[2] & 2 != 0 {
        return Err(invalid());
    }
    Ok(buf)
}

pub async fn stream(
    io: impl AsyncRead + AsyncWrite + Unpin,
    state: &State,
    early: &[u8],
    strict: bool,
) -> io::Result<()> {
    stream_from(io, state, early, strict, None).await
}
async fn stream_from(
    io: impl AsyncRead + AsyncWrite + Unpin,
    state: &State,
    early: &[u8],
    strict: bool,
    peer: Option<SocketAddr>,
) -> io::Result<()> {
    let (reader, mut writer) = tokio::io::split(io);
    let mut reader = early.chain(reader);
    loop {
        timeout(Duration::from_secs(15), async {
            let n = reader.read_u16().await? as usize;
            if !(12..=LIMIT).contains(&n) {
                return Err(invalid());
            }
            let mut buf = vec![0; n];
            reader.read_exact(&mut buf).await?;
            state
                .meters
                .dns
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let policy = state.policy.read().map_err(|_| invalid())?.clone();
            if let Some(peer) = peer.filter(|_| policy.dns.gateway()) {
                let answer = policy.dns.gateway_answer(&policy, &buf, peer, true).await?;
                writer.write_u16(answer.len() as u16).await?;
                return writer.write_all(&answer).await;
            }
            let answer = policy
                .dns
                .answer_with_limit(&buf, true, strict, 4096, Some(&policy))
                .await?;
            writer.write_u16(answer.len() as u16).await?;
            writer.write_all(&answer).await
        })
        .await??;
    }
}

/// Where a resolver listens: a gateway where `gateway.listen` says (RR2),
/// other hosts on loopback `listenPort`; nowhere without either. A
/// `listenPort` given beside `gateway.listen` must name the same port.
fn listen_address(
    port: u16,
    gateway: Option<SocketAddr>,
    mixed: u16,
) -> Result<Option<SocketAddr>, String> {
    let listen = match gateway {
        Some(addr) if port != 0 && port != addr.port() => {
            return Err("DNS listenPort differs from gateway.listen".into());
        }
        Some(addr) => Some(addr),
        None => (port != 0).then_some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)),
    };
    if listen.is_some_and(|a| a.port() < 1024 || a.port() == mixed) {
        return Err("invalid DNS listen port".into());
    }
    Ok(listen)
}

// Keep the protocol-local backoff alive even under continuous traffic
// on the other transport. A persistent socket error must not spin.
#[derive(Default)]
struct ReceiveBackoff(Duration);
impl ReceiveBackoff {
    async fn accept<T>(&mut self, result: io::Result<T>) -> Option<T> {
        match result {
            Ok(packet) => {
                self.0 = Duration::ZERO;
                Some(packet)
            }
            Err(_) => {
                self.0 = (self.0 * 2).clamp(Duration::from_millis(50), Duration::from_secs(1));
                tokio::time::sleep(self.0).await;
                None
            }
        }
    }
}

pub fn start(rt: &tokio::runtime::Handle, state: Arc<State>) -> Result<(), String> {
    let (addr, gateway) = {
        let dns = state.resolver().map_err(|_| "DNS unavailable")?;
        match dns.listen {
            Some(addr) => (addr, dns.gateway()),
            None => return Ok(()),
        }
    };
    let _guard = rt.enter();
    let bind = || -> io::Result<_> {
        let tcp = sys::listener(addr)?;
        let udp = if addr.is_ipv6() && addr.ip().is_unspecified() {
            sys::wildcard(addr, socket2::Type::DGRAM)?.into()
        } else {
            std::net::UdpSocket::bind(addr)?
        };
        if gateway {
            let dns = state.resolver().map_err(io::Error::other)?;
            #[cfg(unix)]
            {
                dns.sockets().mark(&udp)?;
                dns.sockets().mark(&tcp)?;
            }
            // Each LAN query is answered from the address it reached.
            lan_udp::enable(&udp)?;
        }
        tcp.set_nonblocking(true)?;
        udp.set_nonblocking(true)?;
        Ok((
            TcpListener::from_std(tcp)?,
            Arc::new(UdpSocket::from_std(udp)?),
        ))
    };
    let (tcp, udp) = bind().map_err(|_| "DNS listen address unavailable")?;
    // A gateway's persistent TCP sessions must not consume the permits used
    // by dnsmasq and LAN datagrams. Other hosts keep one shared limit.
    let udp_slots = Arc::new(tokio::sync::Semaphore::new(64));
    let tcp_slots = if gateway {
        Arc::new(tokio::sync::Semaphore::new(64))
    } else {
        udp_slots.clone()
    };
    // Separate tasks: a failed accept must not suspend datagrams,
    // and recv must retry even if nobody ever opens a TCP connection.
    let tcp_state = state.clone();
    rt.spawn(async move {
        let mut retry = ReceiveBackoff::default();
        loop {
            let Some((s, peer)) = retry.accept(tcp.accept().await).await else {
                continue;
            };
            if let Ok(permit) = tcp_slots.clone().try_acquire_owned() {
                let state = tcp_state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = stream_from(s, &state, &[], false, Some(peer)).await;
                });
            }
        }
    });
    rt.spawn(async move {
        let mut buf = vec![0; 4097];
        let mut retry = ReceiveBackoff::default();
        loop {
            let result = lan_udp::recv(&udp, &mut buf, gateway).await;
            let Some((n, peer, local)) = retry.accept(result).await else {
                continue;
            };
            if n == buf.len() {
                continue;
            }
            if let (Ok(permit), Ok(policy)) = (
                udp_slots.clone().try_acquire_owned(),
                state.policy.read().map(|p| p.clone()),
            ) {
                state
                    .meters
                    .dns
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let data = buf[..n].to_vec();
                let udp = udp.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let answer = if policy.dns.gateway() {
                        policy.dns.gateway_answer(&policy, &data, peer, false).await
                    } else {
                        policy.dns.answer(&data, false, false).await
                    };
                    if let Ok(out) = answer {
                        let _ = lan_udp::send(&udp, &out, peer, local).await;
                    }
                });
            }
        }
    });
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecureConfig {
    #[serde(rename = "type")]
    kind: String,
    address: SocketAddr,
    server_name: String,
    #[serde(default)]
    ca_der: String,
    #[serde(default)]
    via: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

// A pooled stream is owned by exactly one request or by this list. It
// never crosses policy publications, network epochs or proxy identities.
struct Idle {
    address: SocketAddr,
    node: String,
    stream: crate::secure::Stream,
    _guard: Option<crate::relay::RelayTask>,
    until: Instant,
}

const IDLE_LIMIT: Duration = Duration::from_secs(20);

impl Resolver {
    fn store_idle(&self, epoch: u64, mut idle: Idle) {
        let Ok(mut net) = self.network.lock() else {
            return;
        };
        if epoch != net.epoch || net.idle.len() >= 4 {
            return;
        }
        idle.until = Instant::now() + IDLE_LIMIT;
        net.idle.push(idle);
        if net.reaping {
            return;
        }
        net.reaping = true;
        let weak = Arc::downgrade(&self.network);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(IDLE_LIMIT).await;
                let Some(network) = weak.upgrade() else {
                    return;
                };
                let Ok(mut net) = network.lock() else { return };
                net.idle.retain(|idle| idle.until > Instant::now());
                if net.idle.is_empty() {
                    net.reaping = false;
                    return;
                }
            }
        });
    }
}

struct Secure {
    address: SocketAddr,
    node: Option<crate::policy::Exit>,
    tls: (
        tokio_rustls::TlsConnector,
        tokio_rustls::rustls::pki_types::ServerName<'static>,
    ),
    http: Option<(String, String)>,
}

impl Secure {
    fn compile(
        c: SecureConfig,
        exits: &HashMap<String, crate::policy::Exit>,
        mixed: u16,
        listen: u16,
    ) -> Result<Self, String> {
        let address = c.address;
        if address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || address.ip().is_loopback() && [mixed, listen].contains(&address.port())
        {
            return Err("invalid secure DNS address".into());
        }
        let node = match c.via {
            None => None,
            Some(v) => match exits.get(&v) {
                Some(exit) if matches!(exit.selected(), crate::policy::Exit::Proxy(_)) => {
                    Some(exit.clone())
                }
                _ => return Err("secure DNS via must select a proxy".into()),
            },
        };
        let server = name(&c.server_name)?;
        let tls = crate::secure::tls_client(&server, &c.ca_der)?;
        let http = match c.kind.as_str() {
            "dot" if c.path.is_none() => None,
            "doh" => {
                let path = c.path.unwrap_or_else(|| "/dns-query".into());
                if !path.starts_with('/')
                    || path.len() > 1024
                    || !path.bytes().all(|c| c.is_ascii_graphic())
                {
                    return Err("invalid DoH path".into());
                }
                let authority = if address.port() == 443 {
                    server
                } else {
                    format!("{server}:{}", address.port())
                };
                Some((authority, path))
            }
            _ => return Err("unknown secure DNS transport".into()),
        };
        Ok(Self {
            address,
            node,
            tls,
            http,
        })
    }

    /// `prep` prepares the sockets this exchange dials.
    async fn exchange(
        &self,
        prep: &crate::platform::SocketPrep,
        data: &[u8],
        scoped: Option<(&Resolver, u64)>,
    ) -> io::Result<Vec<u8>> {
        // Only the two native DoH endpoints use persistent HTTP/1.1. A
        // chain's entry may change at any time, so never pool its sockets.
        let pool = scoped.and_then(|(dns, epoch)| match &self.node {
            Some(crate::policy::Exit::Proxy(node)) if node.entry.get().is_none() => {
                Some((dns, epoch, &node.name))
            }
            _ => None,
        });
        if let Some((dns, epoch, name)) = pool {
            let reused = {
                let mut net = dns.network.lock().map_err(|_| invalid())?;
                if epoch != net.epoch {
                    return Err(ErrorKind::Interrupted.into());
                }
                net.idle.retain(|idle| idle.until > Instant::now());
                net.idle
                    .iter()
                    .position(|idle| idle.address == self.address && idle.node == *name)
                    .map(|i| net.idle.swap_remove(i))
            };
            if let Some(mut idle) = reused {
                if let Ok(answer) = self.request(data, &mut idle.stream, true).await {
                    dns.store_idle(epoch, idle);
                    return Ok(answer);
                }
                // A peer may close a keep-alive socket at any point.
            }
        }
        let mut task = None;
        let io: crate::secure::Stream = if let Some(exit) = &self.node {
            let crate::policy::Exit::Proxy(n) = exit.selected() else {
                return Err(ErrorKind::PermissionDenied.into());
            };
            // Only the proxy's own hostname is eligible for bootstrap.
            let remote = wire::bootstrap(
                n,
                &self.address.ip().to_string(),
                self.address.port(),
                scoped.map(|(dns, _)| dns),
                prep,
            )
            .await?;
            let (client, guard) = crate::relay::local_stream(remote);
            task = Some(guard);
            Box::new(client)
        } else {
            Box::new(wire::connect_tcp(prep, &[self.address]).await?)
        };
        let mut stream: crate::secure::Stream =
            Box::new(self.tls.0.connect(self.tls.1.clone(), io).await?);
        let answer = self.request(data, &mut stream, pool.is_some()).await?;
        if let Some((dns, epoch, name)) = pool {
            dns.store_idle(
                epoch,
                Idle {
                    address: self.address,
                    node: name.clone(),
                    stream,
                    _guard: task,
                    until: Instant::now(),
                },
            );
        }
        Ok(answer)
    }

    async fn request(
        &self,
        data: &[u8],
        s: &mut crate::secure::Stream,
        reuse: bool,
    ) -> io::Result<Vec<u8>> {
        let answer = if let Some((authority, path)) = &self.http {
            let connection = if reuse { "keep-alive" } else { "close" };
            let header=format!("POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n",data.len());
            s.write_all(header.as_bytes()).await?;
            s.write_all(data).await?;
            s.flush().await?;
            crate::subscription::response(s, LIMIT, true).await?
        } else {
            s.write_u16(data.len() as u16).await?;
            s.write_all(data).await?;
            s.flush().await?;
            let n = usize::from(s.read_u16().await?);
            if !(12..=LIMIT).contains(&n) {
                return Err(invalid());
            }
            let mut out = vec![0; n];
            s.read_exact(&mut out).await?;
            out
        };
        let q = parse(data)?;
        let a = parse(&answer)?;
        if a.id() != q.id()
            || !a.has_flags(Flags::RESPONSE)
            || a.has_flags(Flags::TRUNCATION)
            || a.questions[0].qtype != q.questions[0].qtype
            || a.questions[0].qname != q.questions[0].qname
        {
            return Err(invalid());
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    #[test]
    fn virtual_direct_requires_current_server_and_matching_a_without_remapping() {
        let config = r#"{"version":1,"dns":{"desktopDNS":true,"fakeIpRange":"198.18.0.1/16"},"rules":"MATCH,DIRECT"}"#;
        let core = crate::Core::start(config).unwrap();
        let dns = core.state.resolver().unwrap();
        let addr = dns.pool.as_ref().unwrap().issue("cached.test").unwrap();
        let ip = IpAddr::V4(addr);
        let server = "198.18.4.7".parse().unwrap();
        let host = "public.test";
        assert_eq!(dns.tunnel_resolver(host, ip), None);
        dns.set_system_resolvers(vec![server, "192.0.2.1".parse().unwrap()], 3);
        assert_eq!(dns.tunnel_resolver(host, ip), Some(server));
        assert_eq!(dns.tunnel_resolver(host, server), None);
        assert_eq!(dns.tunnel_resolver("nas.home.arpa", ip), None);
        assert_eq!(
            dns.tunnel_resolver(host, "198.19.1.9".parse().unwrap()),
            None
        );
        let mut answer = Packet::new_reply(12);
        answer.answers.push(ResourceRecord::new(
            Name::new(host).unwrap(),
            CLASS::IN,
            1,
            RData::A(addr.into()),
        ));
        assert!(Resolver::confirms_a(&answer, host, ip));
        assert!(!Resolver::confirms_a(&answer, "other.test", ip));
        assert!(!Resolver::confirms_a(&answer, host, server));
        dns.set_system_resolvers(vec![server, "198.18.1.2".parse().unwrap()], 3);
        assert_eq!(dns.tunnel_resolver(host, ip), None);
        dns.set_system_resolvers(vec![], 0);
        assert_eq!(dns.tunnel_resolver(host, ip), None);
        assert!(!dns.valid_hint(ip));
        assert_eq!(
            dns.restore(&ip.to_string()).unwrap().as_deref(),
            Some("cached.test")
        );
    }

    #[tokio::test]
    async fn dns_receiver_retries_independently_and_yields_on_error() {
        use futures_util::FutureExt;
        let mut recovering = ReceiveBackoff::default();
        let mut healthy = ReceiveBackoff::default();
        // The other transport need not send any traffic to trigger retry.
        let mut events = [
            Err(ErrorKind::ConnectionReset.into()),
            Err(ErrorKind::Interrupted.into()),
            Ok(42),
        ]
        .into_iter();
        let serve = async {
            loop {
                if let Some(n) = recovering.accept(events.next().unwrap()).await {
                    return n;
                }
            }
        };
        tokio::pin!(serve);
        assert!(serve.as_mut().now_or_never().is_none());
        // The healthy protocol can still deliver during the backoff.
        assert_eq!(healthy.accept(Ok(21)).now_or_never(), Some(Some(21)));
        assert_eq!(timeout(Duration::from_secs(2), serve).await.unwrap(), 42);
    }

    #[tokio::test]
    async fn android_direct_retry_is_bounded_and_respects_negative_answers() {
        let mut calls = 0;
        let ok = retry_direct_lookup(|| {
            calls += 1;
            std::future::ready(if calls == 1 {
                Err(ErrorKind::Interrupted.into())
            } else {
                Ok(vec!["192.0.2.1:443".parse().unwrap()])
            })
        })
        .await
        .unwrap();
        assert_eq!((calls, ok.len()), (2, 1));
        for (kind, count) in [
            (ErrorKind::NotFound, 1),
            (ErrorKind::PermissionDenied, 1),
            (ErrorKind::TimedOut, 2),
        ] {
            calls = 0;
            let err = retry_direct_lookup(|| {
                calls += 1;
                std::future::ready(Err(kind.into()))
            })
            .await
            .unwrap_err();
            assert_eq!((calls, err.kind()), (count, kind));
        }
    }

    #[tokio::test]
    async fn android_udp_recovers_when_first_query_is_lost() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut q = Packet::new_query(123);
        q.questions.push(Question::new(
            Name::new("retry.test").unwrap(),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        let raw = encode(q).unwrap();
        let receiver = async {
            let mut buf = [0; 512];
            let (n, client) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], raw.as_slice());
            let (n, retry) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(retry, client);
            assert_eq!(&buf[..n], raw.as_slice());
            let answer = encode(response(&parse(&raw).unwrap(), RCODE::NameError)).unwrap();
            server.send_to(&answer, client).await.unwrap();
        };
        let (bytes, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(
                upstream(
                    Plain {
                        resend: crate::platform::Platform::for_target(
                            crate::platform::Target::Android,
                        )
                        .resilience
                        .udp_resend,
                        ..Plain::unbound()
                    },
                    addr,
                    &raw
                ),
                receiver
            )
        })
        .await
        .unwrap();
        assert_eq!(parse(&bytes.unwrap()).unwrap().rcode(), RCODE::NameError);
    }

    // A DNS-only update (PL2 M4: `upstream` without `online` or `change`).
    #[test]
    fn network_refresh_keeps_policy_and_fake_ip_but_invalidates_dns_epoch() {
        let core = crate::Core::start(r#"{"version":1,"dns":{"upstream":"192.0.2.1:53","fakeIpRange":"198.18.0.1/16","tunServers":["198.18.0.2"]},"nodes":[{"type":"http","name":"node","server":"node.test","port":8080}],"groups":[{"name":"pick","type":"select","initial":"DIRECT","members":["DIRECT","node"]}],"rules":"MATCH,pick"}"#).unwrap();
        core.select("pick", "node").unwrap();
        let resolver = core.state.resolver().unwrap();
        let fake = resolver
            .pool
            .as_ref()
            .unwrap()
            .issue("sample.test")
            .unwrap();
        let (_, old) = resolver.server("node.test").unwrap();
        let change = |address| {
            core.control(&serde_json::json!({"op":"network","upstream":address}).to_string())
        };
        for invalid in ["198.18.0.2:53", "127.0.0.1:53", "[::]:53", "bad"] {
            assert!(change(invalid).is_err());
        }
        assert_eq!(resolver.server("node.test").unwrap().1, old);
        change("[2001:db8::1]:53").unwrap();
        let (server, epoch) = resolver.server("node.test").unwrap();
        assert_eq!(server.unwrap().to_string(), "[2001:db8::1]:53");
        assert_ne!(old, epoch);
        core.control(r#"{"op":"network","upstream":null}"#).unwrap();
        let (none, cleared) = resolver.server("node.test").unwrap();
        assert!(none.is_none());
        assert_ne!(epoch, cleared);
        assert!(Arc::ptr_eq(&resolver, &core.state.resolver().unwrap()));
        assert_eq!(
            resolver.restore(&fake.to_string()).unwrap().as_deref(),
            Some("sample.test")
        );
        assert_eq!(
            core.state.policy.read().unwrap().groups["pick"].status()["selected"],
            "node"
        );
    }
}
