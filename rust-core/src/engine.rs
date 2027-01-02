use crate::{
    metrics::relay,
    policy::{Exit, Flow, Policy},
    wire,
};
use std::{
    io,
    net::Ipv4Addr,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

const HANDSHAKE: Duration = Duration::from_secs(10);
const LIMIT: usize = 1024;

pub type OwnerHook = extern "C" fn(i32, *const u8, u16, *const u8, u16, usize) -> i32;
pub(crate) struct State {
    /// The instance's target defaults and host overrides (PL1), fixed at start.
    pub platform: crate::platform::Platform,
    pub network: tokio::sync::watch::Sender<bool>,
    // Survives watch updates coalescing a path change with a sleep/wake.
    pub probe_path: std::sync::atomic::AtomicU64,
    pub desktop: Option<crate::desktop::Desktop>,
    /// The host's saved manual choices (PL2-M1), when it gave a store.
    pub(crate) selections: std::sync::OnceLock<crate::selections::Selections>,
    probes: std::sync::Mutex<tokio::task::JoinSet<()>>,
    pub source_path: std::sync::OnceLock<std::path::PathBuf>,
    pub book: Arc<crate::control::Book>,
    pub owner: RwLock<Option<OwnerHook>>,
    pub meters: Arc<crate::metrics::Metrics>,
    pub dns_slots: Arc<Semaphore>,
    pub tun_pressure: tokio::sync::watch::Sender<u8>,
    pub udp_slots: Arc<Semaphore>,
    udp_limit: usize,
    /// The gateway host behind the controller (RR2), when one is attached.
    pub(crate) gateway: std::sync::OnceLock<Box<dyn crate::gateway::Controller>>,
    pub reload: tokio::sync::watch::Sender<()>,
    pub rule_home: std::sync::OnceLock<std::path::PathBuf>,
    /// The host's subscription and rule sources, when the core owns them
    /// (PL2-M3): the router's configuration, or `sources::Host`.
    pub(crate) sources: std::sync::OnceLock<Arc<dyn crate::sources::Driver>>,
    /// Today's traffic, once the host gave its directory (PL2-M2).
    pub(crate) traffic: std::sync::OnceLock<Arc<crate::traffic::Ledger>>,
    pub udp_epoch: std::sync::atomic::AtomicU64,
    pub policy: RwLock<Arc<Policy>>,
    pub(crate) slots: Arc<Semaphore>,
    flow_limit: usize,
    pub(crate) sniff_skips: crate::sniff::Skips,
}

// Own the flow metadata across DNS and sniffing. Candidate checks and the
// eventual route must see the same identity and policy snapshot.
struct Decision {
    policy: Arc<Policy>,
    meters: Arc<crate::metrics::Metrics>,
    process: String,
    path: String,
    user: String,
    port: u16,
    udp: bool,
    source: Option<std::net::SocketAddr>,
    in_port: Option<u16>,
    kind: &'static str,
    in_name: &'static str,
    strict: bool,
}

impl Decision {
    fn flow<'a>(&'a self, host: &'a str) -> Flow<'a> {
        Flow {
            host,
            port: self.port,
            udp: self.udp,
            source: self.source,
            in_port: self.in_port,
            kind: self.kind,
            in_name: self.in_name,
            strict: self.strict,
            process: &self.process,
            path: &self.path,
            user: &self.user,
        }
    }

    fn route(&self, host: &str, ip: Option<std::net::IpAddr>, own: bool) -> crate::policy::Route {
        let flow = self.flow(host);
        if let Some(reason) = self.policy.gateway_direct(&flow, ip) {
            return (Exit::Direct, reason.into(), None);
        }
        let route = match ip.filter(|_| own) {
            Some(ip) => self.policy.routed_at(&flow, Some(ip)),
            None => self.policy.routed(&flow, Some(ip)),
        };
        if matches!(route.0, Exit::Reject | Exit::StrictDenied) {
            self.meters
                .rejected
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        route
    }
}

pub(crate) struct Plan {
    pub trace: crate::control::Trace,
    pub entry: Option<Arc<crate::policy::Node>>,
    pub automatic: Option<Arc<crate::group::Group>>,
    pub rule: String,
    pub direct_addresses: Vec<std::net::SocketAddr>,
    decide: Option<Box<Decision>>,
    by_name: Option<Box<Decision>>,
    pub host: String,
    // The address the app opened a sniffed flow with. DIRECT dials it first
    // and resolves host only when it does not connect (SN1).
    pub app_addr: Option<std::net::IpAddr>,
    pub exit: Exit,
    pub dns: Arc<crate::dns::Resolver>,
    pub fake: bool,
    pub strict: bool,
    // A router client chose this address itself: DIRECT never swaps it for
    // another answer of the name, which no IP rule has judged.
    pub(crate) pinned: bool,
    // The unique name the router's DNS answered with this address. It
    // decides the flow when the first bytes carry no name (no SNI).
    reverse: Option<String>,
}

impl Plan {
    pub(crate) fn wants_name(&self) -> bool {
        self.by_name.is_some()
    }

    // Read the name from the first bytes of a flow the app opened by address
    // and decide the route again with it, as the Go dispatcher does before it
    // matches. The bytes read are returned for the exit to send first; None
    // when the flow was closed meanwhile, and then nothing may be dialled.
    pub(crate) async fn sniff(
        &mut self,
        io: &mut (impl tokio::io::AsyncRead + Unpin),
        port: u16,
        skips: &crate::sniff::Skips,
    ) -> Option<Vec<u8>> {
        let Some(decide) = self.by_name.take() else {
            return Some(Vec::new());
        };
        let Ok(ip) = self.host.parse::<std::net::IpAddr>() else {
            return Some(Vec::new());
        };
        let live = self.trace.live.clone();
        let (name, data) = tokio::select! {
            biased;
            _ = live.cancelled() => return None,
            read = crate::sniff::read(io, (ip, port).into(), skips) => read?,
        };
        match name {
            Some(name) => self.use_name(&decide, &name, ip, false),
            // No SNI on a router flow: the name the router's DNS gave this
            // address decides, as for a port that cannot be sniffed.
            None if self.reverse.is_some() => {
                let name = self.reverse.take().unwrap_or_default();
                self.use_name(&decide, &name, ip, true);
            }
            // No name: the decision by address stands. Taking it again here
            // counts a block once, whichever way the flow was decided.
            None => {
                let host = self.host.clone();
                self.finish_lookup(decide.route(&host, Some(ip), false));
            }
        }
        Some(data)
    }

    // Domain rules see the name, IP rules the app's own address (never a
    // lookup of the name). Proxy exits get the name; DIRECT dials the app's
    // address first.
    // `own`: the name is only a hint for the address (a DNS reverse record),
    // so IP rules, no-resolve ones included, still judge that address. A
    // sniffed name replaces the address as in Go (Meta.IP is cleared).
    fn use_name(&mut self, decide: &Decision, name: &str, ip: std::net::IpAddr, own: bool) {
        self.trace.set_domain(name);
        self.finish_lookup(decide.route(name, Some(ip), own));
        self.host = name.to_owned();
        self.app_addr = Some(ip);
    }

    fn finish_lookup(&mut self, (exit, rule, automatic): crate::policy::Route) {
        self.entry = if let Exit::Proxy(n) = &exit {
            n.entry_node().ok().flatten()
        } else {
            None
        };
        self.trace.decide(&exit, self.entry.as_deref(), &rule);
        self.rule = rule;
        self.automatic = automatic;
        self.exit = exit;
    }

    pub(crate) fn use_hint(&mut self, ip: std::net::IpAddr) {
        let ip = ip.to_canonical();
        if !self.dns.valid_hint(ip) || self.fake || self.strict {
            return;
        }
        if self.decide.is_none()
            && matches!(self.exit, Exit::Direct)
            && !crate::sniff::skips_address(ip)
            && self.dns.prefer_domestic(&self.host)
        {
            self.app_addr = Some(ip);
            return;
        }
        if self.decide.as_ref().is_some_and(|d| {
            d.udp
                && d.port != 53
                && d.in_name == "native"
                && d.policy.country_match(&d.flow(&self.host), Some(ip))
        }) {
            // Delay a provisional UDP hint until the same check as a TCP lookup.
            self.app_addr = Some(ip);
            return;
        }
        if let Some(decide) = self.decide.take() {
            self.finish_lookup(decide.route(&self.host, Some(ip), false));
        }
        if matches!(self.exit, Exit::Direct) {
            self.host = ip.to_string();
        }
    }
    pub async fn resolve(mut self, port: u16) -> io::Result<Self> {
        if let Some(decide) = self.decide.take() {
            let flow = Flow {
                port,
                ..decide.flow(&self.host)
            };
            let addresses = Box::pin(self.dns.route_addresses(
                &decide.policy,
                &flow,
                self.app_addr.take(),
            ))
            .await;
            let ip = addresses.first().map(|a| a.ip());
            self.finish_lookup(decide.route(&self.host, ip, false));
            // Check every alternate against the same policy snapshot. Never
            // send to an unchecked address or perform a second lookup.
            if matches!(self.exit, Exit::Direct) {
                let Some(ip) = ip else {
                    self.trace.fail("dns");
                    return Err(io::ErrorKind::NotFound.into());
                };
                let flow = decide.flow(&self.host);
                self.direct_addresses = addresses
                    .into_iter()
                    .take(16)
                    .filter(|a| {
                        a.ip() == ip
                            || matches!(
                                decide.policy.recheck(&flow, Some(Some(a.ip()))),
                                Exit::Direct
                            )
                    })
                    .collect();
                self.host = ip.to_string();
            }
        }
        if matches!(&self.exit, Exit::Proxy(n) if n.entry.get().is_some() && self.entry.is_none()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(self)
    }
}

// Both the system handoff and the real dial must agree on when the
// address is provisional. The first bytes can still change the route.
fn sniffable(f: &Flow<'_>, dns: &crate::dns::Resolver) -> bool {
    !f.udp
        && f.transparent()
        // The router's SOCKS inbound dials without reading first bytes, so
        // its address flows take the DNS reverse name at planning instead.
        && f.in_name != "router-socks"
        && crate::sniff::port(f.port)
        && f.host.parse().is_ok_and(|ip: std::net::IpAddr| {
            dns.real_address(ip.to_canonical()) && !crate::sniff::skips_address(ip)
        })
}

// Mirror the local destinations already handled by the macOS TCP host.
// Literal addresses only; never override tailnet routes, DNS, or fake IPs.
fn desktop_lan(ip: std::net::IpAddr) -> bool {
    crate::builtin::lan_range(ip).is_some()
}

impl State {
    // A network or owner change invalidates every UDP socket. Policy
    // updates use the same wakeup but only invalidate changed paths.
    pub fn reset_udp(&self) {
        self.udp_epoch
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        self.reload.send_replace(());
    }

    pub fn resolver(&self) -> io::Result<Arc<crate::dns::Resolver>> {
        Ok(self
            .policy
            .read()
            .map_err(|_| io::ErrorKind::PermissionDenied)?
            .dns
            .clone())
    }

    pub fn plan(&self, f: Flow) -> io::Result<Plan> {
        self.plan_with_override(f, false)
    }
    pub fn plan_with_override(&self, f: Flow, direct: bool) -> io::Result<Plan> {
        let mut forced = false;
        if f.in_name == "tun" {
            let callback = *self
                .owner
                .read()
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            if let Some(cb) = callback {
                let src = f.source.ok_or(io::ErrorKind::InvalidData)?;
                let dest = f
                    .host
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                let proto = if f.udp { 17 } else { 6 };
                let decision = match (src.ip(), dest) {
                    (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => cb(
                        proto,
                        a.octets().as_ptr(),
                        src.port(),
                        b.octets().as_ptr(),
                        f.port,
                        4,
                    ),
                    (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => cb(
                        proto,
                        a.octets().as_ptr(),
                        src.port(),
                        b.octets().as_ptr(),
                        f.port,
                        16,
                    ),
                    _ => -1,
                };
                match decision {
                    0 => {}
                    1 => forced = true,
                    _ => {
                        self.meters
                            .rejected
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
            }
        }
        let policy = self
            .policy
            .read()
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let f = policy.identify(f)?;
        let dns = policy.dns.clone();
        #[cfg(unix)]
        let tail = policy.tailnet.is_some() && f.host.parse().is_ok_and(crate::tailnet::contains);
        #[cfg(not(unix))]
        let tail = false;
        if !tail && dns.intercept(f.host, f.port) {
            let trace = self.book.begin(&f, f.host);
            trace.decide(&Exit::Dns, None, "DNS");
            trace.ready();
            return Ok(Plan {
                trace,
                entry: None,
                automatic: None,
                rule: "DNS".into(),
                direct_addresses: Vec::new(),
                decide: None,
                by_name: None,
                exit: Exit::Dns,
                host: f.host.to_owned(),
                app_addr: None,
                dns,
                fake: false,
                strict: f.strict || forced,
                pinned: false,
                reverse: None,
            });
        }
        let restored = dns.restore(f.host)?;
        // A DNS association can recover proxy names for ordinary TUN
        // flows, but cannot undo a block or turn a proxy into DIRECT.
        let remembered = if (f.in_name == "tun" || f.router())
            && !tail
            && !forced
            && !direct
            && !sniffable(&f, &dns)
        {
            dns.remembered(f.host)
        } else {
            None
        };
        let mut host = restored.as_deref().unwrap_or(f.host);
        let mapped = remembered.as_deref().filter(|_| f.router());
        let original_ip = mapped.and_then(|_| f.host.parse().ok());
        if let Some(name) = mapped {
            host = name;
        }
        let gateway_direct = policy.gateway_direct(&Flow { host, ..f }, original_ip);
        let strict = f.strict || forced;
        let mut rule = String::new();
        let mut automatic = None;
        let exit = if tail {
            rule = "IP-CIDR,Tailscale".into();
            policy.routed(&f, None).0
        } else if self.desktop.is_some()
            && f.in_name == "native"
            && f.udp
            && !direct
            && f.port != 53
            && restored.is_none()
            && host
                .parse()
                .is_ok_and(|ip| desktop_lan(ip) && !dns.protected("", Some(ip)))
            && !matches!(policy.routed(&f, None).0, Exit::Reject)
        {
            rule = "IP-CIDR,本地网络".into();
            Exit::Direct
        } else if direct {
            // Hosts may explicitly bypass routing only to restore an address
            // that this instance issued for a flow the platform sent DIRECT.
            // One macOS socket can send to both a fake and a real address.
            // The initial override only applies to a direct app's UDP flow.
            if strict || (restored.is_none() && !f.udp) || !policy.allows_direct(host) {
                Exit::StrictDenied
            } else {
                Exit::Direct
            }
        } else if let Some((lan, line)) = forced
            .then(|| policy.local_network(&Flow { host, ..f }))
            .flatten()
        {
            // An app forced to a proxy still reaches the local network
            // directly: no app or policy rule overrides it (owner, 2026-12-17).
            rule = line;
            lan
        } else if forced {
            match policy
                .groups
                .get(crate::defaults::SELECT)
                .map(|g| g.exit().choice(f.udp))
            {
                Some((Exit::Proxy(n), group)) => {
                    automatic = group;
                    if let Some(g) = &automatic {
                        g.touch();
                    }
                    Exit::Proxy(n.clone())
                }
                _ => Exit::StrictDenied,
            }
        } else if let Some(reason) = gateway_direct {
            rule = reason.into();
            Exit::Direct
        } else {
            let mut result = policy.routed_at(&Flow { host, ..f }, original_ip);
            if let Some(name) = remembered.as_deref().filter(|_| !f.router()) {
                if !matches!(result.0, Exit::Reject | Exit::StrictDenied) {
                    let named = policy.routed(&Flow { host: name, ..f }, Some(f.host.parse().ok()));
                    if matches!(named.0, Exit::Reject | Exit::StrictDenied | Exit::Proxy(_)) {
                        host = name;
                        result = named;
                    }
                }
            }
            rule = result.1;
            automatic = result.2;
            result.0
        };
        // A TCP flow the app opened by address is decided again once its
        // first bytes name the destination (Go: CanSniffTCP). An owner
        // override, a host bypass, a fake IP and the local network or tailnet
        // keep the decision by address.
        let by_name = !tail
            && !forced
            && !direct
            && restored.is_none()
            && gateway_direct.is_none()
            && sniffable(&f, &dns);
        let reverse = if by_name && f.router() {
            dns.remembered(f.host)
        } else {
            None
        };
        if !by_name && matches!(exit, Exit::StrictDenied | Exit::Reject) {
            self.meters
                .rejected
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let mut trace = self.book.begin(&f, host);
        trace.mode = policy.mode;
        let entry = if let Exit::Proxy(n) = &exit {
            n.entry_node().ok().flatten()
        } else {
            None
        };
        trace.decide(&exit, entry.as_deref(), &rule);
        let mut decide: Option<Box<Decision>> = if by_name || matches!(exit, Exit::Lookup) {
            Some(Box::new(Decision {
                policy: policy.clone(),
                meters: self.meters.clone(),
                process: f.process.to_owned(),
                path: f.path.to_owned(),
                user: f.user.to_owned(),
                port: f.port,
                udp: f.udp,
                source: f.source,
                in_port: f.in_port,
                kind: f.kind,
                in_name: f.in_name,
                strict,
            }))
        } else {
            None
        };
        Ok(Plan {
            trace,
            entry,
            automatic,
            rule,
            direct_addresses: Vec::new(),
            by_name: if by_name { decide.take() } else { None },
            decide,
            host: host.to_owned(),
            app_addr: original_ip,
            exit,
            dns,
            fake: restored.is_some(),
            strict,
            pinned: f.router(),
            reverse,
        })
    }
}

pub struct Core {
    pub(crate) workers: Vec<crate::worker::Worker>,
    next: std::sync::atomic::AtomicUsize,
    inspections_stopped: tokio::sync::watch::Sender<bool>,
    pub(crate) state: Arc<State>,
    port: u16,
}

/// A stop writes today's traffic counted since the last write and closes
/// the ledger (PL2-M2).
impl Drop for Core {
    fn drop(&mut self) {
        self.state.close_traffic();
    }
}

impl Core {
    pub fn validate(config: &str) -> Result<(), String> {
        Policy::compile(config).map(|_| ())
    }
    /// Host memory pressure: 0 normal, 1 warning, 2 critical.
    pub fn tunnel_pressure(&self, level: u8) {
        self.state.tun_pressure.send_replace(level.min(2));
    }
    /// Where the DNS listener serves, if the configuration has one.
    pub fn dns_listen(&self) -> Option<std::net::SocketAddr> {
        self.state.resolver().ok().and_then(|dns| dns.listen)
    }

    pub fn start(json: &str) -> Result<Self, String> {
        Self::start_policy(Policy::compile(json)?, None)
    }
    /// Starts with another target's defaults instead of this build's: the
    /// conformance tests run every profile on one host.
    #[doc(hidden)]
    pub fn start_for(json: &str, platform: crate::platform::Platform) -> Result<Self, String> {
        Self::start_policy(Policy::compile_for(json, platform)?, None)
    }
    /// A host's cold start on its store, with another target's defaults
    /// (conformance tests): the first policy follows the renames remembered
    /// there (`Policy::compile_cold`), then the store keeps the selections.
    #[doc(hidden)]
    pub fn start_on_store(
        json: &str,
        platform: crate::platform::Platform,
        store: crate::sources::Store,
    ) -> Result<Self, String> {
        let core = Self::start_policy(Policy::compile_cold(json, &store, platform)?, None)?;
        core.attach_selections(store)?;
        Ok(core)
    }
    pub(crate) fn start_policy(
        policy: Policy,
        desktop: Option<crate::desktop::Desktop>,
    ) -> Result<Self, String> {
        Self::start_with_limits(policy, desktop, LIMIT, 2, 256)
    }
    pub(crate) fn start_with_limits(
        policy: Policy,
        desktop: Option<crate::desktop::Desktop>,
        flow_limit: usize,
        threads: usize,
        udp_limit: usize,
    ) -> Result<Self, String> {
        let port = policy.port;
        let chunk = policy.platform.budget.relay_chunk_bytes;
        let start = || crate::worker::Worker::start(chunk).map_err(|_| "runtime unavailable");
        let workers = (0..threads)
            .map(|_| start())
            .collect::<Result<Vec<_>, _>>()?;
        let state = Arc::new(State {
            platform: policy.platform,
            network: tokio::sync::watch::channel(true).0,
            probe_path: 0.into(),
            desktop,
            selections: Default::default(),
            probes: Default::default(),
            source_path: Default::default(),
            policy: RwLock::new(Arc::new(policy)),
            book: Default::default(),
            meters: Default::default(),
            owner: Default::default(),
            dns_slots: Arc::new(Semaphore::new(256)),
            tun_pressure: tokio::sync::watch::channel(0).0,
            udp_slots: Arc::new(Semaphore::new(udp_limit)),
            udp_limit,
            gateway: Default::default(),
            reload: tokio::sync::watch::channel(()).0,
            rule_home: Default::default(),
            sources: Default::default(),
            traffic: Default::default(),
            udp_epoch: Default::default(),
            slots: Arc::new(Semaphore::new(flow_limit)),
            flow_limit,
            sniff_skips: crate::sniff::Skips::new(),
        });
        workers[0].handle.spawn(state.book.clone().tick());
        crate::dns::start(&workers[0].handle, state.clone())?;
        if port != 0 {
            let bind = || -> io::Result<()> {
                let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
                socket.set_nonblocking(true)?;
                for w in &workers {
                    let _guard = w.handle.enter();
                    let listener = TcpListener::from_std(socket.try_clone()?)?;
                    w.handle.spawn(accept(listener, state.clone()));
                }
                Ok(())
            };
            bind().map_err(|_| "mixed port unavailable")?;
        }
        let probes = crate::group::schedule(
            &workers[0].handle,
            &state,
            &state.policy.read().map_err(|_| "lock unavailable")?.groups,
        );
        *state.probes.lock().unwrap() = probes;
        #[cfg(feature = "modules")]
        if let Some(modules) = &state
            .policy
            .read()
            .map_err(|_| "lock unavailable")?
            .http_modules
        {
            modules.start(&workers[0].handle, &state);
        }
        Ok(Self {
            workers,
            state,
            port,
            next: Default::default(),
            inspections_stopped: tokio::sync::watch::channel(false).0,
        })
    }

    pub fn apply(&self, json: &str) -> Result<(), String> {
        self.update_with(json, &|_| Ok(()))
    }
    /// A host's new configuration; `adjust` adds what the host attaches
    /// after compiling. With sources attached (PL2-M3) the core fills in
    /// their bodies first.
    pub(crate) fn update_with(
        &self,
        json: &str,
        adjust: &dyn Fn(&mut Policy) -> Result<(), String>,
    ) -> Result<(), String> {
        if let Some(host) = self.state.sources.get().and_then(|d| d.host()) {
            return host.apply(self, json, adjust);
        }
        let mut policy = self.compile_update(json)?;
        adjust(&mut policy)?;
        self.apply_policy(policy)
    }
    pub(crate) fn compile_update(&self, json: &str) -> Result<Policy, String> {
        let previous = self
            .state
            .policy
            .read()
            .map_err(|_| "lock unavailable")?
            .clone();
        Policy::compile_update(json, Some(&previous))
    }
    pub(crate) fn apply_policy(&self, p: Policy) -> Result<(), String> {
        self.state.publish(p, &self.workers[0].handle)
    }
    pub fn set_reload_path(&self, path: std::path::PathBuf) -> Result<(), String> {
        self.state
            .source_path
            .set(path)
            .map_err(|_| "reload path already set".into())
    }
}
impl State {
    pub fn publish(
        self: &Arc<Self>,
        mut next: Policy,
        runtime: &tokio::runtime::Handle,
    ) -> Result<(), String> {
        if let Some(home) = self.rule_home.get() {
            next.attach_rules(home);
        }
        let mut policy = self.policy.write().map_err(|_| "lock unavailable")?;
        if next.port != policy.port {
            return Err("restart required to change mixedPort".into());
        }

        Arc::get_mut(&mut next.dns)
            .ok_or("DNS already shared")?
            .keep_pool(&policy.dns)?;
        for (name, group) in &next.groups {
            if let Some(old) = policy.groups.get(name) {
                group.inherit(old, &next.subscriptions);
            }
        }
        // After the groups: a landing's entry group has its member back by now.
        for (name, node) in &next.nodes {
            if let Some(old) = policy.nodes.get(name).filter(|old| node.same_path(old)) {
                node.failures.store(
                    old.failures.load(std::sync::atomic::Ordering::Acquire),
                    std::sync::atomic::Ordering::Release,
                );
                *node.last_probe.lock().unwrap() = *old.last_probe.lock().unwrap();
            }
        }
        if let Some(s) = self.selections.get() {
            s.restore(&next, Some(&**policy));
        }
        let mut probes = self.probes.lock().map_err(|_| "lock unavailable")?;
        *probes = crate::group::schedule(runtime, self, &next.groups);
        #[cfg(feature = "modules")]
        if let Some(modules) = &next.http_modules {
            if let Some(old) = policy
                .http_modules
                .as_ref()
                .filter(|e| e.fingerprint == modules.fingerprint)
            {
                next.http_modules = Some(old.clone());
            } else {
                modules.start(runtime, self);
            }
        }
        self.book.close_removed(&policy, &next);
        if let Some(zone) = &next.time_zone {
            self.set_time_zone(zone.clone());
        }
        *policy = Arc::new(next);
        self.reload.send_replace(());
        Ok(())
    }
}
impl Core {
    pub fn set_owner_hook(&self, hook: Option<OwnerHook>) -> io::Result<()> {
        *self
            .state
            .owner
            .write()
            .map_err(|_| io::ErrorKind::PermissionDenied)? = hook;
        self.state.reset_udp();
        Ok(())
    }

    pub fn select(&self, group: &str, member: &str) -> Result<(), String> {
        self.state.select(group, member)
    }
}
/// Each group's current leaf, per network (TCP, UDP).
pub(crate) type Choices = std::collections::HashMap<(String, bool), String>;
pub(crate) fn choices(p: &Policy) -> Choices {
    let mut out = Choices::new();
    for (name, group) in &p.groups {
        for udp in [false, true] {
            let exit = if udp {
                group.udp_member()
            } else {
                group.exit()
            };
            let leaf = match exit.choice(udp).0 {
                Exit::Proxy(n) => &n.name,
                Exit::Direct => "DIRECT",
                Exit::Reject => "REJECT",
                _ => continue,
            };
            out.insert((name.clone(), udp), leaf.to_owned());
        }
    }
    out
}
impl State {
    /// Where a gateway is attached (RR2), a group whose leaf changed closes
    /// only the connections it carried there, as the Go router did; other
    /// hosts reload.
    pub(crate) fn follows_by_closing(&self) -> bool {
        self.gateway.get().is_some()
    }
    /// Closes the connections of every group whose leaf changed since `old`
    /// (`choices` before the change).
    pub(crate) fn retire_changes(&self, old: Choices, p: &Policy) {
        let new = choices(p);
        let changed: Choices = old
            .into_iter()
            .filter(|(key, leaf)| new.get(key).is_some_and(|n| n != leaf))
            .collect();
        if !changed.is_empty() {
            self.book.close_switches(&changed);
        }
    }
    pub fn select(&self, group: &str, member: &str) -> Result<(), String> {
        let p = self.policy.read().map_err(|_| "lock unavailable")?;
        let group = p.groups.get(group).ok_or("unknown group")?;
        self.switch(&p, |p| match self.selections.get() {
            Some(s) => s.select(group, member, p),
            None => group.select(member),
        })
    }
    /// Runs `choose` on the policy in effect, which answers whether a
    /// group's member changed, and lets the connections and the router
    /// follow a change.
    fn switch(
        &self,
        p: &Policy,
        choose: impl FnOnce(&Policy) -> Result<bool, String>,
    ) -> Result<(), String> {
        if self.follows_by_closing() {
            let old = choices(p);
            if choose(p)? {
                self.retire_changes(old, p);
            }
            return Ok(());
        }
        if choose(p)? {
            self.reload.send_replace(());
        }
        Ok(())
    }
    /// Saves a choice that cannot be applied now (PL2 D2): a host's choice
    /// made while the core was off whose group or member is missing. It
    /// replaces the choice the group is on, so a manual group goes to its
    /// default until the member is back, never stays on the older choice.
    pub(crate) fn keep_selection(&self, group: &str, member: &str) -> Result<(), String> {
        let p = self.policy.read().map_err(|_| "lock unavailable")?;
        if let Some(s) = self.selections.get() {
            s.keep(group, member, &p)?;
        }
        match p.groups.get(group).filter(|g| !g.automatic()) {
            Some(g) => self.switch(&p, |_| Ok(g.select_initial())),
            None => Ok(()),
        }
    }
}
impl Core {
    /// PL2-M1: the host's store for manual choices. They apply to the
    /// running policy now and to every later one; the host gives it once.
    /// An older `selections.v1.json` beside it is merged in and deleted.
    #[doc(hidden)]
    pub fn attach_selections(&self, store: crate::sources::Store) -> Result<(), String> {
        self.attach_selections_with(store, crate::selections::Legacy::Remove)
    }
    pub(crate) fn attach_selections_with(
        &self,
        store: crate::sources::Store,
        legacy: crate::selections::Legacy,
    ) -> Result<(), String> {
        let selections = crate::selections::Selections::open(store, legacy);
        let p = self.state.policy.read().map_err(|_| "lock unavailable")?;
        selections.restore(&p, None);
        self.state
            .selections
            .set(selections)
            .map_err(|_| "selections already attached".into())
    }
}
impl Core {
    pub(crate) fn stop_inspections(&self) {
        self.inspections_stopped.send_replace(true);
    }

    pub(crate) fn inspect<T>(&self, operation: impl std::future::Future<Output = T>) -> Option<T> {
        let mut stopped = self.inspections_stopped.subscribe();
        self.worker().block_on(async {
            tokio::select! {
                biased;
                _=stopped.wait_for(|v| *v)=>None,
                v=operation=>Some(v),
            }
        })
    }

    // BP1/BP2: the extension can only hand off a definitive DIRECT.
    // Never wait for an apply, restore a fake address or start a lookup.
    #[cfg(unix)]
    pub(crate) fn handoff_preview(
        &self,
        f: Flow,
        hint: Option<std::net::IpAddr>,
    ) -> Option<String> {
        wire::validate(f.host, f.port).ok()?;
        let policy = self.state.policy.try_read().ok()?.clone();
        let hint = hint.map(|a| a.to_canonical());
        if f.strict
            || sniffable(&f, &policy.dns)
            || (!f.udp
                && f.port != 53
                && !hint.is_some_and(crate::sniff::skips_address)
                && policy.dns.prefer_domestic(f.host))
            || hint.is_some_and(|ip| !policy.dns.valid_hint(ip))
            || f.host.parse().is_ok_and(|ip: std::net::IpAddr| {
                !policy.dns.real_address(ip.to_canonical()) || crate::tailnet::contains(ip)
            })
        {
            return None;
        }
        policy.preview(&f, hint.map(Some))
    }

    pub(crate) fn preview(&self, f: Flow, resolve: bool) -> Option<String> {
        self.preview_with_ip(f, resolve, None)
    }
    pub(crate) fn preview_with_ip(
        &self,
        f: Flow,
        resolve: bool,
        hint: Option<std::net::IpAddr>,
    ) -> Option<String> {
        wire::validate(f.host, f.port).ok()?;
        let policy = self.state.policy.read().ok()?.clone();
        let restored = policy.dns.restore(f.host).ok()?;
        let flow = Flow {
            host: restored.as_deref().unwrap_or(f.host),
            ..f
        };
        let hint = hint.map(|a| a.to_canonical());
        if let Some(ip) = hint {
            if restored.is_some() || !policy.dns.valid_hint(ip) {
                return None;
            }
        }
        let first = policy.preview(&flow, hint.map(Some));
        if first.is_some() || !resolve || tokio::runtime::Handle::try_current().is_ok() {
            return first;
        }
        let ip = self.inspect(async {
            timeout(
                Duration::from_secs(4),
                policy.dns.route_addresses(&policy, &flow, None),
            )
            .await
            .ok()?
            .first()
            .map(|a| a.ip())
        })?;
        policy.preview(&flow, Some(ip))
    }

    pub fn local_dns(&self, data: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let answer = self.state.resolver()?.local_answer(data)?;
        if answer.is_some() {
            self.state
                .meters
                .dns
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(answer)
    }

    pub fn probe(&self, name: &str) -> Option<crate::Probe> {
        let policy = self.state.policy.read().ok()?;
        Some(crate::Probe(
            policy.nodes.get(name)?.clone(),
            Some(policy.dns.clone()),
            self.state.platform.budget.probe_timeout,
            self.state
                .probe_path
                .load(std::sync::atomic::Ordering::Acquire),
        ))
    }

    pub fn clear_cache(&self, network_changed: bool) {
        if let Ok(dns) = self.state.resolver() {
            dns.clear_cache();
        }
        if network_changed {
            self.state.reset_udp();
        }
    }

    pub fn status(&self) -> Result<String, String> {
        self.state.status()
    }
}
impl State {
    pub fn status(&self) -> Result<String, String> {
        let p = self.policy.read().map_err(|_| "lock unavailable")?;
        let mut groups: Vec<_> = p.groups.values().collect();
        groups.sort_by_key(|g| &g.name);
        Ok(serde_json::json!({
            "traffic":self.meters.snapshot(),
            "chains":p.chains,
            "skippedNodes":p.skipped_nodes,
            "running":true,"mixedPort":p.port,
            "dnsPort":p.dns.port(),
            "activeTCP":self.meters.active_tcp.load(std::sync::atomic::Ordering::Relaxed),
            "activeFlows":self.flow_limit-self.slots.available_permits(),
            "activeDesktopDNS":256-self.dns_slots.available_permits(),
            "activeUdpRoutes":self.udp_limit-self.udp_slots.available_permits(),
            "groups":groups.iter().map(|g|g.status()).collect::<Vec<_>>()
        })
        .to_string())
    }
}
impl Core {
    pub fn port(&self) -> u16 {
        self.port
    }

    #[cfg(unix)]
    pub fn wait(&self, mut reload: impl FnMut()) -> io::Result<()> {
        use tokio::signal::unix::{signal, SignalKind};
        self.workers[0].handle.block_on(async {
            let mut hup = signal(SignalKind::hangup())?;
            let mut term = signal(SignalKind::terminate())?;
            let mut interrupt = signal(SignalKind::interrupt())?;
            loop {
                tokio::select! {
                    _=hup.recv()=>reload(),
                    _=term.recv()=>return Ok(()),
                    _=interrupt.recv()=>return Ok(()),
                }
            }
        })
    }

    pub fn tunnel(
        &self,
        mtu: usize,
        process: &str,
        path: &str,
        user: &str,
        strict: bool,
    ) -> io::Result<crate::Tunnel> {
        let id = crate::udp::Identity {
            native: None,
            process: process.to_owned(),
            path: path.to_owned(),
            user: user.to_owned(),
            direct: false,
            strict,
        };
        crate::Tunnel::start(self.worker(), self.state.clone(), mtu, id)
    }

    #[cfg(unix)]
    pub fn attach_fd(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
        mtu: usize,
        process: &str,
        user: &str,
        strict: bool,
    ) -> io::Result<crate::tun::Attached> {
        let identity = crate::udp::Identity {
            native: None,
            process: process.to_owned(),
            path: String::new(),
            user: user.to_owned(),
            direct: false,
            strict,
        };
        crate::tun::Attached::start(self.worker(), self.state.clone(), fd, mtu, identity)
    }

    pub(crate) fn worker(&self) -> &tokio::runtime::Handle {
        let num = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        &self.workers[num % self.workers.len()].handle
    }

    #[cfg(unix)]
    pub(crate) fn open_udp(
        &self,
        identity: crate::udp::Identity,
        options: crate::udp::NativeOptions,
    ) -> io::Result<std::os::unix::net::UnixDatagram> {
        let slot = self
            .state
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let rt = self.worker();
        let _guard = rt.enter();
        let (app, endpoint) = crate::udp::native_pair(options)?;
        let state = self.state.clone();
        rt.spawn(async move {
            let _slot = slot;
            let _ = crate::udp::forward(endpoint, None, identity, &state).await;
        });
        Ok(app)
    }

    // Like Rabbo's transparent TCP entry, return a blocking socketpair
    // immediately. Dial errors surface to the pump as EOF, never as DIRECT.
    #[cfg(unix)]
    pub(crate) fn open(
        &self,
        f: Flow,
        direct: bool,
        token: u64,
        source_port: u16,
        system_address: Option<std::net::IpAddr>,
        by_query: bool,
    ) -> io::Result<std::os::unix::net::UnixStream> {
        if !direct
            && f.port == 53
            && self.state.desktop.is_some()
            && !f.host.parse().is_ok_and(crate::tailnet::contains)
        {
            let dns = crate::dns::native::Query::new(&f, by_query)?;
            let slot = self
                .state
                .dns_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| io::ErrorKind::WouldBlock)?;
            let (app, peer) = native_stream_pair()?;
            peer.set_nonblocking(true)?;
            let rt = self.worker();
            let _guard = rt.enter();
            let peer = tokio::net::UnixStream::from_std(peer)?;
            let state = self.state.clone();
            let native = state.book.native(token, source_port);
            rt.spawn(async move {
                let _slot = slot;
                let dns = dns.tracked(&state, native);
                let _ = dns.stream(peer, &state).await;
            });
            return Ok(app);
        }
        if by_query {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        wire::validate(f.host, f.port)?;
        let port = f.port;
        let strict = f.strict;
        let hostname = f.host.parse::<std::net::IpAddr>().is_err();
        let mut plan = self.state.plan_with_override(f, direct).inspect_err(|_| {
            if self
                .state
                .resolver()
                .is_ok_and(|dns| dns.restore(f.host).is_err())
            {
                if let Some(native) = self.state.book.native(token, source_port) {
                    native.missing_fake();
                }
            }
        })?;
        // Keep the domain for rules, diagnostics and proxy handshakes. An OS
        // address may only replace a lookup, never grant a direct route.
        if hostname && !strict && !direct {
            if let Some(ip) = system_address.filter(|_| plan.dns.accepts_tcp_hint(&plan.host)) {
                plan.use_hint(ip);
            }
        }
        plan.trace
            .native(self.state.book.native(token, source_port));
        // An error here means the core cannot take the flow, and the host then
        // lets an app without strict mode out directly. A rule that blocks is
        // not that: the flow is taken and closed below like any refused dial.
        // Strict flows are closed by the host on any error.
        if matches!(plan.exit, Exit::StrictDenied) && !plan.wants_name() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let slot = self
            .state
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let (app, peer) = native_stream_pair()?;
        peer.set_nonblocking(true)?;
        let rt = self.worker();
        let _guard = rt.enter();
        let mut peer = tokio::net::UnixStream::from_std(peer)?;
        let state = self.state.clone();

        rt.spawn(async move {
            let _slot = slot;
            if matches!(plan.exit, Exit::Dns) {
                let _ = crate::dns::stream(peer, &state, &[], strict).await;
                return;
            }
            let mut plan = plan;
            let Some(early) = plan.sniff(&mut peer, port, &state.sniff_skips).await else {
                return;
            };
            let remote = tokio::select! {
                result=wire::dial(plan,port)=>result,
                _=native_hangup(&peer)=>return,
            };
            if let Ok(remote) = remote {
                let _ = relay(peer.split(), remote, early, &state.meters).await;
            }
        });
        Ok(app)
    }
}

// On Darwin POLLHUP also fires after shutdown(SHUT_WR). A zero-length
// send detects a closed reader without consuming or adding stream bytes.
// Apple sockets use SO_NOSIGPIPE. Use MSG_NOSIGNAL on other platforms.
#[cfg(unix)]
async fn native_hangup(peer: &tokio::net::UnixStream) {
    use std::os::fd::AsRawFd;
    let flags = crate::platform::sys::SEND_NOSIGNAL;
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        // SAFETY: peer owns the descriptor, and the empty slice lives through send.
        if unsafe { libc::send(peer.as_raw_fd(), b"".as_ptr().cast(), 0, flags) } < 0
            && matches!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
            )
        {
            return;
        }
    }
}

#[cfg(unix)]
fn native_stream_pair() -> io::Result<(
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
)> {
    let pair = std::os::unix::net::UnixStream::pair()?;
    for socket in [&pair.0, &pair.1] {
        crate::platform::sys::no_sigpipe(socket)?;
    }
    Ok(pair)
}

async fn accept(listener: TcpListener, state: Arc<State>) {
    loop {
        let Ok((s, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(slot) = state.slots.clone().try_acquire_owned() else {
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = handle(s, &state).await;
        });
    }
}

async fn handle(mut s: TcpStream, state: &Arc<State>) -> io::Result<()> {
    s.set_nodelay(true)?;
    let r = timeout(HANDSHAKE, wire::request(&mut s)).await??;
    #[cfg(feature = "modules")]
    if r.http || r.debug {
        return crate::http_modules::serve(s, state.clone(), r).await;
    }
    if r.udp {
        return crate::udp::associate(s, r, state).await;
    }
    let Ok(plan) = state.plan(Flow {
        udp: false,
        source: s.peer_addr().ok(),
        in_port: s.local_addr().ok().map(|a| a.port()),
        kind: if r.socks { "SOCKS5" } else { "HTTP" },
        in_name: "mixed",
        host: &r.host,
        port: r.port,
        user: "local-proxy",
        process: "本地代理",
        path: "",
        strict: false,
    }) else {
        return wire::reply(&mut s, r.socks, 2).await;
    };
    if matches!(plan.exit, Exit::Reject | Exit::StrictDenied) {
        return wire::reply(&mut s, r.socks, 2).await;
    }
    if matches!(plan.exit, Exit::Dns) {
        wire::reply(&mut s, r.socks, 0).await?;
        return crate::dns::stream(s, state, &r.early, false).await;
    }
    match wire::dial(plan, r.port).await {
        Ok(remote) => {
            wire::reply(&mut s, r.socks, 0).await?;
            relay(s.split(), remote, r.early, &state.meters).await
        }
        _ => wire::reply(&mut s, r.socks, 5).await,
    }
}

#[cfg(test)]
mod sniff_tests {
    use super::*;
    use crate::sniff::client_hello;
    use tokio::io::AsyncWriteExt;

    const CONFIG: &str = r#"{"version":1,"nodes":[{"type":"http","name":"node","server":"node.test","port":8080}],"rules":"IP-CIDR,203.0.113.77/32,REJECT,no-resolve\nIP-CIDR,203.0.113.66/32,REJECT\nDOMAIN-SUFFIX,douyinpic.com,DIRECT\nDOMAIN-SUFFIX,blocked.test,REJECT\nMATCH,node"}"#;

    fn strict(f: Flow<'_>) -> Flow<'_> {
        Flow { strict: true, ..f }
    }

    fn flow<'a>(host: &'a str, port: u16, in_name: &'static str, udp: bool) -> Flow<'a> {
        Flow {
            host,
            port,
            process: "",
            path: "",
            user: "",
            strict: false,
            udp,
            source: Some("10.7.0.2:50000".parse().unwrap()),
            in_port: None,
            kind: "TUNNEL",
            in_name,
        }
    }

    fn proxied(plan: &Plan) -> bool {
        matches!(&plan.exit, Exit::Proxy(n) if n.name == "node")
    }

    // The app's first bytes are written before the plan reads them. What the
    // sniff read plus what it left in the stream is all the app sent.
    async fn sniffed(c: &Core, host: &str, port: u16, first: &[u8]) -> Plan {
        sniffed_flow(c, flow(host, port, "tun", false), first).await
    }

    async fn sniffed_flow(c: &Core, f: Flow<'_>, first: &[u8]) -> Plan {
        let port = f.port;
        let mut plan = c.state.plan(f).unwrap();
        assert!(plan.wants_name());
        let (mut app, mut peer) = tokio::io::duplex(1 << 16);
        app.write_all(first).await.unwrap();
        drop(app);
        let mut sent = plan
            .sniff(&mut peer, port, &c.state.sniff_skips)
            .await
            .unwrap();
        tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut sent)
            .await
            .unwrap();
        assert_eq!(sent, first);
        plan
    }

    #[tokio::test]
    async fn router_inbound_preserves_sniffed_identity_and_strict_rules() {
        let c = Core::start(r#"{"version":1,"strictDestinations":{"domains":["strict.test"]},"rules":"AND,((IN-NAME,rabbo-strict),(DOMAIN,strict.test)),REJECT\nAND,((IN-NAME,rabbo),(DOMAIN,allowed.test)),DIRECT\nMATCH,DIRECT"}"#).unwrap();
        for name in ["redirect", "tproxy"] {
            let regular = flow("203.0.113.10", 443, name, false);
            let plan = sniffed_flow(&c, regular, &client_hello("allowed.test")).await;
            assert!(matches!(plan.exit, Exit::Direct));
            assert!(plan.rule.contains("IN-NAME,rabbo"));
            let plan = sniffed_flow(&c, regular, &client_hello("strict.test")).await;
            assert!(matches!(plan.exit, Exit::Reject));
            assert!(plan.rule.contains("IN-NAME,rabbo-strict"));
            let plan = sniffed_flow(&c, strict(regular), &client_hello("allowed.test")).await;
            assert!(matches!(plan.exit, Exit::StrictDenied));
        }
    }

    #[tokio::test]
    async fn an_address_flow_is_routed_by_the_name_it_carries() {
        let c = Core::start(CONFIG).unwrap();
        // By address alone the flow falls through to MATCH, as Douyin's
        // HTTPDNS image requests did.
        assert!(proxied(
            &c.state
                .plan(flow("203.0.113.10", 443, "tun", false))
                .unwrap()
        ));

        let plan = sniffed(
            &c,
            "203.0.113.10",
            443,
            &client_hello("p3-pc.douyinpic.com"),
        )
        .await;
        assert!(matches!(plan.exit, Exit::Direct));
        assert_eq!(plan.host, "p3-pc.douyinpic.com");
        assert_eq!(plan.app_addr, Some("203.0.113.10".parse().unwrap()));

        // A proxy exit gets the name, not the address.
        let get = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
        let plan = sniffed(&c, "203.0.113.10", 80, get).await;
        assert!(proxied(&plan));
        assert_eq!(plan.host, "www.example.com");

        let plan = sniffed(&c, "203.0.113.10", 443, &client_hello("a.blocked.test")).await;
        assert!(matches!(plan.exit, Exit::Reject));
        let plan = sniffed(&c, "203.0.113.10", 443, &client_hello("foo.blocked.test")).await;
        assert!(matches!(plan.exit, Exit::Reject));
        assert_eq!(
            c.state
                .meters
                .rejected
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
    }

    #[tokio::test]
    async fn strict_flows_keep_ip_rules_and_never_go_direct() {
        let c = Core::start(CONFIG).unwrap();
        let hello = client_hello("p3.douyinpic.com");
        // The app's address still meets the IP rule ahead of the name.
        let plan = sniffed_flow(&c, strict(flow("203.0.113.66", 443, "tun", false)), &hello).await;
        assert!(matches!(plan.exit, Exit::Reject));
        let plan = sniffed_flow(&c, strict(flow("203.0.113.10", 443, "tun", false)), &hello).await;
        assert!(matches!(plan.exit, Exit::StrictDenied));
        let plan = sniffed_flow(
            &c,
            strict(flow("203.0.113.10", 443, "tun", false)),
            &client_hello("www.example.com"),
        )
        .await;
        assert!(proxied(&plan));
    }

    #[tokio::test]
    async fn a_strict_destination_address_is_sniffed_but_never_dialled_direct() {
        let config = CONFIG.replace(
            r#""rules":"#,
            r#""strictDestinations":{"cidrs":["198.51.100.0/24"]},"rules":"#,
        );
        let c = Core::start(&config).unwrap();
        let plan = sniffed(&c, "198.51.100.7", 443, &client_hello("www.example.com")).await;
        assert!(proxied(&plan));
        let plan = sniffed(&c, "198.51.100.7", 443, &client_hello("p3.douyinpic.com")).await;
        assert!(matches!(plan.exit, Exit::StrictDenied));
    }

    #[tokio::test]
    async fn a_flow_closed_during_the_sniff_is_not_dialled() {
        let c = Core::start(CONFIG).unwrap();
        let mut plan = c
            .state
            .plan(flow("203.0.113.10", 443, "tun", false))
            .unwrap();
        let skips = &c.state.sniff_skips;
        assert!(plan
            .sniff(&mut tokio::io::empty(), 443, skips)
            .await
            .is_none());
        let mut plan = c
            .state
            .plan(flow("203.0.113.10", 443, "tun", false))
            .unwrap();
        let (_app, mut peer) = tokio::io::duplex(1024);
        let sniff = plan.sniff(&mut peer, 443, skips);
        tokio::pin!(sniff);
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut sniff)
            .await
            .is_err());
        c.state.book.close(None);
        assert_eq!(sniff.await, None);
    }

    #[test]
    fn a_reload_judges_a_sniffed_flow_by_its_name_and_address() {
        let c = Core::start(CONFIG).unwrap();
        let policy = c.state.policy.read().unwrap().clone();
        let named = |host| Flow {
            host,
            ..flow("", 443, "tun", false)
        };
        assert!(policy.explicitly_rejects(
            &named("a.blocked.test"),
            Some(Some("203.0.113.10".parse().unwrap()))
        ));
        assert!(!policy.explicitly_rejects(
            &named("p3.douyinpic.com"),
            Some(Some("203.0.113.10".parse().unwrap()))
        ));
        assert!(policy.explicitly_rejects(
            &named("p3.douyinpic.com"),
            Some(Some("203.0.113.66".parse().unwrap()))
        ));
    }

    #[test]
    fn intranet_names_dial_only_the_app_address() {
        let c = Core::start(r#"{"version":1,"dns":{"upstream":"192.0.2.1:53","routes":{"corp.example":"192.0.2.53:53"}},"rules":"MATCH,DIRECT"}"#).unwrap();
        let dns = c.state.resolver().unwrap();
        for name in ["git.corp", "nas.lan", "a.corp.example", "corp.example"] {
            assert!(dns.intranet(name), "{name}");
        }
        for name in ["p3.douyinpic.com", "corp.example.com", "lan.example"] {
            assert!(!dns.intranet(name), "{name}");
        }
    }

    #[test]
    fn a_blocked_name_is_taken_and_closed_not_reported_as_unavailable() {
        use std::io::Read;
        let c =
            Core::start(r#"{"version":1,"rules":"DOMAIN,ads.test,REJECT\nMATCH,DIRECT"}"#).unwrap();
        for strict in [false, true] {
            let mut app = c
                .open(
                    Flow {
                        strict,
                        ..flow("ads.test", 443, "native", false)
                    },
                    false,
                    1,
                    50000,
                    Some("127.0.0.1".parse().unwrap()),
                    false,
                )
                .expect("an error lets the app out directly");
            app.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            assert_eq!(app.read(&mut [0; 8]).unwrap(), 0);
        }
        assert_eq!(
            c.open(
                Flow {
                    strict: true,
                    ..flow("other.test", 443, "native", false)
                },
                false,
                1,
                50001,
                None,
                false
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied,
            "a strict flow that would go out directly is never opened"
        );
    }

    #[tokio::test]
    async fn the_macos_path_sniffs_and_replays_too() {
        use std::io::{Read, Write};
        let c = Core::start(CONFIG).unwrap();
        // A REJECT by address waits for the name; with none it is refused
        // only then, by the same IP rule.
        let mut app = c
            .open(
                flow("203.0.113.77", 443, "native", false),
                false,
                1,
                50000,
                None,
                false,
            )
            .unwrap();
        app.write_all(b"\x00not tls").unwrap();
        app.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0; 8];
        assert!(matches!(app.read(&mut buf), Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn ip_rules_still_judge_the_app_address_and_no_name_keeps_the_decision() {
        let c = Core::start(CONFIG).unwrap();
        // An IP rule is judged on the app's address, never on a lookup of
        // the name. A no-resolve IP rule reached before any other IP rule
        // skips a named flow, as in Go.
        let plan = sniffed(&c, "203.0.113.66", 443, &client_hello("p3.douyinpic.com")).await;
        assert!(matches!(plan.exit, Exit::Reject), "an earlier IP rule wins");
        let plan = sniffed(&c, "203.0.113.77", 443, &client_hello("p3.douyinpic.com")).await;
        assert!(matches!(plan.exit, Exit::Direct));

        let plan = sniffed(&c, "203.0.113.10", 443, b"\x00not tls").await;
        assert!(proxied(&plan));
        assert_eq!(plan.host, "203.0.113.10");
        assert_eq!(plan.app_addr, None);
        let plan = sniffed(&c, "203.0.113.77", 443, b"\x00not tls").await;
        assert!(matches!(plan.exit, Exit::Reject));
    }

    // A router flow named only by the router's own DNS answer: the name is a
    // hint, so IP rules still judge the address, DIRECT dials only that
    // address, and a TLS flow without SNI falls back to the hint.
    #[tokio::test]
    async fn router_reverse_hint_keeps_the_address_authoritative() {
        const ROUTER: &str = r#"{"version":1,"dns":{"mobileDNS":true},"nodes":[{"type":"http","name":"node","server":"node.test","port":8080}],"rules":"IP-CIDR,203.0.113.77/32,REJECT,no-resolve\nDOMAIN,mapped.test,DIRECT\nMATCH,node"}"#;
        let c = Core::start(ROUTER).unwrap();
        let dns = c.state.policy.read().unwrap().dns.clone();
        for ip in ["203.0.113.10", "203.0.113.77"] {
            dns.remember(ip.parse().unwrap(), "mapped.test");
        }
        let plan = c
            .state
            .plan(flow("203.0.113.10", 22, "redirect", false))
            .unwrap();
        assert!(matches!(plan.exit, Exit::Direct), "{}", plan.rule);
        assert_eq!(plan.host, "mapped.test");
        assert_eq!(plan.app_addr, Some("203.0.113.10".parse().unwrap()));
        assert!(plan.pinned);
        let plan = c
            .state
            .plan(flow("203.0.113.77", 22, "redirect", false))
            .unwrap();
        assert!(
            matches!(plan.exit, Exit::Reject),
            "no-resolve sees the address"
        );

        let f = flow("203.0.113.10", 443, "redirect", false);
        let plan = sniffed_flow(&c, f, b"\x00not tls").await;
        assert!(matches!(plan.exit, Exit::Direct), "{}", plan.rule);
        assert_eq!(plan.host, "mapped.test");
        let plan = sniffed_flow(&c, f, &client_hello("other.test")).await;
        assert!(proxied(&plan));
        let plan = sniffed_flow(&c, flow("203.0.113.77", 443, "redirect", false), b"\x00").await;
        assert!(matches!(plan.exit, Exit::Reject));
        // The SOCKS inbound never reads first bytes: its address flow takes
        // the reverse name when planned.
        let plan = c
            .state
            .plan(flow("203.0.113.10", 443, "router-socks", false))
            .unwrap();
        assert!(!plan.wants_name());
        assert_eq!(plan.host, "mapped.test");
        assert!(matches!(plan.exit, Exit::Direct));
        // Elsewhere a sniffed name still replaces the address, as in Go.
        assert!(
            !c.state
                .plan(flow("203.0.113.10", 443, "tun", false))
                .unwrap()
                .pinned
        );
    }

    #[test]
    fn flows_that_keep_their_address() {
        let c = Core::start(CONFIG).unwrap();
        for (host, port, in_name, udp) in [
            ("192.168.1.5", 443, "tun", false),
            ("100.101.102.103", 443, "tun", false),
            ("203.0.113.10", 22, "tun", false),
            ("203.0.113.10", 443, "tun", true),
            ("203.0.113.10", 443, "mixed", false),
            ("p3.douyinpic.com", 443, "native", false),
        ] {
            let plan = c.state.plan(flow(host, port, in_name, udp)).unwrap();
            assert!(!plan.wants_name(), "{host}:{port} {in_name} udp={udp}");
        }
        assert!(c
            .state
            .plan(flow("2001:db8::1", 8443, "native", false))
            .unwrap()
            .wants_name());
        assert!(c
            .state
            .plan(flow("203.0.113.10", 8080, "native", false))
            .unwrap()
            .wants_name());
    }
}

#[cfg(test)]
mod owner_tests {
    use super::*;

    extern "C" fn proxy(_: i32, _: *const u8, _: u16, _: *const u8, _: u16, _: usize) -> i32 {
        1
    }
    extern "C" fn block(_: i32, _: *const u8, _: u16, _: *const u8, _: u16, _: usize) -> i32 {
        -1
    }

    fn core(builtin: bool) -> Core {
        let mut cfg = serde_json::json!({"version":1,
            "nodes":[{"type":"http","name":"node","server":"node.test","port":8080}],
            "groups":[{"name":"节点选择","type":"select","initial":"node","members":["node","DIRECT"]}],
            "strictDestinations":{"cidrs":["192.168.5.0/24","::ffff:192.168.6.0/120"]},
            "rules":"IP-CIDR,192.168.0.0/16,REJECT,no-resolve\nMATCH,DIRECT"});
        if builtin {
            cfg["builtinRules"] = serde_json::json!({"platform":"android"});
        }
        Core::start(&cfg.to_string()).unwrap()
    }

    fn flow(host: &str, port: u16, udp: bool, strict: bool) -> Flow<'_> {
        Flow {
            host,
            port,
            process: "",
            path: "",
            user: "",
            strict,
            udp,
            // The owner lookup needs both ends in one family.
            source: Some(
                if host.contains(':') {
                    "[fd00::2]:50000"
                } else {
                    "10.7.0.2:50000"
                }
                .parse()
                .unwrap(),
            ),
            in_port: None,
            kind: "TUNNEL",
            in_name: "tun",
        }
    }

    fn proxied(plan: &Plan) -> bool {
        matches!(&plan.exit, Exit::Proxy(n) if n.name == "node")
    }

    #[test]
    fn an_app_forced_to_a_proxy_still_reaches_the_local_network_directly() {
        let c = core(true);
        c.set_owner_hook(Some(proxy)).unwrap();
        for udp in [false, true] {
            for host in [
                "192.168.1.1",
                "10.8.0.4",
                "169.254.1.1",
                "fd12::1",
                "ff02::fb",
            ] {
                let plan = c.state.plan(flow(host, 8080, udp, false)).unwrap();
                assert!(matches!(plan.exit, Exit::Direct), "{host} {udp}");
                assert!(plan.rule.starts_with("AND,((IP-CIDR"), "{}", plan.rule);
            }
            // Not the local network by the block: forced as before.
            for (host, port) in [
                ("203.0.113.9", 443),
                ("192.168.1.1", 53),
                ("fd7a:115c:a1e0::1", 443),
                ("100.64.0.1", 443),
            ] {
                assert!(
                    proxied(&c.state.plan(flow(host, port, udp, false)).unwrap()),
                    "{host}:{port}"
                );
            }
            // As the block's rule: strict flows go direct too, a protected
            // destination stays refused.
            let strict = c.state.plan(flow("192.168.1.1", 8080, udp, true)).unwrap();
            assert!(matches!(strict.exit, Exit::Direct));
            // An IPv4 or IPv4-mapped range guards both forms of its addresses.
            for host in [
                "192.168.5.5",
                "::ffff:192.168.5.5",
                "192.168.6.6",
                "::ffff:192.168.6.6",
            ] {
                for strict in [false, true] {
                    let plan = c.state.plan(flow(host, 8080, udp, strict)).unwrap();
                    assert!(matches!(plan.exit, Exit::StrictDenied), "{host}");
                }
            }
        }
        // A blocked app stays blocked.
        c.set_owner_hook(Some(block)).unwrap();
        for udp in [false, true] {
            assert_eq!(
                c.state
                    .plan(flow("192.168.1.1", 8080, udp, false))
                    .err()
                    .map(|e| e.kind()),
                Some(io::ErrorKind::PermissionDenied)
            );
        }
        // Without the built-in block (a standalone file) nothing changes.
        let plain = core(false);
        plain.set_owner_hook(Some(proxy)).unwrap();
        assert!(proxied(
            &plain
                .state
                .plan(flow("192.168.1.1", 8080, false, false))
                .unwrap()
        ));
        // Without an owner decision the rules run, the block first.
        let c = core(true);
        assert!(matches!(
            c.state
                .plan(flow("192.168.1.1", 8080, false, false))
                .unwrap()
                .exit,
            Exit::Direct
        ));
    }
}

#[cfg(test)]
mod instance_tests {
    use super::*;

    const CONFIG: &str = r#"{"version":1,"rules":"MATCH,DIRECT"}"#;

    fn local(port: u16) -> Flow<'static> {
        Flow {
            host: "127.0.0.1",
            port,
            process: "",
            path: "",
            user: "",
            strict: false,
            udp: false,
            source: None,
            in_port: None,
            kind: "TUNNEL",
            in_name: "mixed",
        }
    }

    // PL1-P3: the network op validates the whole request before it sets
    // socket options. PL2 M4: the level must match `online`.
    #[test]
    fn network_request_is_validated_before_socket_options() {
        let c = Core::start(CONFIG).unwrap();
        let caps = c.state.resolver().unwrap().caps.clone();
        let options = || {
            (
                caps.socket.interface().map_or(0, |i| i.get()),
                caps.socket.keepalive().as_secs(),
            )
        };
        let before = options();
        for invalid in [
            r#"{"op":"network","interface":4,"keepalive":400,"online":true,"change":9}"#,
            r#"{"op":"network","interface":4,"keepalive":400,"change":1}"#,
            r#"{"op":"network","interface":4,"online":false,"change":0}"#,
            r#"{"op":"network","interface":4,"online":false,"change":1,"upstreams":["192.0.2.53:53"]}"#,
            r#"{"op":"network","interface":4,"upstreams":["192.0.2.53:53"],"upstream":"192.0.2.53:53"}"#,
            r#"{"op":"network","interface":4,"online":true,"change":1,"upstream":"192.0.2.53:53"}"#,
            r#"{"op":"network","interface":4,"online":true,"change":2,"upstreams":["127.0.0.1:53"]}"#,
            r#"{"op":"network","interface":-1}"#,
        ] {
            assert!(c.control(invalid).is_err(), "{invalid}");
            assert_eq!(options(), before, "{invalid}");
        }
        assert_eq!(
            c.control(r#"{"op":"network","interface":4,"keepalive":400}"#)
                .unwrap(),
            r#"{"ok":true}"#
        );
        assert_eq!(options(), (4, 400));
        let reply = c
            .control(r#"{"op":"network","interface":6,"online":true,"change":2,"upstreams":["192.0.2.53:53"]}"#)
            .unwrap();
        assert!(reply.contains("kept"), "{reply}");
        assert_eq!(options(), (6, 400));
    }

    // PL1-P3: two cores in one process keep their own host socket options
    // across concurrent dials, reloads and the other core stopping.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_cores_keep_their_own_socket_options() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                drop(s);
            }
        });
        let a = Arc::new(Core::start(CONFIG).unwrap());
        let b = Arc::new(Core::start(CONFIG).unwrap());
        let caps_a = a.state.resolver().unwrap().caps.clone();
        let caps_b = b.state.resolver().unwrap().caps.clone();
        assert!(!Arc::ptr_eq(&caps_a, &caps_b));
        let set = |c: &Core, interface: u32, keepalive: u32| {
            let reply = c
                .control(&format!(
                    r#"{{"op":"network","interface":{interface},"keepalive":{keepalive}}}"#
                ))
                .unwrap();
            assert_eq!(reply, r#"{"ok":true}"#);
        };
        set(&a, 7, 300);
        set(&b, 9, 600);

        let dials = |c: Arc<Core>, n: usize| {
            tokio::spawn(async move {
                for _ in 0..n {
                    let plan = c.state.plan(local(port)).unwrap();
                    assert!(matches!(plan.exit, Exit::Direct));
                    wire::dial(plan, port).await.unwrap();
                    tokio::task::yield_now().await;
                }
            })
        };
        let reloads = |c: Arc<Core>| {
            tokio::task::spawn_blocking(move || {
                for _ in 0..10 {
                    c.apply(CONFIG).unwrap();
                }
            })
        };
        let joined = tokio::join!(
            dials(a.clone(), 40),
            dials(b.clone(), 40),
            reloads(a.clone()),
            reloads(b.clone())
        );
        for result in [joined.0, joined.1, joined.2, joined.3] {
            result.unwrap();
        }

        // A reload keeps the instance's capabilities.
        assert!(Arc::ptr_eq(&caps_a, &a.state.resolver().unwrap().caps));
        assert!(Arc::ptr_eq(&caps_b, &b.state.resolver().unwrap().caps));

        // B changes interface while A stops; B keeps working with its own.
        let stopping = tokio::task::spawn_blocking(move || drop(a));
        set(&b, 11, 450);
        stopping.await.unwrap();
        dials(b.clone(), 10).await.unwrap();

        let seen = |caps: &crate::platform::HostCaps| {
            std::mem::take(&mut *caps.socket.seen.lock().unwrap())
        };
        let from_a = seen(&caps_a);
        assert_eq!(from_a.len(), 40);
        assert!(from_a
            .iter()
            .all(|&(peer, i, k)| peer.port() == port && (i, k) == (7, 300)));
        let from_b = seen(&caps_b);
        assert_eq!(from_b.len(), 50);
        assert!(from_b[..40].iter().all(|&(_, i, k)| (i, k) == (9, 600)));
        assert!(from_b[40..].iter().all(|&(_, i, k)| (i, k) == (11, 450)));
    }
}
