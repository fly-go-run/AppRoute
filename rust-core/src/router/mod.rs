//! Native Linux gateway. Only the dedicated rabbod process installs the mark.
mod agent;
mod changes;
mod config;
mod ctl;
mod deployment;
mod edits;
mod effect;
pub(crate) mod gateway;
mod heap;
mod managed;
mod monitor;
mod patch;
mod redirect;
mod sources;
mod tproxy;
pub(crate) mod udp_pool;
use crate::{
    policy::{Flow, Policy},
    Core,
};
use config::{Config, Loaded};
use futures_util::{stream, StreamExt};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::RwLock,
    time::Duration,
};

struct Device {
    cidr: ipnet::IpNet,
    name: String,
    strict: bool,
    direct: bool,
    /// From managed.json: beside the written entry, which has the name.
    managed: bool,
}

#[derive(Default)]
pub(crate) struct Table {
    devices: Vec<Device>,
    hosts: HashSet<String>,
    ips: RwLock<HashSet<IpAddr>>,
}

impl Table {
    fn device(&self, src: SocketAddr) -> Option<&Device> {
        self.devices
            .iter()
            .find(|d| d.cidr.contains(&src.ip().to_canonical()))
    }
}

impl Table {
    /// The device table of a gateway policy.
    pub(crate) fn of(p: &Policy) -> Option<&Self> {
        let any: &dyn std::any::Any = &**p.inbound.as_ref()?;
        any.downcast_ref()
    }
}

// Device identity and route rules come from the same published policy.
impl crate::gateway::Inbound for Table {
    fn identity<'a>(&'a self, mut f: Flow<'a>, source: SocketAddr) -> Flow<'a> {
        if let Some(device) = self.device(source) {
            f.strict |= device.strict;
            if !device.name.is_empty() {
                f.process = &device.name;
            }
        }
        f
    }

    fn direct(&self, p: &Policy, f: &Flow<'_>, address: Option<IpAddr>) -> Option<&'static str> {
        // As in Go LookupFlow, explicit device bypass precedes strict destinations.
        if self.device(f.source?).is_some_and(|d| d.direct) {
            return Some("DEVICE,direct");
        }
        let ip = f.host.parse::<IpAddr>().ok().or(address);
        if p.dns.protected(f.host, ip) {
            return None;
        }
        if self
            .hosts
            .contains(&f.host.trim_end_matches('.').to_ascii_lowercase())
            || ip.is_some_and(|v| {
                self.ips
                    .read()
                    .is_ok_and(|set| set.contains(&v.to_canonical()))
            })
        {
            return Some("NODE-BYPASS");
        }
        None
    }

    fn present_preview(&self, f: &Flow<'_>, mut result: serde_json::Value) -> serde_json::Value {
        block_quic(f, &mut result);
        result["rule"] = serde_json::json!(match result["rule"].as_str().unwrap_or_default() {
            "MATCH" => "Match",
            "RULE-SET" => "RuleSet",
            "DOMAIN-SUFFIX" => "DomainSuffix",
            "DOMAIN" => "Domain",
            "IP-CIDR" => "IPCIDR",
            "DOMAIN-KEYWORD" => "DomainKeyword",
            v => v,
        });
        result
    }
}

/// UDP/443 that would leave through a proxy is closed (src/router/tproxy.rs),
/// so browsers fall back to TCP.
fn block_quic(f: &Flow<'_>, preview: &mut serde_json::Value) {
    if f.udp
        && f.port == 443
        && matches!(
            preview["outcome"].as_str(),
            Some("proxy" | "udp-unsupported")
        )
    {
        preview["outcome"] = serde_json::json!("quic-blocked");
    }
}

impl Policy {
    async fn refresh_bypass(&self) {
        let Some(table) = Table::of(self) else { return };
        let mut ips = HashSet::new();
        let mut domains = Vec::new();
        for host in &table.hosts {
            if let Ok(ip) = host.parse::<IpAddr>() {
                ips.insert(ip.to_canonical());
            } else {
                domains.push(host.clone());
            }
        }
        let mut queries = stream::iter(domains)
            .map(|name| async move { self.dns.real(&name, 443).await })
            .buffer_unordered(8);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while let Ok(Some(result)) = tokio::time::timeout_at(deadline, queries.next()).await {
            if let Ok(list) = result {
                ips.extend(list.into_iter().map(|a| a.ip().to_canonical()));
            }
        }
        *table.ips.write().unwrap() = ips;
    }
}

fn probe(port: u16) -> Result<(), String> {
    // A one-shot CLI check, before (and without) the daemon's marked sockets.
    probe_at(
        crate::platform::SocketPrep::unbound(),
        ([127, 0, 0, 1], port).into(),
    )
}
fn probe_at(prep: &crate::platform::SocketPrep, addr: SocketAddr) -> Result<(), String> {
    // One socket per query, as the Go daemon did: a first reply that arrives
    // after its one-second wait must not be read as the answer to the second.
    for (id, name) in [(1, "baidu.com"), (2, "example.com")] {
        if ask(prep, addr, id, name).unwrap_or(false) {
            return Ok(());
        }
    }
    Err("no usable DNS A reply".into())
}
fn ask(
    prep: &crate::platform::SocketPrep,
    addr: SocketAddr,
    id: u16,
    name: &str,
) -> std::io::Result<bool> {
    use simple_dns::{rdata::RData, Name, Packet, PacketFlag, Question, CLASS, RCODE, TYPE};
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = prep.outbound_udp(bind, addr)?;
    socket.set_nonblocking(false)?;
    socket.connect(addr)?;
    let mut q = Packet::new_query(id);
    q.set_flags(PacketFlag::RECURSION_DESIRED);
    q.questions.push(Question::new(
        Name::new(name).map_err(|_| std::io::ErrorKind::InvalidInput)?,
        TYPE::A.into(),
        CLASS::IN.into(),
        false,
    ));
    socket.send(
        &q.build_bytes_vec()
            .map_err(|_| std::io::ErrorKind::InvalidInput)?,
    )?;
    // The new socket may reuse the old one's port; a stray earlier reply
    // is skipped, not taken for this query's answer.
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    let mut buf = [0; 4096];
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        socket.set_read_timeout(Some(left))?;
        let n = socket.recv(&mut buf)?;
        let Ok(a) = Packet::parse(&buf[..n]) else {
            continue;
        };
        if a.id() != id
            || a.questions.len() != 1
            || a.questions[0].qname != q.questions[0].qname
            || a.questions[0].qtype != TYPE::A.into()
            || a.questions[0].qclass != CLASS::IN.into()
            || !a.has_flags(PacketFlag::RESPONSE)
        {
            continue;
        }
        return Ok(!a.has_flags(PacketFlag::TRUNCATION)
            && a.rcode() == RCODE::NoError
            && a.answers.iter().any(
                |r| matches!(&r.rdata, RData::A(v) if v.address != 0 && v.address >> 24 != 127),
            ));
    }
}

fn serve(
    path: &Path,
    loaded: Loaded,
    ledger: managed::Ledger,
    mode_file: Option<PathBuf>,
) -> Result<(), String> {
    let Loaded { cfg, policy, .. } = loaded;
    let i = &cfg.inbound;
    if cfg.log_level == "debug" {
        eprintln!("rabbod: {}", cfg.summary());
    }
    let host = gateway::Gateway::new(path.to_owned(), cfg.clone(), ledger, &policy)?;
    let socks = if i.socks_listen.is_empty() {
        None
    } else {
        Some(
            crate::platform::sys::listener(config::address(&i.socks_listen)?)
                .map_err(|e| format!("SOCKS: {e}"))?,
        )
    };
    let listener = (!cfg.shadow)
        .then(|| std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, i.redir_port)))
        .transpose()
        .map_err(|e| format!("REDIRECT: {e}"))?;
    let prep = policy.dns.caps.clone();
    let udp = tproxy::Listeners::bind(&prep.socket, i.tproxy_port, i.ipv6)
        .map_err(|e| format!("UDP TPROXY: {e}"))?;
    let core = Core::start_with_limits(policy, None, i.max_flows, i.workers, i.udp_limits.routes)?;
    let handle = core.worker();
    let initial = core.state.policy.read().unwrap().clone();
    handle.block_on(initial.refresh_bypass());
    let initial_sync = cfg.shadow || monitor::sync_bypass(&initial);
    if !initial_sync && cfg.log_level == "debug" {
        eprintln!("rabbod: waiting for nft bypass set");
    }
    drop(initial);
    core.state
        .gateway
        .set(Box::new(host))
        .map_err(|_| "gateway already started")?;
    core.attach_rules(&cfg.home());
    // The rollback daemon reads selections.v1.json here: it stays.
    core.attach_selections_with(
        crate::store::Store::open(cfg.home(), None)?,
        crate::selections::Legacy::Keep,
    )?;
    // Before any connection: a change nobody kept is gone (AG1).
    gateway::of(&core.state).unwrap().settle(&core.state);
    // Today's traffic and the days before it in the state directory, by the
    // system zone (PL2-M2), written at most every 15 min: it is on flash.
    crate::traffic::attach(&core.state, handle, &cfg.home(), |ledger| {
        ledger
            .writing_every(TRAFFIC_WRITE_MS)
            .counting_since(crate::traffic::ROUTER_SINCE)
    });
    core.state
        .sources
        .set(std::sync::Arc::new(sources::Driver(cfg.manager())))
        .map_err(|_| "sources already attached")?;
    if let Some(s) = socks {
        redirect::start(&core, s, true).map_err(|e| format!("SOCKS: {e}"))?;
    }
    if let Some(s) = listener {
        redirect::start(&core, s, false).map_err(|e| format!("REDIRECT: {e}"))?;
    }
    if let Some(udp) = udp {
        udp.start(&core, i.udp_limits)
            .map_err(|e| format!("UDP TPROXY: {e}"))?;
    }
    let state = core.state.clone();
    // Shadow instances never start nft writers, conflict scans or availability probes.
    if !cfg.shadow {
        monitor::start(handle, &state, initial_sync);
    }
    // Install handlers before /version can signal readiness to the supervisor.
    use tokio::signal::unix::{signal, SignalKind};
    let (mut hup, mut term, mut int) = {
        let _scope = handle.enter();
        (
            signal(SignalKind::hangup()).map_err(|e| e.to_string())?,
            signal(SignalKind::terminate()).map_err(|e| e.to_string())?,
            signal(SignalKind::interrupt()).map_err(|e| e.to_string())?,
        )
    };
    if let Some(file) = mode_file {
        fs::write(file, format!("{}\n", cfg.dns.mode)).map_err(|e| e.to_string())?;
    }
    let ctrl = config::address(&cfg.controller.listen)?;
    core.listen_at(ctrl, &cfg.controller.secret)
        .map_err(|e| format!("controller: {e}"))?;
    if cfg.shadow {
        println!(
            "rabbod shadow ready (DNS {}, SOCKS {}, controller {}, state {})",
            cfg.dns.listen,
            i.socks_listen,
            ctrl,
            cfg.home_dir.display()
        );
    } else {
        println!(
            "rabbod ready (TCP REDIRECT {}, UDP TPROXY {})",
            i.redir_port, i.tproxy_port
        );
    }
    let stopped = handle.block_on(async {
        loop {
            tokio::select! {
                _=hup.recv()=>{},
                _=term.recv()=>return Ok(()),
                _=int.recv()=>return Ok(()),
            }
            let reload = gateway::of(&state).unwrap().reload(&state, None, false);
            // A long source refresh must not hold up procd shutdown.
            let result = tokio::select! {
                _=term.recv()=>return Ok(()),
                _=int.recv()=>return Ok(()),
                result=reload=>result,
            };
            match result {
                Ok(()) => {
                    if gateway::of(&state).unwrap().cfg.read().unwrap().log_level != "warning" {
                        eprintln!("rabbod: reloaded")
                    }
                }
                Err(e) => eprintln!("rabbod: keeping previous policy: {e}"),
            }
        }
    });
    gateway::of(&state).unwrap().settle(&state);
    // The availability history is written every 15 min: a stop keeps the
    // rest. Today's traffic is written as the core drops.
    if !cfg.shadow {
        gateway::of(&state).unwrap().monitor.save();
    }
    stopped
}

/// Whether `dir` is on a tmpfs, which a reboot empties.
fn in_memory(dir: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: a NUL-terminated path and a statfs buffer the call fills.
    if unsafe { libc::statfs(path.as_ptr(), fs.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: statfs succeeded, so the buffer is initialised.
    let kind = unsafe { fs.assume_init() }.f_type;
    // The two types differ between libc targets.
    #[allow(clippy::unnecessary_cast)]
    let tmpfs = kind as i64 == libc::TMPFS_MAGIC as i64;
    tmpfs
}

/// The least spacing of unforced traffic writes on the router (PL2-M2):
/// its state directory is on flash, so 15 min, as the availability
/// history; a stop and a WAN change write at once.
const TRAFFIC_WRITE_MS: u64 = 15 * 60_000;

/// `rabbod ctl …` (AG1): the exit status of the command for agents, or
/// `None` when the arguments are the daemon's own.
pub fn ctl(args: &[OsString]) -> Option<u8> {
    (args.first()? == "ctl").then(|| ctl::main(&args[1..]))
}

pub fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), String> {
    let mut path = PathBuf::from("/etc/rabbod/config.yaml");
    let mut check = false;
    let mut shadow = false;
    let mut prepare = false;
    let mut print_mode = false;
    let mut mode_file = None;
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or("missing option value");
        match arg.to_str() {
            Some("-config") => path = value()?.into(),
            Some("-check") => check = true,
            Some("-shadow") => shadow = true,
            Some("-prepare-openwrt") => prepare = true,
            Some("-version") => {
                println!("rabbod-rs {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("-print-dns-mode") => print_mode = true,
            Some("-dns-mode-file") => mode_file = Some(PathBuf::from(value()?)),
            Some("-probe-dns") => {
                let port = value()?
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .filter(|&v| v > 0)
                    .ok_or("invalid DNS port")?;
                return probe(port);
            }
            _ => return Err("unknown rabbod argument".into()),
        }
    }
    if (shadow || prepare) && (check || print_mode || mode_file.is_some() || (shadow && prepare)) {
        return Err("-shadow and -prepare-openwrt are standalone modes".into());
    }
    let sandbox = shadow.then(deployment::ShadowDir::create).transpose()?;
    let dir = sandbox.as_ref().map(|s| s.0.as_path());
    let mut cfg = Config::read(&path, dir)?;
    let (mut ledger, managed) = managed::Ledger::open(&path, dir);
    cfg.managed = managed;
    ledger.recover(&mut cfg);
    if prepare {
        cfg.check_openwrt()?;
    }
    let offline = check || print_mode;
    if offline && cfg.needs_fetch()? {
        let (_, fault) = managed::start(cfg.clone(), |cfg| cfg.check_static())?;
        ledger.start_without(fault);
        if print_mode {
            println!("{}", cfg.dns.mode)
        } else {
            println!("config ok: {} (static checks only, uncached HTTPS sources require startup validation)",path.display())
        }
        return Ok(());
    }
    if !offline {
        use std::os::unix::fs::DirBuilderExt;
        let caps = std::sync::Arc::new(crate::platform::HostCaps::new(
            &crate::platform::Platform::current(),
            Some(cfg.inbound.fwmark),
        ));
        std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| caps.socket.mark(&s))
            .map_err(|e| format!("cannot mark outbound sockets: {e}"))?;
        if prepare && cfg.inbound.tproxy_port != 0 {
            tproxy::check_replies(&caps.socket, cfg.inbound.ipv6)
                .map_err(|e| format!("cannot open marked UDP reply sockets: {e}"))?;
        }
        cfg.caps = Some(caps);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(cfg.home())
            .map_err(|_| "cannot create router state directory")?;
        if !prepare {
            monitor::crash_log(cfg.home());
            if in_memory(&cfg.home()) {
                // OpenWrt links /var to /tmp: deploy/r66s/README.md.
                eprintln!(
                    "rabbod: home_dir {} is in memory: selections, today's traffic and source caches are lost at reboot",
                    cfg.home_dir.display()
                );
            }
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "startup runtime failed")?;
    let loaded = rt.block_on(cfg.prepare(crate::sources::Pass::Load, offline, None))?;
    drop(rt);
    ledger.start_without(loaded.fault.clone());
    if print_mode {
        println!("{}", loaded.cfg.dns.mode);
        return Ok(());
    }
    if prepare {
        println!(
            "OpenWrt config prepared: {} (fwmark={:#x})",
            loaded.cfg.summary(),
            loaded.cfg.inbound.fwmark
        );
        return Ok(());
    }
    if check {
        println!("config ok: {} ({})", path.display(), loaded.cfg.summary());
        return Ok(());
    }
    serve(&path, loaded, ledger, mode_file)
}

#[cfg(test)]
mod tests {
    use std::{net::UdpSocket, thread, time::Duration};

    fn answer(query: &[u8]) -> Vec<u8> {
        let mut out = query.to_vec();
        out[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        out.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        out
    }

    #[test]
    fn late_first_reply_does_not_fail_the_second_query() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let fake = thread::spawn(move || {
            let mut buf = [0; 512];
            let (n, first) = server.recv_from(&mut buf).unwrap();
            let late = answer(&buf[..n]);
            // The second query proves the probe stopped waiting for the
            // first; its reply then arrives just before the second's.
            let (n, second) = server.recv_from(&mut buf).unwrap();
            server.send_to(&late, first).unwrap();
            server.send_to(&answer(&buf[..n]), second).unwrap();
        });
        assert_eq!(
            super::probe_at(crate::platform::SocketPrep::unbound(), addr),
            Ok(())
        );
        fake.join().unwrap();
    }
}

#[cfg(test)]
#[path = "../../tests/stability/router.rs"]
mod stability;
