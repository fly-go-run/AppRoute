use crate::{
    config::{self, Forward, Settings},
    ports::{Lease, Pool},
    status::{Snapshot, tail},
};
use std::{
    net::{IpAddr, SocketAddr},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{Arc, RwLock, mpsc as sync},
    time::Duration,
};
use tailscale::{AuthState, Device};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

pub type View = Arc<RwLock<Snapshot>>;
/// Bound on stopping one device, and on waiting for one being built at a stop.
const STOP: Duration = Duration::from_secs(2);
pub enum Command {
    Resolve(Vec<u8>, sync::SyncSender<Vec<u8>>),
    Dial(SocketAddr, bool, sync::SyncSender<UnixStream>),
    Forwards(Vec<Forward>),
    Login,
    Logout(sync::SyncSender<bool>),
    Reconnect,
    Rebind,
}

struct Worker {
    view: View,
    home: PathBuf,
    cfg: Settings,
    device: Option<Arc<Device>>,
    // Device::new is not cancel-safe: its runtime actor is already running
    // when the future is dropped, and nothing can stop it afterwards. Build
    // each device in its own task and stop whatever it returns.
    building: Option<JoinHandle<Option<Device>>>,
    late: JoinSet<()>,
    pumps: JoinSet<()>,
    listeners: JoinSet<()>,
    ports: Arc<std::sync::Mutex<Pool>>,
    logged_out: bool,
    renewing: bool,
    started: std::time::Instant,
    expiry: Option<std::time::SystemTime>,
}

async fn relay<L>(local: L, stream: tailscale::netstack::TcpStream)
where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut lr, mut lw) = tokio::io::split(local);
    // Don't discard a response that arrives only after the request FIN.
    let upload = async {
        let mut buf = vec![0_u8; 16384];
        loop {
            let n = lr.read(&mut buf).await.ok()?;
            if n == 0 {
                return stream.close_write().await.ok();
            }
            let mut sent = 0;
            while sent < n {
                let count = stream.send(&buf[sent..n]).await.ok()?;
                if count == 0 {
                    return None;
                }
                sent += count;
            }
        }
    };
    let download = async {
        loop {
            let data = stream.recv_bytes().await.ok()?;
            if data.is_empty() {
                return lw.shutdown().await.ok();
            }
            lw.write_all(&data).await.ok()?;
        }
    };
    tokio::pin!(upload, download);
    tokio::select! {
        result=&mut upload=>if result.is_some(){
            let _=timeout(Duration::from_secs(120),download).await;
        },
        result=&mut download=>if result.is_some(){
            let _=timeout(Duration::from_secs(5),upload).await;
        },
    }
}

async fn datagrams(
    local: tokio::net::UnixStream,
    sock: tailscale::netstack::UdpSocket,
    peer: SocketAddr,
) {
    let (mut reader, mut writer) = local.into_split();
    // Keep both pumps alive independently. Cancelling a partial read on a
    // reply would desynchronise the two-byte length prefix.
    let tx = async {
        let mut buf = Vec::new();
        while let Ok(n) = reader.read_u16().await {
            buf.resize(n as usize, 0);
            if reader.read_exact(&mut buf).await.is_err() || sock.send_to(peer, &buf).await.is_err()
            {
                return;
            }
        }
    };
    let rx = async {
        let mut frame = Vec::with_capacity(1502);
        while let Ok((from, data)) = sock.recv_from_bytes().await {
            if from != peer || data.len() > 65535 {
                continue;
            }
            frame.clear();
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(&data);
            if writer.write_all(&frame).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {_=tx=>{},_=rx=>{}}
}

fn expired(node: &tailscale::NodeInfo) -> bool {
    // Go's zero timestamp represents a key with no expiry.
    node.expired
        || node.node_key_expiry.is_some_and(|t| {
            t.timestamp() > 0 && std::time::SystemTime::from(t) <= std::time::SystemTime::now()
        })
}

async fn dial(
    dev: Arc<Device>,
    peer: SocketAddr,
    local: SocketAddr,
    udp: bool,
    _lease: Lease,
    reply: sync::SyncSender<UnixStream>,
) {
    enum Remote {
        Tcp(tailscale::netstack::TcpStream),
        Udp(tailscale::netstack::UdpSocket),
    }
    let connect = async {
        // Recheck live membership even if the status snapshot is stale.
        let node = dev.peer_by_tailnet_ip(peer.ip()).await.ok()??;
        if expired(&node) || node.tailnet_lock_key_signature.is_some() {
            return None;
        }
        Some(if udp {
            Remote::Udp(dev.udp_bind(local).await.ok()?)
        } else {
            Remote::Tcp(dev.tcp_from(local, peer).await.ok()?)
        })
    };
    let Ok(Some(remote)) = timeout(Duration::from_secs(8), connect).await else {
        return;
    };
    let Ok((app, pump)) = UnixStream::pair() else {
        return;
    };
    if pump.set_nonblocking(true).is_err() {
        return;
    }
    let Ok(pump) = tokio::net::UnixStream::from_std(pump) else {
        return;
    };
    if reply.send(app).is_err() {
        return;
    }
    match remote {
        Remote::Tcp(stream) => relay(pump, stream).await,
        Remote::Udp(sock) => datagrams(pump, sock, peer).await,
    }
}

async fn listen(dev: Arc<Device>, view: View, forward: Forward, own: Vec<IpAddr>) {
    let mut servers = JoinSet::new();
    for ip in own {
        let Ok(Ok(server)) = timeout(
            Duration::from_secs(3),
            dev.tcp_listen((ip, forward.port).into()),
        )
        .await
        else {
            continue;
        };
        let f = forward.clone();
        let node = dev.clone();
        let view_for_listener = view.clone();
        servers.spawn(async move {
            let mut clients = JoinSet::new();
            while let Ok(stream) = server.accept().await {
                while clients.try_join_next().is_some() {}
                let remote = stream.remote_addr().ip().to_canonical();
                if clients.len() >= 64 || !tail(remote) {
                    continue;
                }
                let peer = timeout(Duration::from_secs(1), node.peer_by_tailnet_ip(remote)).await;
                let Ok(Ok(Some(peer))) = peer else { continue };
                let accepting = {
                    let s = view_for_listener.read().unwrap();
                    !s.sleeping && s.state == "running" && s.listeners.contains_key(&f.port)
                };
                if !accepting
                    || expired(&peer)
                    || peer.tailnet_lock_key_signature.is_some()
                    || !f.allows(remote, &peer.tags)
                {
                    continue;
                }
                let target = f.target;
                clients.spawn(async move {
                    let connect = tokio::net::TcpStream::connect(target);
                    if let Ok(Ok(local)) = timeout(Duration::from_secs(3), connect).await {
                        relay(local, stream).await;
                    }
                });
            }
        });
    }
    view.write()
        .unwrap()
        .listeners
        .insert(forward.port, !servers.is_empty());
    while servers.join_next().await.is_some() {}
    view.write().unwrap().listeners.insert(forward.port, false);
}

async fn expire(config: tailscale::Config) -> Option<()> {
    let keys: tailscale::keys::NodeState = (&config.key_state).into();
    let conn = ts_control::connect(&config.control_server_url, &keys.machine_keys)
        .await
        .ok()?;
    ts_control::client::expire(&(&config).into(), &keys, &conn)
        .await
        .ok()
}

enum Refresh {
    Continue,
    Denied,
    Expired,
    Approval,
}

impl Worker {
    async fn close(&mut self) {
        self.abandon();
        self.expiry = None;
        self.view.write().unwrap().reset("starting");
        self.listeners.shutdown().await;
        self.pumps.shutdown().await;
        if let Some(d) = self.device.take() {
            // Dropping a Device without stopping it leaves its actors running
            // until the executor goes away. Handles still held by aborted
            // forwarding tasks just see a stopped runtime.
            d.stop(STOP).await;
        }
    }
    fn build(&mut self) -> Option<()> {
        let cfg = config::identity(&self.home, &self.cfg.hostname)?;
        #[cfg(feature = "lab")]
        let auth = std::env::var("APPROUTE_LAB_KEY").ok();
        #[cfg(not(feature = "lab"))]
        let auth = None;
        self.renewing = cfg.previous_node.is_some();
        self.building = Some(tokio::spawn(
            async move { Device::new(&cfg, auth).await.ok() },
        ));
        Some(())
    }
    /// A device that finishes building after its start window is stopped,
    /// never left online beside the next attempt with the same node key.
    fn abandon(&mut self) {
        if let Some(building) = self.building.take() {
            self.late.spawn(async move {
                let mut building = building;
                // The patched SDK owns a startup guard. Join even after abort:
                // construction may already have returned a live device.
                let built = match timeout(STOP + STOP, &mut building).await {
                    Ok(result) => result,
                    Err(_) => {
                        building.abort();
                        building.await
                    }
                };
                if let Ok(Some(d)) = built {
                    d.stop(STOP).await;
                }
            });
        }
    }
    async fn start(&mut self, d: Device) {
        if let Some(link) = crate::network::snapshot() {
            let _ = timeout(Duration::from_secs(1), d.network_changed(Some(link))).await;
        }
        self.started = std::time::Instant::now();
        self.device = Some(Arc::new(d));
    }
    async fn forwards(&mut self) {
        self.listeners.shutdown().await;
        let Some(dev) = &self.device else { return };
        let mut status = self.view.write().unwrap();
        status.listeners = self.cfg.forwards.iter().map(|f| (f.port, false)).collect();
        if status.sleeping || status.state != "running" {
            return;
        }
        for f in &self.cfg.forwards {
            self.listeners.spawn(listen(
                dev.clone(),
                self.view.clone(),
                f.clone(),
                status.own.clone(),
            ));
        }
    }
    async fn expired_key(&mut self) -> Option<()> {
        self.close().await;
        self.view.write().unwrap().reset("expired");
        if self.renewing {
            // Never generate another key when a pending registration fails.
            self.logged_out = true;
        } else {
            if config::renew(&self.home).is_none() {
                self.logged_out = true;
                return None;
            }
        }
        Some(())
    }
    async fn refresh(&mut self) -> Option<Refresh> {
        let dev = self.device.as_ref()?;
        match dev.is_authorized().await {
            Err(tailscale::Error::KeyExpired) => return Some(Refresh::Expired),
            Err(tailscale::Error::AuthKeyRejected) => {
                // A browser client has no auth key. After the control server
                // accepts credentials, machine authorization can still be pending.
                return Some(Refresh::Approval);
            }
            Err(_) => return None,
            Ok(AuthState::NotAuthorized(url)) => {
                let mut s = self.view.write().unwrap();
                s.reset(if self.renewing {
                    "expired"
                } else {
                    "needs-login"
                });
                if url.scheme() == "https" || cfg!(feature = "lab") {
                    s.auth = Some(url.to_string());
                }
                return Some(Refresh::Continue);
            }
            Ok(AuthState::Authorized) => {}
        }
        // self_node may wait for the first control map. Read the domain,
        // lock and DNS fields only after that barrier. A rejected first
        // map deliberately never publishes self_node.
        let me = timeout(Duration::from_millis(500), dev.self_node()).await;
        let info = dev.network_info().await.ok()?;
        if info.denied {
            return Some(Refresh::Denied);
        }
        let Ok(me) = me else {
            return Some(Refresh::Continue);
        };
        let me = me.ok()?;
        if expired(&me) {
            return Some(Refresh::Expired);
        }
        self.expiry = me
            .node_key_expiry
            .filter(|t| t.timestamp() > 0)
            .map(Into::into);
        let mut peers = dev.peer_snapshot().await.ok()?;
        peers.retain(|p| !expired(p));
        // Only verified updates are published to the SDK's peer database.
        if self.renewing {
            config::confirm(&self.home, me.node_key)?;
            self.renewing = false;
        }
        let changed = {
            let mut s = self.view.write().unwrap();
            let old = s.own.clone();
            s.update(me, peers, info.domain, info.dns);
            s.routes = info.routes;
            s.locked = info.locked;
            old != s.own
        };
        if changed {
            self.forwards().await;
        }
        Some(Refresh::Continue)
    }
    fn refresh_delay(&self) -> u64 {
        let view = self.view.read().unwrap();
        refresh_ms(
            &view,
            self.started.elapsed(),
            cfg!(any(target_os = "android", target_os = "ios")),
        )
    }
    async fn command(&mut self, c: Command) {
        match c {
            Command::Resolve(query, reply) => {
                let Some(dev) = self.device.clone() else {
                    return;
                };
                if self.pumps.len() >= 1024 {
                    return;
                }
                let view = self.view.clone();
                let Some(servers) = view.read().unwrap().resolver(&query) else {
                    return;
                };
                let pool = self.ports.clone();
                let exclude = self.cfg.forwards.clone();
                self.pumps.spawn(async move {
                    for server in servers {
                        let Some(lease) = Lease::acquire(&pool, true, &exclude) else {
                            return;
                        };
                        let Some(source) = view
                            .read()
                            .unwrap()
                            .own
                            .iter()
                            .copied()
                            .find(|ip| ip.is_ipv4() == server.is_ipv4())
                        else {
                            continue;
                        };
                        let exchange = async {
                            let peer = dev.peer_by_tailnet_ip(server.ip()).await.ok()??;
                            if expired(&peer) || peer.tailnet_lock_key_signature.is_some() {
                                return None;
                            }
                            let socket = dev
                                .udp_bind(SocketAddr::new(source, lease.port))
                                .await
                                .ok()?;
                            socket.send_to(server, &query).await.ok()?;
                            let (from, data) = socket.recv_from_bytes().await.ok()?;
                            if from != server || data.len() > 4096 {
                                return None;
                            }
                            view.read().unwrap().checked_answer(&query, &data, server)
                        };
                        if let Ok(Some(answer)) =
                            timeout(Duration::from_millis(450), exchange).await
                        {
                            let _ = reply.send(answer);
                            return;
                        }
                    }
                });
            }
            Command::Rebind => {
                if let Some(d) = &self.device {
                    let result = timeout(
                        Duration::from_secs(1),
                        d.network_changed(crate::network::snapshot()),
                    )
                    .await;
                    #[cfg(feature = "lab")]
                    if matches!(result, Ok(Ok(true))) {
                        self.view.write().unwrap().rebinds += 1;
                    }
                    let _ = result;
                }
            }
            Command::Reconnect => {
                if self.view.read().unwrap().lock_denied {
                    self.logged_out = false;
                }
                if !self.logged_out {
                    self.close().await;
                }
            }
            Command::Login => {
                self.logged_out = false;
                if self.view.read().unwrap().auth.is_none() {
                    self.close().await;
                }
            }
            Command::Logout(ack) => {
                let running = self.view.read().unwrap().state == "running";
                self.close().await;
                // Retain keys on network errors so the user can retry logout.
                if running {
                    let request =
                        async { expire(config::identity(&self.home, &self.cfg.hostname)?).await };
                    if !matches!(timeout(Duration::from_secs(5), request).await, Ok(Some(()))) {
                        let _ = ack.send(false);
                        return;
                    }
                }
                let file = self.home.join("tailscale-rust/identity.json");
                let ok = match std::fs::remove_file(file) {
                    Ok(()) => true,
                    Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                };
                self.logged_out = ok;
                if ok {
                    self.view.write().unwrap().reset("needs-login");
                }
                let _ = ack.send(ok);
            }
            Command::Forwards(list) => {
                if self.cfg.forwards != list {
                    self.cfg.forwards = list;
                    self.forwards().await;
                }
            }
            Command::Dial(peer, udp, tx) => {
                let Some(d) = &self.device else {
                    return;
                };
                let s = self.view.read().unwrap();
                if s.state != "running"
                    || !s.tags.contains_key(&peer.ip())
                    || self.pumps.len() >= 1024
                {
                    return;
                }
                let Some(ip) = s.own.iter().find(|i| i.is_ipv4() == peer.is_ipv4()) else {
                    return;
                };
                let Some(lease) = Lease::acquire(&self.ports, udp, &self.cfg.forwards) else {
                    return;
                };
                let source = SocketAddr::new(*ip, lease.port);
                self.pumps
                    .spawn(dial(d.clone(), peer, source, udp, lease, tx));
            }
        }
    }
}

// Only the cached status sweep slows down. The device still receives
// control maps and the owner separately honors the local key deadline.
fn refresh_ms(view: &Snapshot, elapsed: Duration, mobile: bool) -> u64 {
    match view.state {
        "needs-approval" => 15_000,
        "running" if view.tags.is_empty() && elapsed < Duration::from_secs(3) => 100,
        "running" if mobile && elapsed >= Duration::from_secs(15) => 8_000,
        "running" => 2_000,
        "needs-login" if mobile && elapsed >= Duration::from_secs(30) => 2_000,
        _ => 400,
    }
}

pub async fn run(
    home: PathBuf,
    cfg: Settings,
    view: View,
    mut rx: mpsc::Receiver<Command>,
    mut stopped: tokio::sync::oneshot::Receiver<()>,
    network: Arc<tokio::sync::Notify>,
) {
    let mut w = Worker {
        view,
        home,
        cfg,
        device: None,
        building: None,
        late: JoinSet::new(),
        pumps: JoinSet::new(),
        listeners: JoinSet::new(),
        ports: Default::default(),
        logged_out: false,
        renewing: false,
        started: std::time::Instant::now(),
        expiry: None,
    };
    let mut next = tokio::time::Instant::now();
    loop {
        // Independently honor the last authenticated deadline even when
        // control has stopped publishing maps or a refresh stalls.
        if let Some(expiry) = w.expiry {
            match expiry.duration_since(std::time::SystemTime::now()) {
                Ok(left) => next = next.min(tokio::time::Instant::now() + left),
                Err(_) => {
                    let _ = w.expired_key().await;
                    next = tokio::time::Instant::now() + Duration::from_millis(400);
                }
            }
        }
        tokio::select! {
            _=&mut stopped=>break,
            _=network.notified()=>{
                w.forwards().await;
                // Never extend a pending build deadline. On wake, refresh a
                // live node promptly even during the slower steady cadence.
                if w.device.is_some() && !w.view.read().unwrap().sleeping {
                    next=tokio::time::Instant::now();
                }
            },
            cmd=rx.recv()=>{
                let Some(cmd)=cmd else{break;};
                w.command(cmd).await;
                if w.device.is_none() && w.building.is_none() {next=tokio::time::Instant::now();}
            },
            _=w.pumps.join_next(), if !w.pumps.is_empty()=>{},
            _=w.late.join_next(), if !w.late.is_empty()=>{},
            // Keep receiving commands during construction. A timed-out
            // build must finish its stop before the same key is reused.
            built=async { w.building.as_mut().unwrap().await }, if w.building.is_some()=>{
                w.building=None;
                let delay=match built {
                    Ok(Some(d))=>{w.start(d).await;0},
                    _=>{w.view.write().unwrap().reset("stopped");5000},
                };
                next=tokio::time::Instant::now()+Duration::from_millis(delay);
            },
            _=tokio::time::sleep_until(next),if !w.logged_out && w.late.is_empty()=>{
                let delay = if w.building.is_some() {
                    w.abandon();
                    w.view.write().unwrap().reset("stopped");
                    5000
                }else if w.device.is_none(){
                    if w.build().is_some(){6000}else{5000}
                }else{
                    match timeout(Duration::from_millis(800),w.refresh()).await {
                        // Teardown and key writes cannot be cancelled by the probe deadline.
                        Ok(Some(Refresh::Continue))=>w.refresh_delay(),
                        Ok(Some(Refresh::Expired))=>{let _=w.expired_key().await;500},
                        Ok(Some(Refresh::Approval))=>{
                            w.close().await;
                            w.view.write().unwrap().reset("needs-approval");
                            w.refresh_delay()
                        },
                        Ok(Some(Refresh::Denied))=>{
                            w.close().await;
                            w.logged_out=true;
                            let mut view=w.view.write().unwrap();
                            view.reset("stopped");
                            view.lock_denied=true;
                            5000
                        },
                        Ok(None)=>{w.close().await;w.view.write().unwrap().reset("stopped");5000},
                        Err(_)=>500,
                    }
                };
                next=tokio::time::Instant::now()+Duration::from_millis(delay);
            }
        }
    }
    w.close().await;
    // Include builds abandoned before Stop. Bound shutdown even if an
    // SDK call never returns. The owner then shuts down this runtime.
    let _ = timeout(STOP + STOP, async {
        while w.late.join_next().await.is_some() {}
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_snapshot_refresh_backs_off_only_after_startup() {
        let mut s = Snapshot::default();
        s.reset("running");
        assert_eq!(refresh_ms(&s, Duration::ZERO, true), 100);
        assert_eq!(refresh_ms(&s, Duration::from_secs(5), true), 2000);
        let later = Duration::from_secs(60);
        assert_eq!(refresh_ms(&s, later, true), 8000);
        assert_eq!(refresh_ms(&s, later, false), 2000);
        s.reset("needs-login");
        assert_eq!(refresh_ms(&s, Duration::ZERO, true), 400);
        assert_eq!(refresh_ms(&s, later, true), 2000);
        s.reset("needs-approval");
        assert_eq!(refresh_ms(&s, later, true), 15000);
    }

    #[tokio::test]
    async fn a_reconnect_keeps_ownership_of_an_unfinished_build() {
        let (finish, waiting) = tokio::sync::oneshot::channel::<()>();
        let mut worker = Worker {
            home: PathBuf::new(),
            cfg: Settings::parse("{}").unwrap(),
            view: Default::default(),
            device: None,
            building: Some(tokio::spawn(async move {
                waiting.await.unwrap();
                None
            })),
            late: JoinSet::new(),
            pumps: JoinSet::new(),
            listeners: JoinSet::new(),
            ports: Default::default(),
            logged_out: false,
            renewing: false,
            started: std::time::Instant::now(),
            expiry: None,
        };
        worker.command(Command::Reconnect).await;
        assert!(worker.building.is_none());
        assert_eq!(worker.late.len(), 1);
        worker.close().await;
        assert_eq!(worker.late.len(), 1);
        finish.send(()).unwrap();
        timeout(STOP, worker.late.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(worker.late.is_empty());
    }
}
