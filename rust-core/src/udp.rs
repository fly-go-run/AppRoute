// SOCKS5 UDP ASSOCIATE and native UDPWire flows share the same routing.
// Each destination has an independent bounded worker. Only DIRECT endpoints
// from the same caller may share a socket.
pub(crate) mod direct;
mod path;
use crate::{
    engine::State,
    policy::{Exit, Flow, Protocol},
    ss, wire,
};
pub(crate) use direct::Pool;
pub(crate) use path::Path;
use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::OwnedSemaphorePermit,
    task::{AbortHandle, JoinSet},
    time::timeout,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const IDLE: Duration = Duration::from_secs(90);
// Swift UDPFlowPump uses the same interval. A reader runs independently
// for each destination, so receiving from the app alone isn't sufficient.
const MAC_IDLE: Duration = Duration::from_secs(300);
const MAX_DESTINATIONS: usize = 32;
const MAX_PACKET: usize = 65536;

// Suppress repeated setup failures for a short burst. The cache belongs
// to one caller/identity and is invalidated together with its routes.
pub(crate) struct Failures<K>(HashMap<K, Instant>);

impl<K: Eq + std::hash::Hash> Failures<K> {
    pub(crate) fn new() -> Self {
        Self(HashMap::new())
    }
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
    pub(crate) fn contains<Q: ?Sized + Eq + std::hash::Hash>(&self, key: &Q) -> bool
    where
        K: std::borrow::Borrow<Q>,
    {
        self.0.get(key).is_some_and(|until| *until > Instant::now())
    }
    pub(crate) fn record(&mut self, key: K) {
        let now = Instant::now();
        if self.0.len() >= 128 {
            self.0.retain(|_, until| *until > now);
            if self.0.len() >= 128 {
                return;
            }
        }
        self.0.insert(key, now + Duration::from_secs(2));
    }
}

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

// Return the address length including ATYP and port. Reject fragmentation
// and never parse unauthenticated Shadowsocks data here.
fn addr_len(data: &[u8]) -> Option<usize> {
    let n = match data.first()? {
        1 => 7,
        4 => 19,
        3 => 4 + *data.get(1)? as usize,
        _ => return None,
    };
    (data.len() >= n).then_some(n)
}

// Each SS association is scoped to one destination. A server doing DNS
// can return a numeric peer for a name. Never expose that unverified IP
// as a new endpoint to the caller.
fn ss_reply_header(target: &[u8], packet: &[u8]) -> Option<usize> {
    let n = addr_len(packet)?;
    let (peer, port) = packet[..n].split_at(n - 2);
    let (host, expected) = target.split_at_checked(target.len().checked_sub(2)?)?;
    if port != expected {
        return None;
    }
    let matches = match (host.first()?, peer[0]) {
        (3, 3) => host.get(2..)?.eq_ignore_ascii_case(&peer[2..]),
        (3, _) => true,
        _ => host == peer,
    };
    matches.then_some(n)
}

fn destination(a: &[u8]) -> io::Result<(String, u16)> {
    let n = addr_len(a).ok_or_else(invalid)?;
    let host = match a[0] {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(&a[1..5]).map_err(|_| invalid())?).to_string(),
        4 => Ipv6Addr::from(<[u8; 16]>::try_from(&a[1..17]).map_err(|_| invalid())?).to_string(),
        _ => std::str::from_utf8(&a[2..n - 2])
            .map_err(|_| invalid())?
            .to_owned(),
    };
    let port = u16::from_be_bytes([a[n - 2], a[n - 1]]);
    #[cfg(unix)]
    if port == 53 && host.contains('%') && crate::dns::native::resolver_address(&host).is_ok() {
        return Ok((host, port));
    }
    wire::validate(&host, port)?;
    Ok((host, port))
}

enum Transport {
    Direct,
    Socks,
    Shadowsocks(Arc<ss::Keys>),
    Modern(Box<crate::ss22::Packets>),
}

enum Channel {
    Direct(direct::Peer),
    #[cfg(unix)]
    Tailnet(
        tokio::sync::Mutex<tokio::net::unix::OwnedReadHalf>,
        tokio::sync::Mutex<tokio::net::unix::OwnedWriteHalf>,
    ),
    Quic(Box<crate::quic::Association>),
    Packet(UdpSocket, Transport),
    Stream(Box<crate::secure::PacketStream>),
}
// Each reactor can reuse one full-size datagram. Never keep it across
// socket readiness waits or truncate an encrypted packet to the TUN MTU.
thread_local! {
    static PACKET: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}
struct PacketBuffer(Vec<u8>);
impl PacketBuffer {
    fn take() -> Self {
        let mut bytes = PACKET.take();
        bytes.resize(MAX_PACKET + 262, 0);
        Self(bytes)
    }
}
impl Drop for PacketBuffer {
    fn drop(&mut self) {
        PACKET.set(std::mem::take(&mut self.0));
    }
}

struct Route {
    trace: crate::control::Trace,
    channel: Channel,
    fake_target: Option<Vec<u8>>,
    _slot: OwnedSemaphorePermit,
    meters: Arc<crate::metrics::Metrics>,
}

impl Route {
    async fn connect(
        state: &State,
        plan: crate::engine::Plan,
        port: u16,
        tunnel: bool,
        pool: &Pool,
        source: Option<SocketAddr>,
    ) -> io::Result<(Self, Option<TcpStream>)> {
        let plan = plan.resolve(port).await?;
        let exit = plan.exit;
        let host = &plan.host;
        let fake_target = plan.fake.then(|| wire::encode(host, port));
        // Port 53 on a transparent flow uses a real UDP association. Keep
        // its budget separate from long-lived video/QUIC destinations.
        let slots = if state.desktop.is_some() && port == 53 {
            &state.dns_slots
        } else {
            &state.udp_slots
        };
        let slot = match slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            // A just-evicted TUN task drops its permit on the next reactor turn.
            Err(_) if tunnel => {
                match timeout(Duration::from_millis(50), slots.clone().acquire_owned()).await {
                    Ok(Ok(slot)) => slot,
                    _ => {
                        state
                            .meters
                            .tun_udp_route_full
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        state
                            .meters
                            .tun_udp_full
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Err(ErrorKind::WouldBlock.into());
                    }
                }
            }
            Err(_) => return Err(ErrorKind::WouldBlock.into()),
        };
        let mut control = None;
        let (peer, transport) = match exit {
            #[cfg(unix)]
            Exit::Tailnet(bridge) => {
                let (reader, writer) = bridge.open(host, port, true).await?.into_split();
                return Ok((
                    Self {
                        trace: plan.trace,
                        channel: Channel::Tailnet(reader.into(), writer.into()),
                        fake_target,
                        meters: state.meters.clone(),
                        _slot: slot,
                    },
                    None,
                ));
            }
            Exit::Direct => {
                let peer = match plan.app_addr {
                    Some(ip) => SocketAddr::new(ip, port),
                    None => plan
                        .dns
                        .direct(host, port)
                        .await?
                        .into_iter()
                        .next()
                        .ok_or_else(invalid)?,
                };
                (peer, Transport::Direct)
            }
            Exit::Lookup | Exit::Group(_) | Exit::Dns | Exit::StrictDenied | Exit::Reject => {
                return Err(ErrorKind::PermissionDenied.into())
            }
            Exit::Proxy(n) if !n.supports_udp() => return Err(ErrorKind::Unsupported.into()),
            Exit::Proxy(n) => match n.kind {
                Protocol::Tuic | Protocol::Hysteria2 => {
                    let servers = plan.dns.real(&n.server, n.port).await?;
                    let assoc = n
                        .quic
                        .as_ref()
                        .ok_or_else(invalid)?
                        .packets(plan.dns.sockets(), &servers, host, port)
                        .await?;
                    return Ok((
                        Self {
                            trace: plan.trace,
                            channel: Channel::Quic(Box::new(assoc)),
                            fake_target,
                            meters: state.meters.clone(),
                            _slot: slot,
                        },
                        None,
                    ));
                }
                Protocol::Trojan | Protocol::Vless | Protocol::Vmess | Protocol::Anytls => {
                    let socket: crate::secure::Stream = if let Some(entry) = plan.entry {
                        wire::through(&entry, &n, &plan.dns).await?
                    } else {
                        let servers = plan.dns.real(&n.server, n.port).await?;
                        let socket = wire::connect_tcp(plan.dns.sockets(), &servers).await?;
                        socket.set_nodelay(true)?;
                        Box::new(socket)
                    };
                    let stream = crate::secure::PacketStream::open(&n, socket, host, port).await?;
                    return Ok((
                        Self {
                            trace: plan.trace,
                            channel: Channel::Stream(Box::new(stream)),
                            fake_target,
                            meters: state.meters.clone(),
                            _slot: slot,
                        },
                        None,
                    ));
                }
                Protocol::Http => return Err(ErrorKind::Unsupported.into()),
                Protocol::Ss => {
                    let peer = resolve(&plan.dns, &n.server, n.port).await?;
                    (
                        peer,
                        if let Some(k) = &n.modern {
                            Transport::Modern(Box::new(crate::ss22::Packets::new(k.clone())?))
                        } else {
                            Transport::Shadowsocks(n.keys.clone().ok_or_else(invalid)?)
                        },
                    )
                }
                Protocol::Socks5 => {
                    let servers = plan.dns.real(&n.server, n.port).await?;
                    let mut s = wire::connect_tcp(plan.dns.sockets(), &servers).await?;
                    s.set_nodelay(true)?;
                    let (relay, p) = wire::socks(&mut s, &n, 3, "0.0.0.0", 0).await?;
                    let mut ip = relay.parse::<IpAddr>().map_err(|_| invalid())?;
                    let upstream = s.peer_addr()?.ip();
                    if ip.is_unspecified() {
                        ip = upstream
                    }
                    if ip != upstream || p == 0 {
                        return Err(invalid());
                    }
                    control = Some(s);
                    (SocketAddr::new(ip, p), Transport::Socks)
                }
            },
        };
        if matches!(transport, Transport::Direct) {
            if let Some(peer) = pool.register(plan.dns.sockets(), source, peer)? {
                return Ok((
                    Self {
                        trace: plan.trace,
                        channel: Channel::Direct(peer),
                        fake_target,
                        meters: state.meters.clone(),
                        _slot: slot,
                    },
                    None,
                ));
            }
        }
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::from_std(plan.dns.sockets().outbound_udp(bind, peer)?)?;
        socket.connect(peer).await?;
        Ok((
            Self {
                trace: plan.trace,
                channel: Channel::Packet(socket, transport),
                fake_target,
                meters: state.meters.clone(),
                _slot: slot,
            },
            control,
        ))
    }

    fn traffic(&self) -> &crate::metrics::Traffic {
        self.meters.traffic(matches!(
            self.channel,
            Channel::Direct(_) | Channel::Packet(_, Transport::Direct)
        ))
    }

    async fn send(&self, packet: &[u8], header: usize, scratch: &mut Vec<u8>) -> io::Result<()> {
        let (socket, transport) = match &self.channel {
            #[cfg(unix)]
            Channel::Tailnet(_, writer) => {
                let data = &packet[header..];
                let mut w = writer.lock().await;
                w.write_u16(u16::try_from(data.len()).map_err(|_| invalid())?)
                    .await?;
                return w.write_all(data).await;
            }
            Channel::Direct(peer) => return peer.send(&packet[header..]).await,
            Channel::Quic(s) => return s.send(&packet[header..]).await,
            Channel::Stream(s) => return s.send(&packet[header..], scratch).await,
            Channel::Packet(socket, transport) => (socket, transport),
        };
        let mut rewritten;
        let packet = if let Some(addr) = self
            .fake_target
            .as_ref()
            .filter(|_| !matches!(transport, Transport::Direct))
        {
            rewritten = vec![0, 0, 0];
            rewritten.extend_from_slice(addr);
            rewritten.extend_from_slice(&packet[header..]);
            &rewritten
        } else {
            packet
        };
        let data = match transport {
            Transport::Direct => &packet[header..],
            Transport::Socks => packet,
            Transport::Modern(k) => {
                k.seal(scratch, &packet[3..])?;
                scratch
            }
            Transport::Shadowsocks(k) => {
                k.packet(scratch, &packet[3..])?;
                scratch
            }
        };
        socket.send(data).await?;
        Ok(())
    }

    async fn receive(&self, app: &Endpoint, addr: &[u8]) -> io::Result<()> {
        let mut buf = vec![0u8; 3 + addr.len()];
        let (socket, transport) = match &self.channel {
            #[cfg(unix)]
            Channel::Tailnet(reader, _) => {
                let offset = 3 + addr.len();
                buf[3..offset].copy_from_slice(addr);
                let mut r = reader.lock().await;
                loop {
                    let n = r.read_u16().await? as usize;
                    buf.resize(offset + n, 0);
                    r.read_exact(&mut buf[offset..]).await?;
                    app.send(&buf[..offset + n], &self.meters).await?;
                    if buf.capacity() > 16384 {
                        buf.truncate(offset);
                        buf.shrink_to_fit();
                    }
                    self.trace
                        .live
                        .down
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    self.traffic()
                        .udp_down
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Channel::Direct(peer) => {
                let source;
                let addr = if app.native() && self.fake_target.is_none() {
                    source = wire::encode(&peer.addr.ip().to_string(), peer.addr.port());
                    source.as_slice()
                } else {
                    addr
                };
                buf.truncate(3);
                buf.extend_from_slice(addr);
                let mut rx = peer.packets.lock().await;
                while let Some(packet) = rx.recv().await {
                    let n = packet.data.len() as u64;
                    match app {
                        Endpoint::Route(path) => path.forward(packet.data, packet.budget),
                        _ => {
                            buf.truncate(3 + addr.len());
                            buf.extend_from_slice(&packet.data);
                            app.send(&buf, &self.meters).await?;
                        }
                    }
                    self.trace
                        .live
                        .down
                        .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                    self.traffic()
                        .udp_down
                        .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                }
                return Ok(());
            }
            Channel::Stream(_) | Channel::Quic(_) => {
                let offset = 3 + addr.len();
                buf[3..offset].copy_from_slice(addr);
                loop {
                    let n = match &self.channel {
                        Channel::Stream(s) => s.recv(&mut buf, offset).await?,
                        Channel::Quic(s) => s.recv(&mut buf, offset).await?,
                        _ => return Err(invalid()),
                    };
                    app.send(&buf[..offset + n], &self.meters).await?;
                    if buf.capacity() > 16384 {
                        buf.truncate(offset);
                        buf.shrink_to_fit();
                    }
                    self.trace
                        .live
                        .down
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    self.traffic()
                        .udp_down
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Channel::Packet(socket, transport) => (socket, transport),
        };
        // A native direct response carries the actual sender IP even when
        // the application originally provided a hostname.
        let source;
        let addr =
            if matches!(transport, Transport::Direct) && app.native() && self.fake_target.is_none()
            {
                let peer = socket.peer_addr()?;
                source = wire::encode(&peer.ip().to_string(), peer.port());
                &source[..]
            } else {
                addr
            };
        let len = 3 + addr.len();
        loop {
            socket.readable().await?;
            let mut storage = PacketBuffer::take();
            let buf = &mut storage.0;
            buf[..3].fill(0);
            buf[3..len].copy_from_slice(addr);
            let start = match transport {
                Transport::Direct => len,
                Transport::Socks => 0,
                _ => 3,
            };
            let n = match socket.try_recv(&mut buf[start..]) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            };
            let out = match transport {
                Transport::Direct => &buf[..len + n],
                Transport::Socks => {
                    if n < 4 || buf[..3] != [0, 0, 0] || addr_len(&buf[3..n]).is_none() {
                        continue;
                    }
                    if matches!(app, Endpoint::Route(path) if path.verifies_socks_source())
                        && ss_reply_header(self.fake_target.as_deref().unwrap_or(addr), &buf[3..n])
                            .is_none()
                    {
                        continue;
                    }
                    &buf[..n]
                }
                Transport::Modern(_) | Transport::Shadowsocks(_) => {
                    let bytes = &mut buf[3..3 + n];
                    let Ok(plain) = (match transport {
                        Transport::Modern(k) => k.open(bytes),
                        Transport::Shadowsocks(k) => k.unpack(bytes),
                        _ => unreachable!(),
                    }) else {
                        continue;
                    };
                    let target = self.fake_target.as_deref().unwrap_or(addr);
                    let Some(h) = ss_reply_header(target, plain) else {
                        continue;
                    };
                    let size = plain.len() - h;

                    // The authenticated session has a single routed destination.
                    let offset = plain.as_ptr() as usize;
                    let pos = offset - buf.as_ptr() as usize + h;
                    if size + len > buf.len() {
                        continue;
                    }
                    buf.copy_within(pos..pos + size, len);
                    buf[..3].fill(0);
                    buf[3..len].copy_from_slice(addr);
                    &buf[..len + size]
                }
            };
            if let Some(n) = addr_len(&out[3..]) {
                self.trace.live.down.fetch_add(
                    (out.len() - 3 - n) as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                self.traffic().udp_down.fetch_add(
                    (out.len() - 3 - n) as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            if self.fake_target.is_some() && matches!(transport, Transport::Socks) {
                let Some(end) = addr_len(&out[3..]) else {
                    continue;
                };
                let mut restored = vec![0; 3];
                restored.extend_from_slice(addr);
                restored.extend_from_slice(&out[3 + end..]);
                app.send(&restored, &self.meters).await?;
            } else {
                app.send(out, &self.meters).await?;
            }
        }
    }
}

async fn resolve(dns: &crate::dns::Resolver, host: &str, port: u16) -> io::Result<SocketAddr> {
    dns.real(host, port)
        .await?
        .into_iter()
        .next()
        .ok_or_else(invalid)
}

async fn closed(control: &mut Option<TcpStream>) {
    if let Some(s) = control {
        let _ = s.read(&mut [0]).await;
    } else {
        std::future::pending::<()>().await
    }
}

struct Entry {
    input: tokio::sync::mpsc::Sender<crate::tun::PendingUdp>,
    path: Option<Path>,
    reader: AbortHandle,
    used: u64,
}

#[derive(Clone)]
pub(crate) struct Identity {
    pub native: Option<Arc<crate::control::Native>>,
    pub process: String,
    pub user: String,
    pub path: String,
    pub direct: bool,
    pub strict: bool,
}

#[cfg(unix)]
#[derive(Default)]
pub(crate) struct NativeOptions {
    pub hint: Option<(String, SocketAddr)>,
    pub by_query: bool,
}
/// Where a single-route endpoint's replies go (RR2): one (client,
/// destination) pair of the TUN stack (`tun.rs`) or of a gateway's UDP
/// TPROXY (`router/udp_pool.rs`).
pub(crate) trait ReturnPath: Send + Sync {
    /// The flow's client.
    fn client(&self) -> SocketAddr;
    /// A reply's payload.
    fn send(&self, payload: &[u8]);
    /// A direct socket's reply, with its share of a gateway's budget
    /// (`SocketBudget`), `None` without one.
    fn forward(&self, payload: Vec<u8>, budget: Option<OwnedSemaphorePermit>);
    /// Whether a SOCKS upstream's reply must name the flow's destination.
    fn verifies_socks_source(&self) -> bool {
        false
    }
}

pub(crate) enum Endpoint {
    /// A single route: TUN or a gateway's TPROXY.
    Route(Box<dyn ReturnPath>),
    Socks {
        socket: UdpSocket,
        peer: IpAddr,
        port: u16,
    },
    #[cfg(unix)]
    Native {
        options: NativeOptions,
        deadline: Option<std::sync::Mutex<tokio::time::Instant>>,
        socket: tokio::net::UnixDatagram,
        reason: std::sync::atomic::AtomicU8,
    },
}

#[cfg(unix)]
pub(crate) fn native_pair(
    options: NativeOptions,
) -> io::Result<(std::os::unix::net::UnixDatagram, Endpoint)> {
    let (app, peer) = std::os::unix::net::UnixDatagram::pair()?;
    for end in [&app, &peer] {
        let s = socket2::SockRef::from(end);
        crate::platform::sys::no_sigpipe(end)?;
        s.set_send_buffer_size(256 * 1024)?;
        s.set_recv_buffer_size(256 * 1024)?;
    }
    peer.set_nonblocking(true)?;
    Ok((
        app,
        Endpoint::Native {
            options,
            deadline: crate::platform::Target::current()
                .shares_udp_idle_deadline()
                .then(|| std::sync::Mutex::new(tokio::time::Instant::now() + MAC_IDLE)),
            socket: tokio::net::UnixDatagram::from_std(peer)?,
            reason: Default::default(),
        },
    ))
}

#[cfg(unix)]
impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Self::Native { socket, reason, .. } = self {
            // Runtime shutdown can cancel an idle task before it ever polls.
            // Bypass Tokio readiness here. The descriptor is nonblocking.
            let _ = socket2::SockRef::from(&*socket).send(&[0, *reason.get_mut()]);
        }
    }
}

impl Endpoint {
    fn native(&self) -> bool {
        !matches!(self, Self::Socks { .. })
    }
    fn activity(&self) {
        #[cfg(unix)]
        if let Self::Native {
            deadline: Some(deadline),
            ..
        } = self
        {
            let mut due = deadline.lock().unwrap();
            *due = tokio::time::Instant::now() + MAC_IDLE;
        }
    }

    // Recheck at expiry instead of waking the receiver on every reply.
    // Re-entering select! after reload/worker completion cannot extend the deadline.
    async fn recv_until_idle(
        &self,
        buf: &mut [u8],
        client: &mut Option<SocketAddr>,
    ) -> io::Result<Option<usize>> {
        #[cfg(unix)]
        if let Self::Native {
            deadline: Some(deadline),
            ..
        } = self
        {
            loop {
                let due = *deadline.lock().unwrap();
                if tokio::time::Instant::now() >= due {
                    return Ok(None);
                }
                if let Ok(result) = tokio::time::timeout_at(due, self.recv(buf, client)).await {
                    return result;
                }
            }
        }
        timeout(IDLE, self.recv(buf, client)).await?
    }

    async fn send(&self, packet: &[u8], meters: &crate::metrics::Metrics) -> io::Result<usize> {
        match self {
            Self::Route(path) => {
                let n = 3 + addr_len(&packet[3..]).ok_or_else(invalid)?;
                path.send(&packet[n..]);
                Ok(packet.len())
            }
            Self::Socks { socket, .. } => socket.send(packet).await,
            #[cfg(unix)]
            Self::Native { socket, .. } => {
                // Darwin can report a writable socket while a whole UDPWire
                // datagram no longer fits. Mirror the pump's bounded reply
                // queue: drop only this datagram. Waiting here also blocks DNS
                // and returning an error would penalize the remote destination.
                let n = if crate::platform::Target::current().drop_blocked_udp_reply() {
                    match socket2::SockRef::from(socket).send(&packet[3..]) {
                        Err(err)
                            if err.kind() == ErrorKind::WouldBlock
                                || err.raw_os_error() == Some(libc::ENOBUFS) =>
                        {
                            meters
                                .native_udp_reply_dropped
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return Ok(0);
                        }
                        result => result?,
                    }
                } else {
                    socket.send(&packet[3..]).await?
                };
                self.activity();
                Ok(n)
            }
        }
    }
    // Normalize both front ends to an unfragmented SOCKS datagram. Read
    // one extra byte so an oversized native message never becomes valid
    // by truncation. Only a valid frame can pin the local SOCKS sender.
    async fn recv(
        &self,
        buf: &mut [u8],
        client: &mut Option<SocketAddr>,
    ) -> io::Result<Option<usize>> {
        loop {
            match self {
                Self::Route(_) => unreachable!("TUN and TPROXY own a single route"),
                Self::Socks { socket, peer, port } => {
                    let (n, src) = socket.recv_from(buf).await?;
                    if src.ip() != *peer
                        || (*port != 0 && src.port() != *port)
                        || client.is_some_and(|c| c != src)
                        || n < 4
                        || buf[..3] != [0, 0, 0]
                    {
                        continue;
                    }
                    if client.is_none() {
                        let Some(k) = addr_len(&buf[3..n]) else {
                            continue;
                        };
                        if destination(&buf[3..3 + k]).is_err() {
                            continue;
                        }
                        socket.connect(src).await?;
                        *client = Some(src);
                    }
                    return Ok(Some(n));
                }
                #[cfg(unix)]
                Self::Native { socket, reason, .. } => {
                    let n = socket.recv(&mut buf[3..]).await?;
                    if n == 0 {
                        continue;
                    }
                    if buf[3] == 0 {
                        if n == 2 {
                            reason.store(3, std::sync::atomic::Ordering::Relaxed);
                        }
                        return Ok(None);
                    }
                    if n + 3 == buf.len() {
                        continue;
                    }
                    if let Some(header) = addr_len(&buf[3..n + 3]) {
                        if n - header <= 65535 {
                            self.activity();
                        }
                    }
                    return Ok(Some(n + 3));
                }
            }
        }
    }
}

pub async fn associate(
    mut control: TcpStream,
    r: wire::Request,
    state: &Arc<State>,
) -> io::Result<()> {
    let peer = control.peer_addr()?.ip();
    if !r
        .host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip == peer || ip.is_unspecified())
    {
        return wire::reply(&mut control, true, 2).await;
    }
    let app = UdpSocket::bind((LOCAL, 0)).await?;
    let mut reply = vec![5, 0, 0];
    reply.extend(wire::encode("127.0.0.1", app.local_addr()?.port()));
    control.write_all(&reply).await?;
    forward(
        Endpoint::Socks {
            socket: app,
            peer,
            port: r.port,
        },
        Some(control),
        Identity {
            native: None,
            process: "本地代理".into(),
            path: String::new(),
            user: "local-proxy".into(),
            direct: false,
            strict: false,
        },
        state,
    )
    .await
}

pub(crate) fn refuse_quic(plan: &crate::engine::Plan, port: u16) -> bool {
    if port != 443
        || !matches!(
            plan.exit,
            Exit::Lookup | Exit::Proxy(_) | Exit::Reject | Exit::StrictDenied
        )
    {
        return false;
    }
    if matches!(plan.exit, Exit::Proxy(_) | Exit::Lookup) {
        plan.trace.fail("quic-blocked");
    }
    true
}

pub(crate) trait QueuePermit {
    fn dequeue(self, ready: Instant);
}

impl QueuePermit for Option<OwnedSemaphorePermit> {
    fn dequeue(self, _ready: Instant) {
        drop(self);
    }
}

pub(crate) async fn serve_route<P: QueuePermit>(
    app: &Endpoint,
    mut input: tokio::sync::mpsc::Receiver<(Vec<u8>, P)>,
    plan: crate::engine::Plan,
    addr: &[u8],
    port: u16,
    state: &State,
    pool: &Pool,
) -> io::Result<()> {
    let source = match app {
        Endpoint::Route(path) => Some(path.client()),
        _ => None,
    };
    let (route, mut control) = timeout(
        Duration::from_secs(10),
        Route::connect(state, plan, port, source.is_some(), pool, source),
    )
    .await??;
    route.trace.ready();
    let ready = Instant::now();
    let send = async {
        let mut scratch = Vec::new();
        while let Some((packet, permit)) = input.recv().await {
            permit.dequeue(ready);
            let header = 3 + addr.len();
            timeout(
                Duration::from_secs(5),
                route.send(&packet, header, &mut scratch),
            )
            .await??;
            let size = (packet.len() - header) as u64;
            route
                .trace
                .live
                .up
                .fetch_add(size, std::sync::atomic::Ordering::Relaxed);
            route
                .traffic()
                .udp_up
                .fetch_add(size, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    };
    tokio::select! {
        _=route.trace.live.cancelled()=>Ok(()),
        _=closed(&mut control)=>Ok(()),
        result=route.receive(app,addr)=>result,
        result=send=>result,
    }
}

pub(crate) async fn forward(
    endpoint: Endpoint,
    mut control: Option<TcpStream>,
    id: Identity,
    state: &Arc<State>,
) -> io::Result<()> {
    let app = Arc::new(endpoint);
    let mut changes = state.reload.subscribe();
    let mut routes: HashMap<Vec<u8>, Entry> = HashMap::new();
    let mut failures = Failures::<Vec<u8>>::new();
    let mut serial = 0u64;
    let mut readers = JoinSet::<(Vec<u8>, bool)>::new();
    let mut epoch = state.udp_epoch.load(std::sync::atomic::Ordering::Acquire);
    let new_pool = || {
        #[cfg(unix)]
        if matches!(
            &*app,
            Endpoint::Native {
                deadline: Some(_),
                ..
            }
        ) {
            return Pool::measured(state.meters.clone());
        }
        Pool::default()
    };
    let mut pool = new_pool();
    let mut current = Arc::downgrade(&*state.policy.read().map_err(|_| invalid())?);
    let mut restored_direct = false;
    let mut queries = JoinSet::<Vec<u8>>::new();
    let mut client = None;
    let mut buf = vec![0u8; 3 + 259 + 65535 + 1];
    loop {
        let next = tokio::select! {
            biased;
            _=closed(&mut control)=>break,
            _=changes.changed()=>{
                let policy = state.policy.read().map_err(|_| invalid())?.clone();
                let next_epoch = state.udp_epoch.load(std::sync::atomic::Ordering::Acquire);
                let reset = epoch != next_epoch;
                let next = Arc::downgrade(&policy);
                if reset || !current.ptr_eq(&next) {
                    queries.abort_all();
                }
                current = next;
                if reset {
                    epoch = next_epoch;
                    pool = new_pool();
                }
                routes.retain(|_,entry| {
                    let keep = !reset && entry.path.as_ref().is_some_and(|p| p.unchanged(&policy,&id));
                    if !keep { entry.reader.abort(); }
                    keep
                });
                failures.clear();
                continue
            }
            Some(reply)=queries.join_next(), if !queries.is_empty()=>{
                if let Ok(response)=reply{
                    if !response.is_empty() && !changes.has_changed().unwrap_or(true) {app.send(&response, &state.meters).await?;}
                }
                continue
            }
            Some(done)=readers.join_next_with_id(), if !readers.is_empty()=>{
                if let Ok((id, (a, failed)))=done{
                    if routes.get(&a).is_some_and(|entry|entry.reader.id()==id) {
                        if failed { failures.record(a.clone()); }
                        routes.remove(&a);
                    }
                }
                continue
            }
            result=app.recv_until_idle(&mut buf,&mut client)=>result?,
        };
        let Some(size) = next else { break };
        let Some(n) = addr_len(&buf[3..size]) else {
            continue;
        };
        if size - 3 - n > 65535 {
            continue;
        }
        let addr = &buf[3..3 + n];
        if failures.contains(addr) {
            continue;
        }
        if !routes.contains_key(addr) {
            let Ok((host, port)) = destination(addr) else {
                continue;
            };
            let (source, in_port, kind, in_name) = match &*app {
                Endpoint::Socks { .. } => (
                    client,
                    control
                        .as_ref()
                        .and_then(|s| s.local_addr().ok())
                        .map(|a| a.port()),
                    "SOCKS5",
                    "mixed",
                ),
                Endpoint::Route(_) => unreachable!("TUN and TPROXY own a single route"),
                #[cfg(unix)]
                Endpoint::Native { .. } => (None, None, "TUNNEL", "native"),
            };
            let mut flow = Flow {
                udp: true,
                source,
                in_port,
                kind,
                in_name,
                host: &host,
                port,
                process: &id.process,
                path: &id.path,
                user: &id.user,
                strict: id.strict,
            };
            let mut hint = None;
            #[cfg(unix)]
            if let Endpoint::Native { options, .. } = &*app {
                let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
                if state.desktop.is_some()
                    && port == 53
                    && !id.direct
                    && !ip.is_some_and(crate::tailnet::contains)
                {
                    let Ok(query) = crate::dns::native::Query::new(&flow, options.by_query) else {
                        continue;
                    };
                    let query = query.tracked(state, id.native.clone());
                    if queries.len() >= 32 {
                        continue;
                    }
                    let Ok(permit) = state.dns_slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let Ok(policy) = state.policy.read().map(|p| p.clone()) else {
                        continue;
                    };
                    let mut packet = buf[..size].to_vec();
                    state
                        .meters
                        .dns
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    queries.spawn(async move {
                        let _permit = permit;
                        let Ok(answer) = query.answer(&policy, &packet[3 + n..]).await else {
                            return Vec::new();
                        };
                        packet.truncate(3 + n);
                        packet.extend(answer);
                        packet
                    });
                    continue;
                }
                if let Some((name, peer)) = &options.hint {
                    if ip == Some(peer.ip())
                        && peer.port() == port
                        && !crate::tailnet::contains(peer.ip())
                        && state.resolver().is_ok_and(|d| d.valid_hint(peer.ip()))
                    {
                        flow.host = name;
                        hint = Some(peer.ip());
                    }
                }
            }
            if host.contains('%') {
                continue;
            }
            if let Some(native) = &id.native {
                if state
                    .resolver()
                    .is_ok_and(|dns| dns.restore(flow.host).is_err())
                {
                    native.missing_fake();
                    continue;
                }
            }
            if id.direct
                && !restored_direct
                && !state
                    .resolver()
                    .is_ok_and(|dns| matches!(dns.restore(flow.host), Ok(Some(_))))
            {
                continue;
            }
            let Ok(mut plan) = state.plan_with_override(flow, id.direct) else {
                failures.record(addr.to_vec());
                continue;
            };
            if let Some(ip) = hint {
                plan.use_hint(ip);
                // Preserve the original peer on replies and use the domain in
                // proxy headers even for SOCKS and Shadowsocks packet mode.
                plan.fake = true;
            }
            plan.trace.native(id.native.clone());
            if matches!(plan.exit, Exit::Dns) {
                state
                    .meters
                    .dns
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Ok(out) = plan.dns.answer(&buf[3 + n..size], false, plan.strict).await {
                    let mut answer = buf[..3 + n].to_vec();
                    answer.extend(out);
                    if !changes.has_changed().unwrap_or(true) {
                        app.send(&answer, &state.meters).await?;
                    }
                }
                continue;
            }
            let quic = app.native() && refuse_quic(&plan, port);
            if quic || matches!(plan.exit, Exit::StrictDenied) {
                #[cfg(unix)]
                if let Endpoint::Native { reason, .. } = &*app {
                    reason.store(
                        if quic { 1 } else { 2 },
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    break;
                }
                continue;
            }
            if matches!(plan.exit, Exit::Reject) {
                failures.record(addr.to_vec());
                continue;
            }
            if matches!(&plan.exit, Exit::Proxy(node) if !node.supports_udp()) {
                plan.trace.fail("udp-unsupported");
                failures.record(addr.to_vec());
                continue;
            }
            restored_direct |= id.direct && plan.fake;
            let path = Path::capture(&flow, &plan, hint);
            if routes.len() >= MAX_DESTINATIONS {
                let oldest = routes.iter().min_by_key(|(_, v)| v.used).unwrap().0.clone();
                if let Some(old) = routes.remove(&oldest) {
                    old.reader.abort();
                }
            }
            let (input, rx) = tokio::sync::mpsc::channel(16);
            let (endpoint, a, state, pool) =
                (app.clone(), addr.to_vec(), state.clone(), pool.clone());
            let reader = readers.spawn(async move {
                let failed = serve_route(&endpoint, rx, plan, &a, port, &state, &pool)
                    .await
                    .is_err();
                (a, failed)
            });
            routes.insert(
                addr.to_vec(),
                Entry {
                    input,
                    path,
                    reader,
                    used: serial,
                },
            );
        }
        if let Some(entry) = routes.get_mut(addr) {
            serial = serial.wrapping_add(1);
            entry.used = serial;
            if let Ok(permit) = entry.input.try_reserve() {
                permit.send((buf[..size].to_vec(), None));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn native_idle_is_bidirectional_and_not_extended_by_repoll() {
        if !crate::platform::Target::current().shares_udp_idle_deadline() {
            return;
        }
        use tokio::time::{advance, Instant};
        let meters = crate::metrics::Metrics::default();
        let (socket, app) = native_pair(NativeOptions::default()).unwrap();
        let mut buf = [0; 128];
        let mut client = None;
        let packet = [0, 0, 0, 1, 192, 0, 2, 1, 1, 1, 42];
        // One upload, then ten minutes without another upload. The recv
        // remains pending across both of the original timeout boundaries.
        socket.send(&packet[3..]).unwrap();
        assert_eq!(
            app.recv_until_idle(&mut buf, &mut client).await.unwrap(),
            Some(packet.len())
        );
        {
            let pending = app.recv_until_idle(&mut buf, &mut client);
            tokio::pin!(pending);
            for _ in 0..6 {
                tokio::select! {
                    _ = &mut pending => panic!("closed while receiving replies"),
                    _ = tokio::time::sleep(Duration::from_secs(100)) => {}
                }
                app.send(&packet, &meters).await.unwrap();
                let mut out = [0; 32];
                assert_eq!(socket.recv(&mut out).unwrap(), packet.len() - 3);
            }
        }
        // Upload only, then alternating packets.
        for i in 0..8 {
            advance(Duration::from_secs(150)).await;
            socket.send(&packet[3..]).unwrap();
            assert_eq!(
                app.recv_until_idle(&mut buf, &mut client).await.unwrap(),
                Some(packet.len())
            );
            if i >= 4 {
                app.send(&packet, &meters).await.unwrap();
            }
        }
        let last = Instant::now();
        advance(Duration::from_secs(299)).await;
        assert_eq!(
            app.recv_until_idle(&mut buf, &mut client).await.unwrap(),
            None
        );
        assert_eq!(last.elapsed(), Duration::from_secs(300));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_reply_backpressure_drops_only_the_current_datagram() {
        if !crate::platform::Target::current().drop_blocked_udp_reply() {
            return;
        }
        let (socket, app) = native_pair(NativeOptions::default()).unwrap();
        socket.set_nonblocking(true).unwrap();
        let meters = crate::metrics::Metrics::default();
        let mut packet = vec![42; 1203];
        packet[..10].copy_from_slice(&[0, 0, 0, 1, 192, 0, 2, 1, 1, 1]);
        let mut queued = 0;
        for _ in 0..1024 {
            let n = timeout(Duration::from_secs(1), app.send(&packet, &meters))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            assert_eq!(n, 1200);
            queued += 1;
        }
        assert!(queued > 0 && queued < 1024);
        assert_eq!(meters.snapshot()["nativeUdpReplyDropped"], 1);
        let mut buf = [0; 1200];
        for _ in 0..queued {
            assert_eq!(socket.recv(&mut buf).unwrap(), 1200);
        }
        assert_eq!(app.send(&packet, &meters).await.unwrap(), 1200);
        assert_eq!(socket.recv(&mut buf).unwrap(), 1200);
        assert_eq!(buf.as_slice(), &packet[3..]);
        drop(socket);
        assert!(app.send(&packet, &meters).await.is_err());
        assert_eq!(meters.snapshot()["nativeUdpReplyDropped"], 1);
    }

    #[test]
    fn ss_reply_only_accepts_the_routed_peer() {
        let target = wire::encode("192.0.2.1", 443);
        let remote_name = wire::encode("example.test", 443);
        let mut packet = target.clone();
        packet.extend(b"body");
        assert_eq!(ss_reply_header(&target, &packet), Some(target.len()));
        assert_eq!(ss_reply_header(&remote_name, &packet), Some(target.len()));
        assert_eq!(
            ss_reply_header(&remote_name, &wire::encode("EXAMPLE.test", 443)),
            Some(remote_name.len())
        );
        assert!(ss_reply_header(&target, &wire::encode("192.0.2.2", 443)).is_none());
        assert!(ss_reply_header(&target, &wire::encode("192.0.2.1", 444)).is_none());
        assert!(ss_reply_header(&remote_name, &wire::encode("other.test", 443)).is_none());
        assert!(ss_reply_header(&remote_name, &wire::encode("192.0.2.1", 444)).is_none());
        assert!(ss_reply_header(&target, &packet[..4]).is_none());
    }

    #[test]
    fn failures_expire_and_have_a_hard_limit() {
        let mut failures = Failures::new();
        for i in 0..512 {
            failures.record(i);
        }
        assert_eq!(failures.0.len(), 128);
        assert!(failures.contains(&1));
        failures
            .0
            .insert(1, Instant::now() - Duration::from_secs(1));
        assert!(!failures.contains(&1));
        failures.record(512);
        assert!(failures.contains(&512));
        failures.clear();
        assert!(!failures.contains(&512));
    }

    #[tokio::test]
    async fn desktop_dns_has_its_own_route_budget() {
        let p = crate::policy::Policy::compile(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let desktop = crate::desktop::Desktop::new(None);
        let core = crate::engine::Core::start_policy(p, Some(desktop)).unwrap();
        let state = &core.state;
        let plan = |port| {
            state
                .plan(Flow {
                    host: "127.0.0.1",
                    port,
                    process: "Test",
                    path: "",
                    user: "",
                    strict: false,
                    udp: true,
                    source: Some("127.0.0.1:48934".parse().unwrap()),
                    in_port: None,
                    kind: "NATIVE",
                    in_name: "native",
                })
                .unwrap()
        };
        let _full = state.udp_slots.clone().try_acquire_many_owned(256).unwrap();
        assert!(
            matches!(Route::connect(state,plan(443),443,false,&Pool::default(),None).await, Err(e) if e.kind()==ErrorKind::WouldBlock)
        );
        // Connect only. The test sends nothing to the machine's resolver.
        let route = Route::connect(state, plan(53), 53, false, &Pool::default(), None)
            .await
            .unwrap();
        assert_eq!(state.dns_slots.available_permits(), 255);
        drop(route);
        assert_eq!(state.dns_slots.available_permits(), 256);
        assert_eq!(state.udp_slots.available_permits(), 0);
    }
}
