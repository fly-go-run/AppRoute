// An in-memory IP interface. The host owns the OS tunnel and supplies raw
// IPv4/IPv6 frames. No device, route or DNS settings are changed here.
use crate::{
    engine::State,
    policy::{Exit, Flow},
    udp, wire,
};
use ring::rand::{SecureRandom, SystemRandom};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::{tcp, udp as datagram},
    time::{Duration as Delay, Instant as Tick},
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket,
        UdpPacket,
    },
};
use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::atomic::Ordering,
    sync::{mpsc as blocking, Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore},
    task::{JoinHandle, JoinSet},
};

const MAX_TCP: usize = 256;
const MAX_SYN: usize = 96;
const MAX_UDP: usize = 256;
const MAX_PORTS: usize = 256;
// One full ingress batch can target one peer. Slots past 16 draw
// from a stack-wide allowance, released on dequeue or cancellation.
const UDP_BASE: usize = 16;
const UDP_QUEUE: usize = BATCH;
const UDP_EXTRA: usize = 128;
pub(crate) type PendingUdp = (Vec<u8>, Option<OwnedSemaphorePermit>);
const MAX_DNS_IN_FLIGHT: usize = 64;
const QUEUE: usize = 128;
const BATCH: usize = 64;
const MAX_BYTES: usize = 512 * 1024;
const WINDOW: usize = 16384;
const IDLE: Duration = Duration::from_secs(90);
const SYN_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN: Duration = Duration::from_secs(30);
// An admission can reclaim a spare slot as well as replace an idle peer.
const TRIM_BATCH: usize = 2;

#[derive(Clone, Copy, Default)]
struct Budget(u8);
impl Budget {
    fn limit(self, cap: usize) -> usize {
        [cap, 160, 64][self.0 as usize]
    }
    fn syn(self) -> usize {
        [MAX_SYN, 48, 16][self.0 as usize]
    }
    fn udp(self, replied: bool) -> Duration {
        Duration::from_secs(if replied { [90, 60, 30] } else { [15, 10, 5] }[self.0 as usize])
    }
    fn tcp_idle(self) -> Duration {
        Duration::from_secs([180, 120, 60][self.0 as usize])
    }
}

type Pair = (SocketAddr, SocketAddr);
pub(crate) type Reply = (Pair, Vec<u8>);
pub(crate) type TaggedReply = (u64, Reply);

/// One UDP pair's replies back into the stack (`udp::ReturnPath`).
struct UdpReturn {
    pair: Pair,
    serial: u64,
    reply: mpsc::Sender<TaggedReply>,
    meters: Arc<crate::metrics::Metrics>,
}
impl udp::ReturnPath for UdpReturn {
    fn client(&self) -> SocketAddr {
        self.pair.0
    }
    fn send(&self, payload: &[u8]) {
        self.forward(payload.to_vec(), None);
    }
    fn forward(&self, payload: Vec<u8>, _: Option<OwnedSemaphorePermit>) {
        if self
            .reply
            .try_send((self.serial, (self.pair, payload)))
            .is_err()
        {
            self.meters
                .tun_udp_reply_full
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub struct Tunnel {
    mtu: usize,
    meters: Arc<crate::metrics::Metrics>,
    input: mpsc::Sender<Vec<u8>>,
    output: Mutex<blocking::Receiver<Outbound>>,
    task: JoinHandle<()>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Tunnel {
    pub(crate) fn start(
        rt: &tokio::runtime::Handle,
        state: Arc<State>,
        mtu: usize,
        identity: udp::Identity,
    ) -> io::Result<Self> {
        if !(1280..=9000).contains(&mtu) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let (input, rx) = mpsc::channel(QUEUE);
        let (tx, output) = blocking::sync_channel(QUEUE);
        let meters = state.meters.clone();
        let mut stack = Stack::new(mtu, Output::Batch(tx), state, identity)?;
        let task = rt.spawn(async move { stack.run(rx).await });
        Ok(Self {
            mtu,
            meters,
            input,
            output: Mutex::new(output),
            task,
        })
    }

    /// Same batch header as AppRoute's iOS bridge. Validate the whole batch
    /// and reserve capacity before enqueuing anything.
    pub fn inject(&self, mut data: &[u8]) -> io::Result<usize> {
        if data.is_empty() || data.len() > MAX_BYTES {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut frames = Vec::new();
        while !data.is_empty() {
            if data.len() < 6 || frames.len() >= BATCH {
                return Err(ErrorKind::InvalidData.into());
            }
            let n = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize;
            if !(20..=self.mtu).contains(&n) || n > data.len() - 5 || data[0] != data[5] >> 4 {
                return Err(ErrorKind::InvalidData.into());
            }
            let packet = &data[5..5 + n];
            if header(packet).is_none() {
                return Err(ErrorKind::InvalidData.into());
            }
            frames.push(packet);
            data = &data[5 + n..];
        }
        let count = frames.len();
        let slots = self.input.try_reserve_many(count).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                self.meters
                    .tun_input_full
                    .fetch_add(count as u64, Ordering::Relaxed);
                ErrorKind::WouldBlock
            }
            mpsc::error::TrySendError::Closed(_) => ErrorKind::BrokenPipe,
        })?;
        for (slot, packet) in slots.zip(frames) {
            slot.send(packet.to_vec())
        }
        Ok(count)
    }

    pub fn cancel(&self) {
        self.task.abort();
    }

    /// A short buffer never consumes a packet. Block for only the first frame.
    pub fn read(&self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        if buf.len() < self.mtu + 5 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let rx = self.output.lock().map_err(|_| ErrorKind::BrokenPipe)?;
        let mut used = 0;
        for _ in 0..BATCH {
            if buf.len().min(MAX_BYTES) - used < self.mtu + 5 {
                break;
            }
            let (packet, _slot) = if used == 0 {
                if wait == Duration::MAX {
                    rx.recv().map_err(|_| ErrorKind::BrokenPipe)?
                } else {
                    match rx.recv_timeout(wait.min(Duration::from_secs(1))) {
                        Ok(p) => p,
                        Err(blocking::RecvTimeoutError::Timeout) => break,
                        Err(_) => return Err(ErrorKind::BrokenPipe.into()),
                    }
                }
            } else if let Ok(p) = rx.try_recv() {
                p
            } else {
                break;
            };
            let n = packet.len();
            buf[used] = packet[0] >> 4;
            buf[used + 1..used + 5].copy_from_slice(&(n as u32).to_le_bytes());
            buf[used + 5..used + 5 + n].copy_from_slice(&packet);
            used += 5 + n;
        }
        Ok(used)
    }
}

fn header(data: &[u8]) -> Option<(IpAddr, IpAddr, IpProtocol, &[u8])> {
    match data.first()? >> 4 {
        4 => {
            let p = Ipv4Packet::new_checked(data).ok()?;
            if usize::from(p.total_len()) != data.len()
                || p.more_frags()
                || p.frag_offset() != 0
                || !p.verify_checksum()
            {
                return None;
            }
            Some((
                p.src_addr().into(),
                p.dst_addr().into(),
                p.next_header(),
                p.payload(),
            ))
        }
        6 => {
            let p = Ipv6Packet::new_checked(data).ok()?;
            if p.total_len() != data.len() {
                return None;
            }
            Some((
                p.src_addr().into(),
                p.dst_addr().into(),
                p.next_header(),
                p.payload(),
            ))
        }
        _ => None,
    }
}

// One credit per frame, released by the host reader. Reserve before
// smoltcp commits a transmission, including the response to an RX packet.
type Outbound = (Vec<u8>, OwnedSemaphorePermit);
enum Output {
    Batch(blocking::SyncSender<Outbound>),
    #[cfg(unix)]
    Fd(mpsc::Sender<Outbound>),
}
impl Output {
    fn send(&self, data: Outbound) -> bool {
        match self {
            Self::Batch(tx) => tx.try_send(data).is_ok(),
            #[cfg(unix)]
            Self::Fd(tx) => tx.try_send(data).is_ok(),
        }
    }
}

struct Port {
    meters: Arc<crate::metrics::Metrics>,
    mtu: usize,
    rx: Option<Vec<u8>>,
    tx: Output,
    credits: Arc<Semaphore>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(
    &'a Output,
    usize,
    &'a crate::metrics::Metrics,
    OwnedSemaphorePermit,
);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut data = vec![0; len];
        let result = f(&mut data);
        if (20..=self.1).contains(&len) && !self.0.send((data, self.3)) {
            self.2.tun_output_full.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}
impl Device for Port {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Tick) -> Option<(Rx, Tx<'_>)> {
        self.rx.as_ref()?;
        let credit = self.credits.clone().try_acquire_owned().ok()?;
        Some((
            Rx(self.rx.take()?),
            Tx(&self.tx, self.mtu, &self.meters, credit),
        ))
    }
    fn transmit(&mut self, _: Tick) -> Option<Tx<'_>> {
        Some(Tx(
            &self.tx,
            self.mtu,
            &self.meters,
            self.credits.clone().try_acquire_owned().ok()?,
        ))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct Ready(Notify);
impl Wake for Ready {
    fn wake(self: Arc<Self>) {
        self.0.notify_one()
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one()
    }
}
type PolicyHost = (String, Option<IpAddr>);
struct Pipe {
    // Keep the original name even if the fake-IP pool wraps while we are connected.
    // What a reload checks the flow by: the destination address, or the
    // sniffed name with that address once the first bytes named it.
    policy_host: Option<Arc<std::sync::Mutex<PolicyHost>>>,
    stream: DuplexStream,
    eof: bool,
    reset_required: Arc<std::sync::atomic::AtomicBool>,
    worker: JoinHandle<()>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.worker.abort()
    }
}
struct Stream {
    handle: SocketHandle,
    pipe: Option<Pipe>,
    last: Instant,
    closing: bool,
}
// The stack is the only sender. A concurrent dequeue can only free space.
// Never wait behind a busy peer: TCP, DNS and other flows share this task.
fn enqueue_udp(
    input: &mpsc::Sender<PendingUdp>,
    packet: Vec<u8>,
    budget: Budget,
    extra: &Arc<Semaphore>,
) -> Result<bool, mpsc::error::TrySendError<Vec<u8>>> {
    use mpsc::error::TrySendError::{Closed, Full};
    let slot = match input.try_reserve() {
        Ok(slot) => slot,
        Err(Closed(())) => return Err(Closed(packet)),
        Err(Full(())) => return Err(Full(packet)),
    };
    let burst = input.capacity() < UDP_QUEUE - UDP_BASE;
    let permit = if burst {
        if budget.0 != 0 {
            return Err(Full(packet));
        }
        match extra.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => return Err(Full(packet)),
        }
    } else {
        None
    };
    slot.send((packet, permit));
    Ok(burst)
}

struct Datagram {
    path: Option<udp::Path>,
    input: mpsc::Sender<PendingUdp>,
    worker: tokio::task::AbortHandle,
    serial: u64,
    replied: bool,
    last: Instant,
}
impl Drop for Datagram {
    fn drop(&mut self) {
        self.worker.abort()
    }
}
// Keep the 96-socket half-open budget. During a connect burst, a small
// queue of header-only SYNs bridges the gap until ACKs arrive, for as long
// as the instance's `Resilience::syn_hold` (Android). No socket buffers,
// owner decisions or payloads are retained here.
struct SynBacklog(
    std::collections::VecDeque<(Instant, Pair, Vec<u8>)>,
    Option<Duration>,
);

impl SynBacklog {
    fn new(hold: Option<Duration>) -> Self {
        Self(Default::default(), hold)
    }

    fn enabled(&self) -> bool {
        self.1.is_some()
    }

    fn expire(&mut self) {
        let Some(hold) = self.1 else {
            return;
        };
        while self.0.front().is_some_and(|(t, _, _)| t.elapsed() >= hold) {
            self.0.pop_front();
        }
    }

    fn defer(&mut self, pair: Pair, bytes: &[u8]) -> bool {
        if !self.enabled() {
            return false;
        }
        self.expire();
        if self.0.iter().any(|(_, pending, _)| *pending == pair) {
            return true;
        }
        if self.0.len() >= MAX_TCP - MAX_SYN || bytes.len() > 128 {
            return false;
        }
        self.0.push_back((Instant::now(), pair, bytes.to_vec()));
        true
    }
}

struct Stack {
    start: Instant,
    device: Port,
    iface: Interface,
    sockets: SocketSet<'static>,
    pending_syn: SynBacklog,
    streams: HashMap<Pair, Stream>,
    ports: HashMap<u16, (SocketHandle, Instant)>,
    datagrams: HashMap<Pair, Datagram>,
    pool: udp::Pool,
    udp_epoch: u64,
    last_publish: Instant,
    udp_extra: Arc<Semaphore>,
    failures: udp::Failures<Pair>,
    dns_queries: JoinSet<Option<Reply>>,
    reply: mpsc::Sender<TaggedReply>,
    replies: mpsc::Receiver<TaggedReply>,
    workers: JoinSet<(Pair, u64, bool)>,
    serial: u64,
    budget: Budget,
    /// The instance's memory reading besides the host's report (PL1).
    memory: crate::platform::Memory,
    gauges: [usize; 5],
    udp_deadline: Option<Instant>,
    policy: std::sync::Weak<crate::policy::Policy>,
    state: Arc<State>,
    identity: udp::Identity,
    ready: Arc<Ready>,
}

impl Stack {
    fn new(mtu: usize, tx: Output, state: Arc<State>, identity: udp::Identity) -> io::Result<Self> {
        let mut device = Port {
            mtu,
            rx: None,
            tx,
            credits: Arc::new(Semaphore::new(QUEUE)),
            meters: state.meters.clone(),
        };
        let mut cfg = Config::new(HardwareAddress::Ip);
        let mut seed = [0; 8];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| ErrorKind::Other)?;
        cfg.random_seed = u64::from_le_bytes(seed);
        let mut iface = Interface::new(cfg, &mut device, Tick::ZERO);
        let v4 = IpAddress::v4(192, 0, 2, 1);
        let v6 = IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(v4, 32)).unwrap();
            ips.push(IpCidr::new(v6, 128)).unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route("192.0.2.1".parse().unwrap())
            .unwrap();
        iface
            .routes_mut()
            .add_default_ipv6_route("2001:db8::1".parse().unwrap())
            .unwrap();
        iface.set_any_ip(true);
        let (reply, replies) = mpsc::channel(QUEUE);
        let policy = Arc::downgrade(
            &*state
                .policy
                .read()
                .map_err(|_| ErrorKind::PermissionDenied)?,
        );
        Ok(Self {
            start: Instant::now(),
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            pending_syn: SynBacklog::new(state.platform.resilience.syn_hold),
            streams: HashMap::new(),
            ports: HashMap::new(),
            datagrams: HashMap::new(),
            pool: udp::Pool::default(),
            udp_epoch: state.udp_epoch.load(Ordering::Acquire),
            last_publish: Instant::now(),
            udp_extra: Arc::new(Semaphore::new(UDP_EXTRA)),
            failures: udp::Failures::new(),
            dns_queries: JoinSet::new(),
            reply,
            replies,
            workers: JoinSet::new(),
            serial: 0,
            budget: Budget::default(),
            memory: crate::platform::Memory::new(state.resolver()?.caps.memory),
            gauges: [0; 5],
            udp_deadline: None,
            policy,
            state,
            identity,
            ready: Arc::new(Ready(Notify::new())),
        })
    }

    fn tick(&self) -> Tick {
        Tick::from_micros(self.start.elapsed().as_micros() as i64)
    }

    fn ingest(&mut self, data: Vec<u8>) {
        let Some((src, dst, protocol, body)) = header(&data) else {
            return;
        };
        if src.is_unspecified() || dst.is_unspecified() || src.is_multicast() || dst.is_multicast()
        {
            return;
        }
        let mut udp_port = None;
        let mut new_port = false;
        match protocol {
            IpProtocol::Tcp => {
                let Ok(p) = TcpPacket::new_checked(body) else {
                    return;
                };
                let pair = (
                    SocketAddr::new(src, p.src_port()),
                    SocketAddr::new(dst, p.dst_port()),
                );
                if p.rst()
                    && !self.pending_syn.0.is_empty()
                    && p.verify_checksum(&src.into(), &dst.into())
                {
                    self.pending_syn
                        .0
                        .retain(|(_, pending, _)| *pending != pair);
                }
                if p.syn() && !p.ack() && !p.rst() && !self.streams.contains_key(&pair) {
                    if p.src_port() == 0 || p.dst_port() == 0 {
                        return;
                    }
                    if !p.verify_checksum(&src.into(), &dst.into()) {
                        return;
                    }
                    if self.pending_syn.enabled()
                        && self.streams.len() >= MAX_SYN
                        && self.streams.len() < MAX_TCP
                        && *self.state.tun_pressure.borrow() == 0
                        && p.payload().is_empty()
                        && self.streams.values().filter(|s| s.pipe.is_none()).count() >= MAX_SYN
                        && self.pending_syn.defer(pair, &data)
                    {
                        return;
                    }
                    if !self.admit_tcp() {
                        return;
                    }
                    let buffer = || tcp::SocketBuffer::new(vec![0; WINDOW]);
                    let mut socket = tcp::Socket::new(buffer(), buffer());
                    socket.set_nagle_enabled(false);
                    socket.set_ack_delay(None);
                    socket.set_timeout(Some(Delay::from_secs(300)));
                    if socket.listen(pair.1).is_err() {
                        return;
                    }
                    self.streams.insert(
                        pair,
                        Stream {
                            handle: self.sockets.add(socket),
                            pipe: None,
                            last: Instant::now(),
                            closing: false,
                        },
                    );
                }
            }
            IpProtocol::Udp => {
                let Ok(p) = UdpPacket::new_checked(body) else {
                    return;
                };
                let port = p.dst_port();
                udp_port = Some(port);
                if port == 0 || p.src_port() == 0 {
                    return;
                }
                if !self.ports.contains_key(&port) {
                    // One provisional binding lets smoltcp validate before
                    // eviction. Remove it immediately if the flow is refused.
                    new_port = true;
                    if port != 53
                        && self.ports.len() > MAX_PORTS + usize::from(self.ports.contains_key(&53))
                    {
                        self.state
                            .meters
                            .tun_udp_port_full
                            .fetch_add(1, Ordering::Relaxed);
                        self.state
                            .meters
                            .tun_udp_full
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    let buffer = || {
                        datagram::PacketBuffer::new(
                            vec![datagram::PacketMetadata::EMPTY; 4],
                            vec![0; self.device.mtu * 2],
                        )
                    };
                    let mut socket = datagram::Socket::new(buffer(), buffer());
                    if socket.bind(port).is_err() {
                        return;
                    }
                    self.ports
                        .insert(port, (self.sockets.add(socket), Instant::now()));
                }
            }
            _ => return,
        }
        // Only quote an input packet after smoltcp has validated its UDP
        // checksum and delivered it to datagram(). Include the IP and UDP headers.
        let mut quoted = [0u8; 68];
        let quote = if udp_port == Some(443) {
            let len = data.len() - body.len() + 8;
            quoted[..len].copy_from_slice(&data[..len]);
            &quoted[..len]
        } else {
            &[]
        };
        self.device.rx = Some(data);
        self.poll();
        if let Some(port) = udp_port {
            self.datagram(port, quote);
            if new_port && port != 53 {
                self.prune_ports();
            }
            if port == 53 && new_port {
                self.schedule_udp(Instant::now() + IDLE);
            }
        }
    }

    fn poll(&mut self) {
        self.iface
            .poll(self.tick(), &mut self.device, &mut self.sockets);
    }

    fn port_unreachable(&mut self, pair: Pair, quote: &[u8]) {
        use smoltcp::{
            phy::TxToken,
            wire::{Icmpv4Packet, Icmpv6Packet},
        };
        let now = self.tick();
        let Some(tx) = self.device.transmit(now) else {
            return;
        };
        match (pair.1.ip(), pair.0.ip()) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                tx.consume(28 + quote.len(), |b| {
                    let mut ip = Ipv4Packet::new_unchecked(&mut b[..]);
                    ip.set_version(4);
                    ip.set_header_len(20);
                    ip.set_total_len((28 + quote.len()) as u16);
                    ip.set_next_header(IpProtocol::Icmp);
                    ip.set_hop_limit(64);
                    ip.set_src_addr(from);
                    ip.set_dst_addr(to);
                    ip.fill_checksum();
                    b[20..22].copy_from_slice(&[3, 3]);
                    b[28..].copy_from_slice(quote);
                    Icmpv4Packet::new_unchecked(&mut b[20..]).fill_checksum();
                });
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                tx.consume(48 + quote.len(), |b| {
                    let mut ip = Ipv6Packet::new_unchecked(&mut b[..]);
                    ip.set_version(6);
                    ip.set_payload_len((8 + quote.len()) as u16);
                    ip.set_next_header(IpProtocol::Icmpv6);
                    ip.set_hop_limit(64);
                    ip.set_src_addr(from);
                    ip.set_dst_addr(to);
                    b[40..42].copy_from_slice(&[1, 4]);
                    b[48..].copy_from_slice(quote);
                    Icmpv6Packet::new_unchecked(&mut b[40..]).fill_checksum(&from, &to);
                });
            }
            _ => {}
        }
    }

    fn datagram(&mut self, port: u16, quote: &[u8]) {
        let Some((handle, last)) = self.ports.get_mut(&port) else {
            return;
        };
        let socket = self.sockets.get_mut::<datagram::Socket>(*handle);
        let Ok((payload, meta)) = socket.recv() else {
            return;
        };
        let Some(dst) = meta.local_address else {
            return;
        };
        *last = Instant::now();
        let pair = (
            SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port),
            SocketAddr::new(dst.into(), port),
        );
        // A stub resolver can randomize its source port on every query. Keeping
        // each of these pairs for IDLE would starve both DNS and unrelated UDP.
        if port == 53 {
            let host = pair.1.ip().to_string();
            if self
                .state
                .resolver()
                .is_ok_and(|dns| dns.intercept(&host, port))
            {
                if self.dns_queries.len() >= MAX_DNS_IN_FLIGHT {
                    self.state
                        .meters
                        .tun_dns_busy
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                // Keep normal owner checks, strict mode and flow accounting.
                let Ok(plan) = self.state.plan(Flow {
                    udp: true,
                    source: Some(pair.0),
                    in_port: None,
                    kind: "TUNNEL",
                    in_name: "tun",
                    host: &host,
                    port,
                    process: &self.identity.process,
                    path: &self.identity.path,
                    user: &self.identity.user,
                    strict: self.identity.strict,
                }) else {
                    return;
                };
                if !matches!(plan.exit, Exit::Dns) {
                    return;
                }
                self.state.meters.dns.fetch_add(1, Ordering::Relaxed);
                let query = payload.to_vec();
                let udp_limit = self.device.mtu - if pair.0.is_ipv4() { 28 } else { 48 };
                let Ok(policy) = self.state.policy.read().map(|p| p.clone()) else {
                    return;
                };
                if !Arc::ptr_eq(&policy.dns, &plan.dns) {
                    return;
                }
                self.dns_queries.spawn(async move {
                    let _trace = plan.trace;
                    let answer = plan
                        .dns
                        .answer_with_limit(&query, false, plan.strict, udp_limit, Some(&policy))
                        .await
                        .ok()?;
                    Some((pair, answer))
                });
                return;
            }
        }
        if self.failures.contains(&pair) {
            return;
        }
        let mut packet = Vec::with_capacity(payload.len() + 22);
        packet.extend_from_slice(&[0; 3]);
        packet.extend(wire::encode(&pair.1.ip().to_string(), port));
        packet.extend_from_slice(payload);
        if let Some(flow) = self.datagrams.get_mut(&pair) {
            match enqueue_udp(&flow.input, packet, self.budget, &self.udp_extra) {
                Ok(burst) => {
                    if burst {
                        self.state
                            .meters
                            .tun_udp_burst
                            .fetch_add(1, Ordering::Relaxed);
                        let used = UDP_EXTRA - self.udp_extra.available_permits();
                        self.state
                            .meters
                            .tun_udp_burst_peak
                            .fetch_max(used as u64, Ordering::Relaxed);
                    }
                    flow.last = Instant::now();
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.state
                        .meters
                        .tun_udp_send_full
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(retry)) => packet = retry,
            }
            self.datagrams.remove(&pair);
        }
        // Resolve owner and explicit denials before displacing any existing flow.
        let flow = Flow {
            udp: true,
            source: Some(pair.0),
            in_port: None,
            kind: "TUNNEL",
            in_name: "tun",
            host: &pair.1.ip().to_string(),
            port,
            process: &self.identity.process,
            path: &self.identity.path,
            user: &self.identity.user,
            strict: self.identity.strict,
        };
        let plan = match self.state.plan(flow) {
            Ok(p) if udp::refuse_quic(&p, port) => {
                self.port_unreachable(pair, quote);
                return;
            }
            Ok(p)
                if !matches!(p.exit, Exit::StrictDenied | Exit::Reject | Exit::Dns)
                    && !matches!(&p.exit,Exit::Proxy(n) if !n.supports_udp()) =>
            {
                p
            }
            result => {
                if let Ok(p) = result {
                    if matches!(&p.exit,Exit::Proxy(n) if !n.supports_udp()) {
                        p.trace.fail("udp-unsupported");
                    }
                }
                self.failures.record(pair);
                self.state
                    .meters
                    .tun_udp_failed
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let path = udp::Path::capture(&flow, &plan, None);
        self.refresh_budget(false);
        if self.datagrams.len() >= self.budget.limit(MAX_UDP) {
            self.reap_udp();
            if !self.make_room_udp() {
                let m = &self.state.meters;
                if self.budget.0 > 0 {
                    m.tun_pressure_drops.fetch_add(1, Ordering::Relaxed);
                }
                if self.ports.len() > MAX_PORTS + usize::from(self.ports.contains_key(&53)) {
                    m.tun_udp_port_full.fetch_add(1, Ordering::Relaxed);
                } else {
                    m.tun_udp_flow_full.fetch_add(1, Ordering::Relaxed);
                }
                m.tun_udp_full.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        let (input, rx) = mpsc::channel(UDP_QUEUE);
        if input.try_send((packet, None)).is_err() {
            return;
        }
        self.serial = self.serial.wrapping_add(1);
        let serial = self.serial;
        let endpoint = udp::Endpoint::Route(Box::new(UdpReturn {
            pair,
            serial,
            reply: self.reply.clone(),
            meters: self.state.meters.clone(),
        }));
        let state = self.state.clone();
        let pool = self.pool.clone();
        let worker = self.workers.spawn(async move {
            let addr = wire::encode(&pair.1.ip().to_string(), port);
            let failed = udp::serve_route(&endpoint, rx, plan, &addr, port, &state, &pool)
                .await
                .is_err();
            (pair, serial, failed)
        });
        let now = Instant::now();
        self.schedule_udp(now + self.budget.udp(false));
        self.datagrams.insert(
            pair,
            Datagram {
                path,
                worker,
                input,
                last: now,
                serial,
                replied: false,
            },
        );
    }

    fn respond(&mut self, (serial, (pair, data)): TaggedReply) {
        let Some(flow) = self.datagrams.get_mut(&pair) else {
            return;
        };
        if serial != flow.serial {
            return;
        }
        flow.replied = true;
        flow.last = Instant::now();
        self.send_reply((pair, data));
    }

    fn send_reply(&mut self, (pair, data): Reply) {
        let Some((handle, last)) = self.ports.get_mut(&pair.1.port()) else {
            return;
        };
        let overhead = if pair.0.is_ipv4() { 28 } else { 48 };
        if data.len() + overhead > self.device.mtu {
            return;
        }
        *last = Instant::now();
        let mut dest = datagram::UdpMetadata::from(pair.0);
        dest.local_address = Some(pair.1.ip().into());
        if self
            .sockets
            .get_mut::<datagram::Socket>(*handle)
            .send_slice(&data, dest)
            .is_err()
        {
            self.state
                .meters
                .tun_udp_reply_full
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn refresh_budget(&mut self, force: bool) {
        let host = *self.state.tun_pressure.borrow();
        let pressure = self.memory.level(host, force);
        if force || pressure != self.budget.0 {
            self.state
                .meters
                .tun_pressure
                .store(pressure as u64, Ordering::Relaxed);
        }
        if pressure != self.budget.0 {
            self.budget = Budget(pressure);
            self.schedule_udp(Instant::now());
        }
    }

    fn resume_syn(&mut self, half: usize) -> bool {
        if self.pending_syn.0.is_empty() {
            return false;
        }
        self.pending_syn.expire();
        if *self.state.tun_pressure.borrow() != 0 {
            self.pending_syn.0.clear();
            return false;
        }
        if half >= MAX_SYN || self.streams.len() >= MAX_TCP {
            return false;
        }
        while let Some((_, pair, frame)) = self.pending_syn.0.pop_front() {
            if !self.streams.contains_key(&pair) {
                self.ingest(frame);
                return true;
            }
        }
        false
    }

    fn admit_tcp(&mut self) -> bool {
        self.refresh_budget(false);
        let half = self.streams.values().filter(|s| s.pipe.is_none()).count();
        let limit = self.budget.limit(MAX_TCP);
        if half < self.budget.syn() {
            self.trim_tcp(limit - 1);
            if self.streams.len() < limit {
                return true;
            }
        }
        let m = &self.state.meters;
        if half >= self.budget.syn() {
            m.tun_tcp_half_full.fetch_add(1, Ordering::Relaxed);
        }
        if self.budget.0 > 0 {
            m.tun_pressure_drops.fetch_add(1, Ordering::Relaxed);
        }
        m.tun_tcp_full.fetch_add(1, Ordering::Relaxed);
        false
    }

    fn trim_tcp(&mut self, target: usize) {
        let count = self.streams.len().saturating_sub(target).min(TRIM_BATCH);
        for _ in 0..count {
            if self.device.credits.available_permits() == 0 {
                break;
            }
            let oldest = self
                .streams
                .iter()
                .filter_map(|(key, s)| {
                    let sock = self.sockets.get::<tcp::Socket>(s.handle);
                    if s.pipe.is_none() || sock.send_queue() != 0 || sock.recv_queue() != 0 {
                        return None;
                    }
                    let wait = if s.closing {
                        DRAIN
                    } else {
                        self.budget.tcp_idle()
                    };
                    (s.last.elapsed() >= wait).then_some((!s.closing, s.last, *key))
                })
                .min();
            let Some((_, _, key)) = oldest else { break };
            let old = self.streams.remove(&key).unwrap();
            self.sockets.get_mut::<tcp::Socket>(old.handle).abort();
            self.poll(); // dispatch RST before detaching from smoltcp
            self.sockets.remove(old.handle);
            self.state
                .meters
                .tun_tcp_evicted
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    // Activity may postpone reclamation. Only recompute the minimum
    // when the old deadline fires, rather than scanning on every packet.
    fn schedule_udp(&mut self, deadline: Instant) {
        self.udp_deadline = Some(self.udp_deadline.map_or(deadline, |old| old.min(deadline)));
    }

    fn maintain_udp(&mut self) {
        self.reap_udp();
        self.trim_udp(self.budget.limit(MAX_UDP));
        self.prune_ports();
        self.udp_deadline = self
            .datagrams
            .values()
            .map(|d| d.last + self.budget.udp(d.replied))
            .min();
        if let Some((_, last)) = self.ports.get(&53) {
            let expires = *last + IDLE;
            if expires > Instant::now() {
                self.schedule_udp(expires);
            }
        }
    }

    fn reap_udp(&mut self) {
        self.datagrams
            .retain(|_, d| !d.input.is_closed() && d.last.elapsed() < self.budget.udp(d.replied));
    }

    fn make_room_udp(&mut self) -> bool {
        let limit = self.budget.limit(MAX_UDP);
        self.trim_udp(limit - 1);
        self.datagrams.len() < limit
    }

    fn trim_udp(&mut self, target: usize) {
        let count = self.datagrams.len().saturating_sub(target).min(TRIM_BATCH);
        for _ in 0..count {
            let oldest = self
                .datagrams
                .iter()
                .filter(|(_, d)| {
                    d.input.capacity() == UDP_QUEUE
                        && (d.last < self.last_publish
                            || d.last.elapsed()
                                >= Duration::from_secs(if d.replied { 45 } else { 10 }))
                })
                .map(|(pair, d)| (d.replied, d.last, *pair))
                .min();
            let Some((_, _, key)) = oldest else { break };
            self.datagrams.remove(&key);
            self.state
                .meters
                .tun_udp_evicted
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn prune_ports(&mut self) {
        let used: std::collections::HashSet<_> =
            self.datagrams.keys().map(|p| p.1.port()).collect();
        self.ports.retain(|port, (handle, last)| {
            if used.contains(port)
                || (*port == 53 && (!self.dns_queries.is_empty() || last.elapsed() < IDLE))
            {
                return true;
            }
            let sock = self.sockets.get::<datagram::Socket>(*handle);
            if sock.send_queue() != 0 || sock.can_recv() {
                return true;
            }
            self.sockets.remove(*handle);
            false
        });
    }

    fn publish(&mut self, counts: [usize; 5]) {
        let m = &self.state.meters;
        let meters = [
            &m.tun_tcp_current,
            &m.tun_tcp_half_open,
            &m.tun_udp_current,
            &m.tun_udp_ports,
            &m.tun_dns_current,
        ];
        for (i, (&new, old)) in counts.iter().zip(&mut self.gauges).enumerate() {
            if new > *old {
                let now = meters[i].fetch_add((new - *old) as u64, Ordering::Relaxed)
                    + (new - *old) as u64;
                if i == 0 {
                    m.tun_tcp_peak.fetch_max(now, Ordering::Relaxed);
                }
                if i == 2 {
                    m.tun_udp_peak.fetch_max(now, Ordering::Relaxed);
                }
            } else if new < *old {
                meters[i].fetch_sub((*old - new) as u64, Ordering::Relaxed);
            }
            *old = new;
        }
    }

    async fn run(&mut self, mut input: mpsc::Receiver<Vec<u8>>) {
        let waker = Waker::from(self.ready.clone());
        let mut changes = self.state.reload.subscribe();
        let mut pressure = self.state.tun_pressure.subscribe();
        self.refresh_budget(true);

        loop {
            self.poll();
            if self.device.credits.available_permits() == 0 {
                self.wait_for_output(&mut changes).await;
                continue;
            }
            let (half, tcp_delay) = self.bridge(&waker);
            self.poll();
            self.publish([
                self.streams.len(),
                half,
                self.datagrams.len(),
                self.ports.len(),
                self.dns_queries.len(),
            ]);
            if self.device.credits.available_permits() == 0 {
                self.wait_for_output(&mut changes).await;
                continue;
            }
            if !changes.has_changed().unwrap_or(true) && self.resume_syn(half) {
                continue;
            }
            let now = self.tick();
            let delay = self
                .iface
                .poll_delay(now, &self.sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(Duration::from_secs(300));
            let active = !self.streams.is_empty() || !self.ports.is_empty();
            let udp_delay = self.udp_deadline.map_or(Duration::MAX, |d| {
                d.saturating_duration_since(Instant::now())
            });
            if udp_delay.is_zero() {
                self.refresh_budget(true);
                self.maintain_udp();
                continue;
            }
            let delay = delay.min(udp_delay).min(tcp_delay);
            tokio::select! {
                data = input.recv() => {
                    let Some(packet) = data else { break };
                    // A packet and a policy swap can become ready together.
                    // Clear the previous sessions *before* ingesting it.
                    if changes.has_changed().unwrap_or(false) {
                        changes.borrow_and_update();
                        self.reload();
                    }
                    self.ingest(packet);
                }
                Some(reply) = self.replies.recv() => {
                    if !changes.has_changed().unwrap_or(true) { self.respond(reply); }
                }
                Some(result) = self.dns_queries.join_next(), if !self.dns_queries.is_empty() => {
                    if let Ok(Some(reply)) = result {
                        if !changes.has_changed().unwrap_or(true) { self.send_reply(reply); }
                    }
                }
                _ = self.ready.0.notified() => {}
                _ = changes.changed() => self.reload(),
                _ = pressure.changed() => {
                    pressure.borrow_and_update();
                    self.refresh_budget(true);
                    self.trim_tcp(self.budget.limit(MAX_TCP));
                }
                Some(result) = self.workers.join_next(), if !self.workers.is_empty() => {
                    if let Ok((pair, serial, failed)) = result {
                        if failed {
                            self.state.meters.tun_udp_failed.fetch_add(1, Ordering::Relaxed);
                        }
                        if self.datagrams.get(&pair).is_some_and(|d| d.serial == serial) {
                            if failed { self.failures.record(pair); }
                            self.datagrams.remove(&pair);
                            self.prune_ports();
                        }
                    }
                }
                _ = tokio::time::sleep(delay), if active => {}
            }
        }
    }

    async fn wait_for_output(&mut self, changes: &mut tokio::sync::watch::Receiver<()>) {
        self.state
            .meters
            .tun_output_full
            .fetch_add(1, Ordering::Relaxed);
        let credits = self.device.credits.clone();
        tokio::select! {
            _ = credits.acquire() => {},
            _ = changes.changed() => self.reload(),
        }
    }

    fn reload(&mut self) {
        self.pending_syn.0.clear();
        let Ok(policy) = self.state.policy.read().map(|p| p.clone()) else {
            self.reset_datagrams();
            return;
        };
        let epoch = self.state.udp_epoch.load(Ordering::Acquire);
        if self.udp_epoch != epoch || !self.state.owner.read().is_ok_and(|o| o.is_none()) {
            self.udp_epoch = epoch;
            self.reset_datagrams();
        } else {
            self.failures.clear();
            self.datagrams.retain(|_, route| {
                route
                    .path
                    .as_ref()
                    .is_some_and(|p| p.unchanged(&policy, &self.identity))
            });
            self.prune_ports();
            if !self.policy.ptr_eq(&Arc::downgrade(&policy)) {
                self.dns_queries = JoinSet::new();
            }
        }
        // A path change, cache flush or group selection signals the same
        // channel without publishing a policy. Keep established TCP then.
        let next = Arc::downgrade(&policy);
        if self.policy.ptr_eq(&next) {
            return;
        }
        self.policy = next;
        self.last_publish = Instant::now();
        // The platform owner may override the policy. Never guess its
        // decision, re-query it or create another trace for a live flow.
        if !self.state.owner.read().is_ok_and(|owner| owner.is_none()) {
            return;
        }
        for (&(source, target), stream) in &self.streams {
            let Some(pipe) = &stream.pipe else { continue };
            let Some(shared) = &pipe.policy_host else {
                continue;
            };
            let (host, answer) = shared.lock().unwrap().clone();
            let host = host.as_str();
            if policy.explicitly_rejects(
                &Flow {
                    udp: false,
                    source: Some(source),
                    in_port: None,
                    kind: "TUNNEL",
                    in_name: "tun",
                    host,
                    port: target.port(),
                    process: &self.identity.process,
                    path: &self.identity.path,
                    user: &self.identity.user,
                    strict: self.identity.strict,
                },
                answer.map(Some),
            ) {
                pipe.worker.abort();
                self.sockets.get_mut::<tcp::Socket>(stream.handle).abort();
            }
        }
    }

    fn reset_datagrams(&mut self) {
        self.pool = udp::Pool::default();
        // Drop completed as well as pending answers from the old policy.
        self.dns_queries = JoinSet::new();
        self.datagrams.clear();
        self.failures.clear();
        self.workers = JoinSet::new();
        self.udp_deadline = None;
        // The old destination bindings also occupy the MAX_UDP budget.
        // Reclaim them now, including any queued responses in smoltcp.
        for (_, (handle, _)) in self.ports.drain() {
            self.sockets.remove(handle);
        }
        // Aborting a worker is asynchronous. Its final reply must never
        // reach a new session that happens to reuse the same address pair.
        (self.reply, self.replies) = mpsc::channel(QUEUE);
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.publish([0; 5]);
    }
}

impl Stack {
    fn bridge(&mut self, waker: &Waker) -> (usize, Duration) {
        let mut wake = Duration::MAX;
        let mut half = 0;
        let now = Instant::now();
        let mut cx = Context::from_waker(waker);
        self.streams.retain(|&(source, target), stream| {
            let socket = self.sockets.get_mut::<tcp::Socket>(stream.handle);
            match socket.state() {
                tcp::State::Listen | tcp::State::Closed | tcp::State::TimeWait => {
                    self.sockets.remove(stream.handle);
                    return false;
                }
                tcp::State::SynReceived => {
                    let remaining = SYN_TIMEOUT.saturating_sub(now.duration_since(stream.last));
                    wake = wake.min(remaining);
                    if remaining.is_zero() {
                        socket.abort()
                    } else {
                        half += 1;
                    }
                    return true;
                }
                _ => {}
            }
            if !stream.closing && socket.state() != tcp::State::Established {
                stream.closing = true;
                stream.last = now;
            }
            if stream.pipe.is_none() {
                stream.last = now;
                let host = target.ip().to_string();
                let port = target.port();
                let Ok(plan) = self.state.plan(Flow {
                    udp: false,
                    source: Some(source),
                    in_port: None,
                    kind: "TUNNEL",
                    in_name: "tun",
                    host: &host,
                    port,
                    process: &self.identity.process,
                    path: &self.identity.path,
                    user: &self.identity.user,
                    strict: self.identity.strict,
                }) else {
                    socket.abort();
                    wake = Duration::ZERO;
                    return true;
                };
                // A flow that sniffing may decide again is refused only then.
                if matches!(plan.exit, Exit::Reject | Exit::StrictDenied) && !plan.wants_name() {
                    socket.abort();
                    wake = Duration::ZERO;
                    return true;
                }
                let Ok(permit) = self.state.slots.clone().try_acquire_owned() else {
                    socket.abort();
                    wake = Duration::ZERO;
                    return true;
                };
                let (stream_io, mut peer) = tokio::io::duplex(WINDOW);
                let state = self.state.clone();
                let strict = plan.strict;
                let policy_host = (!matches!(plan.exit, Exit::Dns)
                    && strict == self.identity.strict)
                    .then(|| Arc::new(std::sync::Mutex::new((plan.host.clone(), None))));
                let sniffed = policy_host.clone();
                let reset_required = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let failed = reset_required.clone();
                let wake_stack = waker.clone();
                let worker = tokio::spawn(async move {
                    let _slot = permit;
                    if matches!(plan.exit, Exit::Dns) {
                        // Closing the trace (including a network change) must
                        // also reclaim this TCP slot. The client may never ACK
                        // a FIN, or may have filled the entire send window.
                        tokio::select! {
                            biased;
                            _ = plan.trace.live.cancelled() => {
                                failed.store(true, Ordering::Release);
                                wake_stack.wake();
                            }
                            _ = crate::dns::stream(&mut peer, &state, &[], strict) => {}
                        }
                        return;
                    }
                    let mut plan = plan;
                    let Some(early) = plan.sniff(&mut peer, port, &state.sniff_skips).await else {
                        // Closed while the first bytes were awaited: reset.
                        failed.store(true, Ordering::Release);
                        return;
                    };
                    if let (Some(shared), Some(ip)) = (&sniffed, plan.app_addr) {
                        *shared.lock().unwrap() = (plan.host.clone(), Some(ip));
                    }
                    if let Ok(remote) = wire::dial(plan, port).await {
                        let _ = crate::metrics::relay(
                            tokio::io::split(peer),
                            remote,
                            early,
                            &state.meters,
                        )
                        .await;
                    } else {
                        // Publish before dropping peer: EOF after a failed dial
                        // must reset, while a successful relay may half-close.
                        failed.store(true, Ordering::Release);
                    }
                });
                stream.pipe = Some(Pipe {
                    policy_host,
                    reset_required,
                    stream: stream_io,
                    eof: false,
                    worker,
                });
            }
            let pipe = stream.pipe.as_mut().unwrap();
            if pipe.reset_required.load(Ordering::Acquire) {
                socket.abort();
                wake = Duration::ZERO;
                return true;
            }
            while socket.can_recv() {
                let result = socket.recv(|data| {
                    match Pin::new(&mut pipe.stream).poll_write(&mut cx, data) {
                        Poll::Ready(Ok(n)) if n > 0 => (n, Some(true)),
                        Poll::Pending => (0, None),
                        _ => (0, Some(false)),
                    }
                });
                match result {
                    Ok(Some(true)) => {
                        stream.last = now;
                        continue;
                    }
                    Ok(None) => break,
                    _ => {
                        socket.abort();
                        wake = Duration::ZERO;
                        return true;
                    }
                }
            }
            if !socket.may_recv() && !pipe.eof {
                let _ = Pin::new(&mut pipe.stream).poll_shutdown(&mut cx);
                pipe.eof = true;
            }
            while socket.can_send() {
                let result = socket.send(|space| {
                    let mut buf = ReadBuf::new(space);
                    match Pin::new(&mut pipe.stream).poll_read(&mut cx, &mut buf) {
                        Poll::Ready(Ok(())) => (buf.filled().len(), Some(buf.filled().len())),
                        Poll::Pending => (0, None),
                        _ => (0, Some(0)),
                    }
                });
                match result {
                    Ok(Some(0)) => {
                        if pipe.reset_required.load(Ordering::Acquire) {
                            socket.abort();
                            wake = Duration::ZERO;
                        } else {
                            socket.close();
                        }
                        break;
                    }
                    Ok(Some(_)) => {
                        stream.last = now;
                        continue;
                    }
                    _ => break,
                }
            }
            // Bound fully idle established flows too, even without a new SYN.
            // Never expire a busy flow merely because it is old.
            if stream.closing || (socket.send_queue() == 0 && socket.recv_queue() == 0) {
                let limit = if stream.closing {
                    DRAIN
                } else {
                    Duration::from_secs(300)
                };
                let remaining = limit.saturating_sub(now.duration_since(stream.last));
                wake = wake.min(remaining);
                if remaining.is_zero() {
                    socket.abort();
                }
            }
            true
        });
        (half, wake)
    }
}

// Retry the same atomic TUN operation on interruption or short-lived
// device congestion. Invalid frames and sustained congestion drop just
// that frame. Yield even on repeated errors so detach can cancel promptly.
#[cfg(unix)]
async fn fd_packet<T: std::os::fd::AsRawFd>(
    device: &tokio::io::unix::AsyncFd<T>,
    interest: tokio::io::Interest,
    mut operation: impl FnMut(&T) -> io::Result<usize>,
    meters: &crate::metrics::Metrics,
) -> io::Result<Option<usize>> {
    let mut retries = 0;
    loop {
        match device.async_io(interest, &mut operation).await {
            Ok(n) => return Ok(Some(n)),
            Err(e) if e.kind() == ErrorKind::Interrupted => tokio::task::yield_now().await,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) && retries < 5 => {
                tokio::time::sleep(Duration::from_millis(1 << retries)).await;
                retries += 1;
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EINVAL)) => {
                meters.tun_fd_dropped.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(1)).await;
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(unix)]
pub struct Attached {
    task: JoinHandle<()>,
    done: blocking::Receiver<()>,
}

#[cfg(unix)]
impl Attached {
    pub(crate) fn start(
        rt: &tokio::runtime::Handle,
        state: Arc<State>,
        fd: std::os::fd::BorrowedFd<'_>,
        mtu: usize,
        id: udp::Identity,
    ) -> io::Result<Self> {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use tokio::io::unix::AsyncFd;
        if !(1280..=9000).contains(&mtu) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let _guard = rt.enter();
        let device = AsyncFd::new(std::fs::File::from(fd.try_clone_to_owned()?))?;
        let (sender, mut output) = mpsc::channel(QUEUE);
        let meters = state.meters.clone();
        let mut stack = Stack::new(mtu, Output::Fd(sender), state, id)?;
        let (tx, rx) = mpsc::channel(QUEUE);
        let (finish, done) = blocking::channel();
        let task = rt.spawn(async move {
            let _signal = finish;
            let reader = async {
                let mut data = vec![0; mtu + 1];
                loop {
                    let result = fd_packet(
                        &device,
                        tokio::io::Interest::READABLE,
                        |mut file| file.read(&mut data),
                        &meters,
                    )
                    .await;
                    match result {
                        Ok(Some(0)) | Err(_) => break,
                        Ok(Some(n)) if n <= mtu => {
                            if tx.send(data[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        _ => continue,
                    }
                }
            };
            let writer = async {
                while let Some((data, _slot)) = output.recv().await {
                    let result = fd_packet(
                        &device,
                        tokio::io::Interest::WRITABLE,
                        |mut file| file.write(&data),
                        &meters,
                    )
                    .await;
                    match result {
                        Ok(None) => continue,
                        Ok(Some(n)) if n == data.len() => {}
                        _ => break,
                    }
                }
            };
            tokio::select! {_=reader=>{},_=writer=>{},_=stack.run(rx)=>{}}
        });
        Ok(Self { task, done })
    }
    pub fn active(&self) -> bool {
        !self.task.is_finished()
    }
}

#[cfg(unix)]
impl Drop for Attached {
    fn drop(&mut self) {
        self.task.abort();
        // The Android owner can replace a VPN fd immediately after detach.
        // Never block a Tokio worker waiting for another task on itself.
        if tokio::runtime::Handle::try_current().is_err() {
            let _ = self.done.recv_timeout(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn fd_transients_retry_the_packet_and_fatal_errors_stop() {
        let (socket, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let dev = tokio::io::unix::AsyncFd::new(socket).unwrap();
        let write = tokio::io::Interest::WRITABLE;
        let m = crate::metrics::Metrics::default();
        let mut events = [libc::EINTR, libc::ENOBUFS, libc::EINTR].into_iter();
        let retried = fd_packet(
            &dev,
            write,
            |_| match events.next() {
                Some(errno) => Err(io::Error::from_raw_os_error(errno)),
                None => Ok(42),
            },
            &m,
        )
        .await
        .unwrap();
        assert_eq!(retried, Some(42));
        assert_eq!(m.tun_fd_dropped.load(Ordering::Relaxed), 0);
        for code in [libc::EINVAL, libc::ENOBUFS] {
            let mut calls = 0;
            let dropped = fd_packet(
                &dev,
                write,
                |_| {
                    calls += 1;
                    Err(io::Error::from_raw_os_error(code))
                },
                &m,
            )
            .await
            .unwrap();
            assert_eq!(dropped, None);
            assert_eq!(calls, if code == libc::EINVAL { 1 } else { 6 });
        }
        assert_eq!(m.tun_fd_dropped.load(Ordering::Relaxed), 2);
        assert_eq!(
            fd_packet(
                &dev,
                write,
                |_| Err(io::Error::from_raw_os_error(libc::EBADF)),
                &m
            )
            .await
            .unwrap_err()
            .raw_os_error(),
            Some(libc::EBADF)
        );
    }

    // PL1: the pressure table in tests/conformance/budget.json is the same
    // on every profile; keep it in step.
    #[test]
    fn pressure_admission_matches_conformance_budget() {
        let table: serde_json::Value =
            serde_json::from_str(include_str!("../tests/conformance/budget.json")).unwrap();
        let levels = table["pressure"].as_array().unwrap();
        assert_eq!(levels.len(), 3);
        for row in levels {
            let field = |k: &str| row[k].as_u64().unwrap();
            let b = Budget(field("pressure") as u8);
            assert_eq!(b.limit(MAX_TCP) as u64, field("tcpSessions"));
            assert_eq!(b.limit(MAX_UDP) as u64, field("udpSessions"));
            assert_eq!(b.syn() as u64, field("halfOpenTcp"));
            assert_eq!(b.udp(true).as_secs(), field("udpIdleRepliedSecs"));
            assert_eq!(b.udp(false).as_secs(), field("udpIdleUnrepliedSecs"));
            assert_eq!(b.tcp_idle().as_secs(), field("tcpIdleSecs"));
        }
    }

    fn test_stack(c: &crate::Core) -> Stack {
        let (tx, _rx) = blocking::sync_channel(QUEUE);
        let identity = udp::Identity {
            native: None,
            process: String::new(),
            path: String::new(),
            user: String::new(),
            direct: false,
            strict: false,
        };
        Stack::new(1500, Output::Batch(tx), c.state.clone(), identity).unwrap()
    }

    #[test]
    fn udp_batch_preserves_order_and_returns_credits() {
        let extra = Arc::new(Semaphore::new(UDP_EXTRA));
        let (tx, mut rx) = mpsc::channel(UDP_QUEUE);
        for i in 0..BATCH {
            assert_eq!(
                enqueue_udp(&tx, vec![i as u8], Budget(0), &extra).unwrap(),
                i >= UDP_BASE
            );
        }
        assert_eq!(extra.available_permits(), UDP_EXTRA - (BATCH - UDP_BASE));
        assert!(matches!(
            enqueue_udp(&tx, vec![0], Budget(0), &extra),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        for i in 0..BATCH {
            let (data, _permit) = rx.try_recv().unwrap();
            assert_eq!(data, [i as u8]);
        }
        assert_eq!(extra.available_permits(), UDP_EXTRA);
        assert_eq!(tx.capacity(), UDP_QUEUE);
    }

    #[test]
    fn udp_burst_is_shared_bounded_and_disabled_under_pressure() {
        use mpsc::error::TrySendError::{Closed, Full};
        let extra = Arc::new(Semaphore::new(2));
        let (a, ra) = mpsc::channel(UDP_QUEUE);
        let (b, _rb) = mpsc::channel(UDP_QUEUE);
        for tx in [&a, &b] {
            for _ in 0..UDP_BASE {
                assert!(!enqueue_udp(tx, vec![], Budget(2), &extra).unwrap());
            }
            for pressure in [1, 2] {
                assert!(matches!(
                    enqueue_udp(tx, vec![], Budget(pressure), &extra),
                    Err(Full(_))
                ));
            }
            assert!(enqueue_udp(tx, vec![], Budget(0), &extra).unwrap());
        }
        assert!(matches!(
            enqueue_udp(&b, vec![], Budget(0), &extra),
            Err(Full(_))
        ));
        drop(ra);
        assert_eq!(extra.available_permits(), 1);
        assert!(matches!(enqueue_udp(&a, vec![4], Budget(0), &extra), Err(Closed(v)) if v == [4]));
        assert!(enqueue_udp(&b, vec![], Budget(0), &extra).unwrap());
    }

    #[tokio::test]
    async fn one_way_expires_first_and_stale_replies_do_not_extend_a_new_flow() {
        let c = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let mut stack = test_stack(&c);
        let key = |port| {
            (
                SocketAddr::from(([10, 0, 0, 1], port)),
                SocketAddr::from(([127, 0, 0, 1], 9000)),
            )
        };
        let mut readers = Vec::new();
        let now = Instant::now();
        for (id, seconds, replied) in [(1, 16, false), (2, 89, true), (3, 90, true), (4, 14, false)]
        {
            let (input, rx) = mpsc::channel(UDP_QUEUE);
            readers.push(rx);
            let worker = stack.workers.spawn(std::future::pending());
            stack.datagrams.insert(
                key(id),
                Datagram {
                    path: None,
                    input,
                    worker,
                    serial: 5,
                    replied,
                    last: now - Duration::from_secs(seconds),
                },
            );
        }
        stack.respond((4, (key(1), vec![1])));
        stack.respond((5, (key(4), vec![2])));
        stack.maintain_udp();
        assert_eq!(stack.datagrams.len(), 2);
        assert!(stack.datagrams.contains_key(&key(2)));
        assert!(stack.datagrams[&key(4)].replied);
        assert!(stack.udp_deadline.unwrap() <= now + Duration::from_secs(1));
        drop(readers);
        stack.maintain_udp();
        assert!(stack.datagrams.is_empty());
        assert!(stack.udp_deadline.is_none());
    }

    #[tokio::test]
    async fn udp_over_limit_shrinks_in_steps_without_admitting_or_dropping_busy_peers() {
        let c = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let mut stack = test_stack(&c);
        let key = |port| {
            (
                SocketAddr::from(([10, 0, 0, 1], port)),
                SocketAddr::from(([127, 0, 0, 1], 9000)),
            )
        };
        let mut readers = Vec::new();
        for id in 1..=164 {
            let (input, rx) = mpsc::channel(UDP_QUEUE);
            if id == 1 {
                input.try_send((vec![1], None)).unwrap();
            }
            readers.push(rx);
            let worker = stack.workers.spawn(std::future::pending());
            stack.datagrams.insert(
                key(id),
                Datagram {
                    path: None,
                    input,
                    worker,
                    serial: 1,
                    replied: true,
                    last: Instant::now()
                        - Duration::from_secs(if id == 1 {
                            55
                        } else if id < 7 {
                            50
                        } else {
                            1
                        }),
                },
            );
        }
        c.tunnel_pressure(1);
        stack.refresh_budget(true);
        for remain in [162, 160, 159] {
            assert_eq!(stack.make_room_udp(), remain < 160);
            assert_eq!(stack.datagrams.len(), remain);
        }
        assert!(stack.datagrams.contains_key(&key(1)));
        assert!(stack.datagrams.contains_key(&key(7)));
        assert_eq!(c.state.meters.tun_udp_evicted.load(Ordering::Relaxed), 5);
    }

    fn frame(sport: u16, ack: Option<smoltcp::wire::TcpSeqNumber>) -> Vec<u8> {
        use smoltcp::wire::TcpSeqNumber;
        let src = std::net::Ipv4Addr::new(10, 1, 0, 9);
        let dst = std::net::Ipv4Addr::LOCALHOST;
        let mut bytes = vec![0; 40];
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_src_addr(src);
        ip.set_dst_addr(dst);
        ip.fill_checksum();
        let mut tcp = TcpPacket::new_unchecked(&mut bytes[20..]);
        tcp.set_header_len(20);
        tcp.set_src_port(sport);
        tcp.set_dst_port(8080);
        tcp.set_window_len(32768);
        tcp.set_seq_number(TcpSeqNumber(if ack.is_none() { 7 } else { 8 }));
        if let Some(ack) = ack {
            tcp.set_ack(true);
            tcp.set_ack_number(ack);
        } else {
            tcp.set_syn(true);
        }
        tcp.fill_checksum(&src.into(), &dst.into());
        bytes
    }

    #[tokio::test]
    async fn android_syn_burst_drains_on_ack_without_allocating_more_half_open_sockets() {
        use crate::platform::{Platform, Target};
        // Only an instance with a SYN hold queues; this one has Android's.
        let json = r#"{"version":1,"rules":"MATCH,DIRECT"}"#;
        let hold = Platform::for_target(Target::Android)
            .resilience
            .syn_hold
            .unwrap();
        let steady =
            test_stack(&crate::Core::start_for(json, Platform::for_target(Target::Macos)).unwrap());
        assert!(!steady.pending_syn.enabled());
        let core = crate::Core::start_for(json, Platform::for_target(Target::Android)).unwrap();
        let mut stack = test_stack(&core);
        let (tx, rx) = blocking::sync_channel(8);
        stack.device.tx = Output::Batch(tx);
        let waker = Waker::from(stack.ready.clone());
        let mut first = None;
        for i in 0..MAX_SYN as u16 {
            stack.ingest(frame(31000 + i, None));
            let (pkt, _) = rx.try_recv().unwrap();
            let syn = TcpPacket::new_checked(&pkt[20..]).unwrap();
            first.get_or_insert(syn.seq_number() + 1);
        }
        for _ in 0..2 {
            stack.ingest(frame(32000, None));
        }
        assert_eq!(stack.pending_syn.0.len(), 1);
        assert_eq!(stack.streams.len(), MAX_SYN);
        assert!(!stack.resume_syn(MAX_SYN));
        stack.ingest(frame(31000, first));
        let (half, _) = stack.bridge(&waker);
        assert_eq!(half, MAX_SYN - 1);
        assert!(stack.resume_syn(half));
        let (packet, _) = rx.try_recv().unwrap();
        let syn = TcpPacket::new_checked(&packet[20..]).unwrap();
        assert_eq!(syn.dst_port(), 32000);
        assert!(syn.syn() && syn.ack());
        assert!(stack.pending_syn.0.is_empty());
        stack.ingest(frame(32001, None));
        stack.pending_syn.0.front_mut().unwrap().0 -= hold;
        assert!(!stack.resume_syn(1));
        assert!(stack.pending_syn.0.is_empty());
        stack.ingest(frame(32002, None));
        stack.reload();
        assert!(stack.pending_syn.0.is_empty());
    }

    // PL1-P5 (docs/specs/PL1-P5-resilience-defaults.md): the hold is the
    // instance's field alone. iOS runs this same stack: with its default the
    // SYN past the half-open budget is dropped and the client waits for its
    // own retransmission; with the field set it is answered once a slot frees.
    #[tokio::test]
    async fn syn_hold_follows_the_platform_field() {
        use crate::platform::{Platform, Target};
        let json = r#"{"version":1,"rules":"MATCH,DIRECT"}"#;
        for target in Target::ALL {
            let p = Platform::for_target(target);
            let core = crate::Core::start_for(json, p).unwrap();
            assert_eq!(
                test_stack(&core).pending_syn.enabled(),
                p.resilience.syn_hold.is_some(),
                "{target:?}"
            );
        }
        let held = Some(Duration::from_millis(300));
        for (syn_hold, answered) in [(None, false), (held, true)] {
            let mut p = Platform::for_target(Target::Ios);
            p.resilience.syn_hold = syn_hold;
            let core = crate::Core::start_for(json, p).unwrap();
            let mut stack = test_stack(&core);
            let (tx, rx) = blocking::sync_channel(8);
            stack.device.tx = Output::Batch(tx);
            let waker = Waker::from(stack.ready.clone());
            let mut first = None;
            for i in 0..MAX_SYN as u16 {
                stack.ingest(frame(31000 + i, None));
                let (pkt, _) = rx.try_recv().unwrap();
                let syn = TcpPacket::new_checked(&pkt[20..]).unwrap();
                first.get_or_insert(syn.seq_number() + 1);
            }
            stack.ingest(frame(32000, None));
            assert_eq!(stack.streams.len(), MAX_SYN);
            assert_eq!(stack.pending_syn.0.len(), usize::from(answered));
            let half_full = core.state.meters.tun_tcp_half_full.load(Ordering::Relaxed);
            assert_eq!(half_full, u64::from(!answered));
            // The first connection completes its handshake: one slot frees.
            stack.ingest(frame(31000, first));
            let (half, _) = stack.bridge(&waker);
            assert_eq!(half, MAX_SYN - 1);
            assert_eq!(stack.resume_syn(half), answered);
            let reply = rx.try_recv().ok().map(|(pkt, _)| {
                let tcp = TcpPacket::new_checked(&pkt[20..]).unwrap();
                (tcp.dst_port(), tcp.syn() && tcp.ack())
            });
            assert_eq!(reply, answered.then_some((32000, true)), "{syn_hold:?}");
        }
    }

    #[tokio::test]
    async fn tcp_full_only_resets_idle_peer_with_no_queued_bytes() {
        let c = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let mut stack = test_stack(&c);
        let (tx, rx) = blocking::sync_channel(8);
        stack.device.tx = Output::Batch(tx);
        let src = std::net::Ipv4Addr::new(10, 1, 0, 9);
        let dst = std::net::Ipv4Addr::LOCALHOST;
        let waker = Waker::from(stack.ready.clone());
        for i in 0..MAX_TCP as u16 {
            let sport = 31000 + i;
            stack.ingest(frame(sport, None));
            let (pkt, _) = rx.try_recv().unwrap();
            let syn = TcpPacket::new_checked(&pkt[20..]).unwrap();
            stack.ingest(frame(sport, Some(syn.seq_number() + 1)));
            stack.bridge(&waker);
        }
        let key = |sport| {
            (
                SocketAddr::from((src, sport)),
                SocketAddr::from((dst, 8080)),
            )
        };
        let now = Instant::now();
        stack.streams.get_mut(&key(31000)).unwrap().last = now - Duration::from_secs(240);
        let h = stack.streams[&key(31000)].handle;
        stack
            .sockets
            .get_mut::<tcp::Socket>(h)
            .send_slice(b"pending")
            .unwrap();
        assert!(!stack.admit_tcp());
        stack.streams.get_mut(&key(31001)).unwrap().last = now - Duration::from_secs(181);
        assert!(stack.admit_tcp());
        assert!(!stack.streams.contains_key(&key(31001)));
        assert!(stack.streams.contains_key(&key(31000)));
        assert_eq!(stack.streams.len(), MAX_TCP - 1);
        assert!(rx.try_iter().any(|(p, _)| {
            let tcp = TcpPacket::new_checked(&p[20..]).unwrap();
            tcp.rst() && tcp.dst_port() == 31001
        }));
        assert_eq!(c.state.meters.tun_tcp_evicted.load(Ordering::Relaxed), 1);

        c.tunnel_pressure(2);
        for id in 31002..31006 {
            stack.streams.get_mut(&key(id)).unwrap().last = now - Duration::from_secs(61);
        }
        for remain in [MAX_TCP - 3, MAX_TCP - 5, MAX_TCP - 5] {
            assert!(!stack.admit_tcp());
            assert_eq!(stack.streams.len(), remain);
            assert!(stack.streams.contains_key(&key(31000))); // pending payload
            assert!(stack.streams.contains_key(&key(31006))); // active
        }
        c.tunnel_pressure(0);
        assert!(stack.admit_tcp());
    }

    #[tokio::test]
    async fn output_pressure_preserves_rx_and_resumes_on_read() {
        use smoltcp::phy::TxToken;
        let c = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let mut stack = test_stack(&c);
        let (tx, rx) = blocking::sync_channel(QUEUE);
        stack.device.tx = Output::Batch(tx);
        for _ in 0..QUEUE {
            stack
                .device
                .transmit(Tick::ZERO)
                .unwrap()
                .consume(20, |b| b.fill(1));
        }
        stack.device.rx = Some(vec![42]);
        assert!(stack.device.transmit(Tick::ZERO).is_none());
        assert!(stack.device.receive(Tick::ZERO).is_none());
        let mut changes = c.state.reload.subscribe();
        let wait = stack.wait_for_output(&mut changes);
        let drain = async {
            tokio::task::yield_now().await;
            drop(rx.try_recv().unwrap());
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(wait, drain);
        })
        .await
        .unwrap();
        assert_eq!(stack.device.receive(Tick::ZERO).unwrap().0 .0, vec![42]);
        assert_eq!(stack.device.credits.available_permits(), 1);
    }

    #[test]
    fn reset_discard_queued_and_late_udp_replies() {
        let c = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let mut stack = test_stack(&c);
        let pair = (
            "10.73.0.1:30000".parse().unwrap(),
            "127.0.0.1:50000".parse().unwrap(),
        );
        stack.failures.record(pair);
        assert!(stack.failures.contains(&pair));
        let old = stack.reply.clone();
        old.try_send((0, (pair, vec![1]))).unwrap();
        stack.reset_datagrams();
        assert!(!stack.failures.contains(&pair));
        assert!(old.try_send((0, (pair, vec![2]))).is_err());
        stack.reply.try_send((0, (pair, vec![3]))).unwrap();
        assert_eq!(stack.replies.try_recv().unwrap(), (0, (pair, vec![3])));
        assert!(stack.replies.try_recv().is_err());
    }
}
