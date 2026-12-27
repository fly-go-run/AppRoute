//! One owner for admission and expiry. Each destination has its own asynchronous
//! writer and FIFO. A source socket shares DIRECT sockets; every socket of one
//! LAN device shares that device's byte limit.
use crate::{
    engine::State,
    policy::{Exit, Flow},
    udp, wire,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::{AbortHandle, JoinSet},
};

const IDLE: Duration = Duration::from_secs(120);
// One target cannot spend the entire default device allowance, even
// with fragmented datagrams. Charge at least one queue entry for tiny packets.
const ROUTE_PACKETS: usize = 512;
const ROUTE_BYTES: usize = 768 * 1024;
// Per source address, not per socket: a device with many UDP sockets (P2P,
// QUIC, games) must not take the whole global budget from the others.
const DEVICE_BYTES: usize = 1024 * 1024;
const MIN_CHARGE: usize = 128;
// A refused pair (QUIC to a proxy, REJECT, strict, no UDP on the node) keeps
// its verdict briefly, so a burst does not plan every datagram again.
// A reload clears it.
const REFUSED_FOR: Duration = Duration::from_secs(5);
const REFUSED_MAX: usize = 4096;
type Pair = (SocketAddr, SocketAddr);
type Packet = (Vec<u8>, Queued);

struct Queued {
    _global: OwnedSemaphorePermit,
    _device: OwnedSemaphorePermit,
    _route: OwnedSemaphorePermit,
    since: Instant,
    stats: Arc<Stats>,
}

impl udp::QueuePermit for Queued {
    fn dequeue(self, ready: Instant) {
        let startup = ready.saturating_duration_since(self.since).as_micros() as u64;
        let us = self.since.max(ready).elapsed().as_micros() as u64;
        let c = &self.stats.counts;
        if startup != 0 {
            add(&c.waited_for_route);
            c.max_startup_us.fetch_max(startup, Relaxed);
        }
        add(&c.dequeued);
        c.wait_us.fetch_add(us, Relaxed);
        c.max_wait_us.fetch_max(us, Relaxed);
        if us >= 100_000 {
            add(&c.over_100ms);
        }
    }
}

fn add(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}
fn get(counter: &AtomicU64) -> u64 {
    counter.load(Relaxed)
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Limits {
    pub clients: usize,
    pub local_clients: usize,
    pub routes: usize,
    pub destinations: usize,
    pub direct_sockets: usize,
    pub queue_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 2048,
            local_clients: 256,
            routes: 4096,
            destinations: 2048,
            direct_sockets: 4096,
            queue_bytes: 8 * 1024 * 1024,
        }
    }
}
impl Limits {
    pub fn validate(&self) -> Result<(), String> {
        if [
            self.clients,
            self.local_clients,
            self.routes,
            self.destinations,
            self.direct_sockets,
        ]
        .iter()
        .any(|v| !(1..=65535).contains(v))
            || !(1..=268_435_456).contains(&self.queue_bytes)
        {
            return Err("invalid inbound.udp_limits".into());
        }
        Ok(())
    }
}

// Session shape, written by the owner task and read by snapshots.
#[derive(Default)]
struct Shape {
    active: usize,
    local: usize,
    routes: usize,
    peak: usize,
    local_peak: usize,
    last_reply_error: Option<(&'static str, Option<i32>)>,
    last_warn: Option<Instant>,
}
// Event counters. Packet paths only add to them, so they take no lock.
#[derive(Default)]
struct Counts {
    rejected_local: AtomicU64,
    rejected_global: AtomicU64,
    loops: AtomicU64,
    budget_drops: AtomicU64,
    device_drops: AtomicU64,
    dequeued: AtomicU64,
    waited_for_route: AtomicU64,
    max_startup_us: AtomicU64,
    wait_us: AtomicU64,
    max_wait_us: AtomicU64,
    over_100ms: AtomicU64,
    route_drops: AtomicU64,
    reply_drops: AtomicU64,
    direct_drops: AtomicU64,
    closed_drops: AtomicU64,
    reply_sent: AtomicU64,
    reply_stale: AtomicU64,
    reply_41641_sent: AtomicU64,
    reply_errors: AtomicU64,
    reply_busy: AtomicU64,
    quic: AtomicU64,
    refused_hits: AtomicU64,
}
#[derive(Default)]
struct Ports {
    refs: HashMap<u16, usize>,
    active: usize,
    peak: usize,
    rejected: u64,
}
pub(crate) struct Stats {
    limits: Limits,
    counts: Counts,
    shape: Mutex<Shape>,
    ports: Mutex<Ports>,
    budget: Arc<Semaphore>,
    emergency: std::sync::atomic::AtomicBool,
}
pub(crate) struct Port(Arc<Stats>, u16);
impl Port {
    pub(crate) fn dropped(&self, err: mpsc::error::TrySendError<()>) {
        let c = &self.0.counts;
        match err {
            mpsc::error::TrySendError::Closed(()) => add(&c.closed_drops),
            mpsc::error::TrySendError::Full(()) => add(&c.direct_drops),
        }
    }
    pub(crate) fn reserve(&self, n: usize) -> Option<OwnedSemaphorePermit> {
        self.0.reserve(n)
    }
}
impl udp::direct::PortLease for Port {
    fn reserve(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        Port::reserve(self, bytes)
    }
    fn dropped(&self, err: mpsc::error::TrySendError<()>) {
        Port::dropped(self, err)
    }
}
impl udp::direct::SocketBudget for Stats {
    fn register(self: Arc<Self>, port: u16) -> io::Result<Box<dyn udp::direct::PortLease>> {
        Ok(Box::new(Stats::register(&self, port)?))
    }
}
impl Drop for Port {
    fn drop(&mut self) {
        let mut p = self.0.ports.lock().unwrap();
        p.active -= 1;
        let count = p.refs.get_mut(&self.1).unwrap();
        *count -= 1;
        if *count == 0 {
            p.refs.remove(&self.1);
        }
    }
}
impl Stats {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            counts: Default::default(),
            shape: Default::default(),
            ports: Default::default(),
            budget: Arc::new(Semaphore::new(limits.queue_bytes)),
            emergency: Default::default(),
        }
    }
    pub(crate) fn register(self: &Arc<Self>, port: u16) -> io::Result<Port> {
        let mut p = self.ports.lock().unwrap();
        if p.active >= self.limits.direct_sockets {
            p.rejected += 1;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        *p.refs.entry(port).or_default() += 1;
        p.active += 1;
        p.peak = p.peak.max(p.active);
        Ok(Port(self.clone(), port))
    }
    fn reserve(&self, n: usize) -> Option<OwnedSemaphorePermit> {
        let permit = self.budget.clone().try_acquire_many_owned(n as u32).ok();
        if permit.is_none() {
            add(&self.counts.budget_drops);
        }
        permit
    }
    fn reject(&self, now: Instant, local_cap: bool, loopback: bool) {
        let c = &self.counts;
        add(if loopback {
            &c.loops
        } else if local_cap {
            &c.rejected_local
        } else {
            &c.rejected_global
        });
        let mut shape = self.shape.lock().unwrap();
        if shape
            .last_warn
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(10))
        {
            shape.last_warn = Some(now);
            eprintln!(
                "approuted: UDP protection: {} local, {} global rejections, {} loops",
                get(&c.rejected_local),
                get(&c.rejected_global),
                get(&c.loops)
            );
        }
    }
    pub(super) fn emergency(&self, on: bool) {
        self.emergency
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }
    fn max_local(&self) -> usize {
        if self.emergency.load(std::sync::atomic::Ordering::Relaxed) {
            self.limits.local_clients.min(16)
        } else {
            self.limits.local_clients
        }
    }
    pub fn reply_sent(&self, port: u16) {
        add(&self.counts.reply_sent);
        if port == 41641 {
            add(&self.counts.reply_41641_sent);
        }
    }
    // The raw reply socket's send buffer was full; not a socket fault.
    pub fn reply_busy(&self) {
        add(&self.counts.reply_busy);
    }
    pub fn reply_error(&self, stage: &'static str, err: &io::Error) {
        add(&self.counts.reply_errors);
        self.shape.lock().unwrap().last_reply_error = Some((stage, err.raw_os_error()));
    }
    pub fn snapshot(&self, mut out: Value) -> Value {
        let s = self.shape.lock().unwrap();
        let c = &self.counts;
        let l = self.limits;
        // Read each counter once, so totals and their parts in one snapshot agree.
        let (budget, device, route) = (
            get(&c.budget_drops),
            get(&c.device_drops),
            get(&c.route_drops),
        );
        let (reply, closed, direct) = (
            get(&c.reply_drops),
            get(&c.closed_drops),
            get(&c.direct_drops),
        );
        let (local, global) = (get(&c.rejected_local), get(&c.rejected_global));
        out["tproxyUDP"] = json!({
            "active":s.active,"localActive":s.local,"maxTotal":l.clients,"maxLocal":self.max_local(),
            "peak":s.peak,"localPeak":s.local_peak,"rejected":local+global,
            "rejectedLocal":local,"rejectedGlobal":global,"loopbackDropped":get(&c.loops),
            "routes":s.routes,"maxRoutes":l.routes,"queueDropped":budget+device+route+reply+closed+direct,
            "routeSetupWait":{"packets":get(&c.waited_for_route),"maxUs":get(&c.max_startup_us)},
            "queueWait":{"dequeued":get(&c.dequeued),"totalUs":get(&c.wait_us),"maxUs":get(&c.max_wait_us),"over100ms":get(&c.over_100ms)},
            "queueLimits":{"routePackets":ROUTE_PACKETS,"routeBytes":ROUTE_BYTES,"deviceBytes":DEVICE_BYTES,
                "globalBytes":l.queue_bytes,"minCharge":MIN_CHARGE},
            "queueDrops":{"byteBudget":budget,"deviceFull":device,"routeFull":route,
                "replyFull":reply,"closed":closed,"directFull":direct},
            "replyStale":get(&c.reply_stale),"replySent":get(&c.reply_sent),"replyPort41641Sent":get(&c.reply_41641_sent),
            "replyMode":"pktinfo","replyBusy":get(&c.reply_busy),
            "lastReplyError":s.last_reply_error.map(|(stage,errno)|json!({"stage":stage,"errno":errno})),
            "queuedBytes":l.queue_bytes-self.budget.available_permits(),"replyErrors":get(&c.reply_errors),
            "quicBlocked":get(&c.quic),"refusedCached":get(&c.refused_hits)
        });
        drop(s);
        let p = self.ports.lock().unwrap();
        out["directUDPSockets"] =
            json!({"active":p.active,"peak":p.peak,"limit":l.direct_sockets,"rejected":p.rejected});
        out
    }
}

// A generation lives while its writer or any queued reply still owns it.
// Joining the writer need not happen after dequeuing its last datagram.
pub(super) type Reply = (u64, Pair, Vec<u8>, OwnedSemaphorePermit, Arc<()>);
pub(crate) struct TproxyPath {
    pub pair: Pair,
    generation: Arc<()>,
    serial: u64,
    reply: mpsc::Sender<Reply>,
    stats: Arc<Stats>,
}
impl TproxyPath {
    pub fn send(&self, data: &[u8]) {
        if let Some(budget) = self.stats.reserve(data.len()) {
            self.forward(data.to_vec(), budget);
        }
    }

    pub fn forward(&self, data: Vec<u8>, budget: OwnedSemaphorePermit) {
        if let Err(err) = self.reply.try_send((
            self.serial,
            self.pair,
            data,
            budget,
            self.generation.clone(),
        )) {
            let c = &self.stats.counts;
            match err {
                mpsc::error::TrySendError::Closed(_) => add(&c.closed_drops),
                mpsc::error::TrySendError::Full(_) => add(&c.reply_drops),
            }
        }
    }
}
// A TPROXY route's replies leave through the transparent reply sockets.
impl udp::ReturnPath for TproxyPath {
    fn client(&self) -> SocketAddr {
        self.pair.0
    }
    fn send(&self, payload: &[u8]) {
        TproxyPath::send(self, payload);
    }
    fn forward(&self, payload: Vec<u8>, budget: Option<OwnedSemaphorePermit>) {
        TproxyPath::forward(self, payload, budget.expect("router socket lease"));
    }
    fn verifies_socks_source(&self) -> bool {
        true
    }
}

struct Route {
    generation: Weak<()>,
    budget: Arc<Semaphore>,
    addr: Arc<[u8]>,
    serial: u64,
    last: Instant,
    worker: AbortHandle,
    tx: mpsc::Sender<Packet>,
}
impl Drop for Route {
    fn drop(&mut self) {
        self.worker.abort()
    }
}
struct Client {
    local: bool,
    pool: udp::Pool,
    device: Arc<Semaphore>,
    paths: HashMap<SocketAddr, Route>,
}
pub(super) struct Sessions {
    clients: HashMap<SocketAddr, Client>,
    // Alive while any client socket or queued packet of the device holds it.
    devices: HashMap<IpAddr, Weak<Semaphore>>,
    refused: HashMap<Pair, (Instant, bool)>,
    routes: usize,
    local: usize,
    serial: u64,
    last_reap: Instant,
    stats: Arc<Stats>,
    state: Arc<State>,
    handles: Vec<Handle>,
    reply: mpsc::Sender<Reply>,
    pub tasks: JoinSet<(Pair, u64)>,
}
impl Sessions {
    pub fn new(
        state: Arc<State>,
        stats: Arc<Stats>,
        handles: Vec<Handle>,
        reply: mpsc::Sender<Reply>,
    ) -> Self {
        Self {
            clients: HashMap::new(),
            devices: HashMap::new(),
            refused: HashMap::new(),
            routes: 0,
            local: 0,
            serial: 0,
            last_reap: Instant::now(),
            stats,
            state,
            handles,
            reply,
            tasks: JoinSet::new(),
        }
    }
    fn publish(&self) {
        let mut c = self.stats.shape.lock().unwrap();
        c.active = self.clients.len();
        c.local = self.local;
        c.routes = self.routes;
        c.peak = c.peak.max(c.active);
        c.local_peak = c.local_peak.max(c.local);
    }
    pub fn reset(&mut self) {
        self.clients.clear();
        self.refused.clear();
        self.routes = 0;
        self.local = 0;
        self.publish();
    }
    pub fn reap(&mut self, now: Instant) {
        self.last_reap = now;
        self.clients.retain(|_, c| {
            let before = c.paths.len();
            c.paths.retain(|_, r| {
                now.duration_since(r.last) < IDLE && r.generation.strong_count() != 0
            });
            self.routes -= before - c.paths.len();
            if c.paths.is_empty() && c.local {
                self.local -= 1;
            }
            !c.paths.is_empty()
        });
        self.devices.retain(|_, d| d.strong_count() > 0);
        self.refused.retain(|_, (until, _)| *until > now);
        self.publish();
    }
    fn device(&mut self, ip: IpAddr) -> Arc<Semaphore> {
        let ip = ip.to_canonical();
        if let Some(d) = self.devices.get(&ip).and_then(Weak::upgrade) {
            return d;
        }
        if self.devices.len() >= self.stats.limits.clients {
            self.devices.retain(|_, d| d.strong_count() > 0);
        }
        let d = Arc::new(Semaphore::new(DEVICE_BYTES));
        self.devices.insert(ip, Arc::downgrade(&d));
        d
    }
    fn refuse(&mut self, pair: Pair, now: Instant, quic: bool) {
        if self.refused.len() >= REFUSED_MAX {
            self.refused.retain(|_, (until, _)| *until > now);
            if self.refused.len() >= REFUSED_MAX {
                self.refused.clear();
            }
        }
        self.refused.insert(pair, (now + REFUSED_FOR, quic));
    }
    pub fn finished(&mut self, pair: Pair, serial: u64) {
        // The bounded reply queue retains the route only until it drains.
        // Reset, expiry and replacement still revoke it immediately.
        if self
            .clients
            .get(&pair.0)
            .and_then(|c| c.paths.get(&pair.1))
            .is_some_and(|r| r.serial == serial && r.generation.strong_count() == 0)
        {
            self.remove(pair, serial);
        }
    }
    fn remove(&mut self, (src, dst): Pair, serial: u64) {
        let Some(client) = self.clients.get_mut(&src) else {
            return;
        };
        if client.paths.get(&dst).is_none_or(|r| r.serial != serial) {
            return;
        }
        client.paths.remove(&dst);
        self.routes -= 1;
        if client.paths.is_empty() {
            self.local -= usize::from(client.local);
            self.clients.remove(&src);
        }
        self.publish();
    }
    pub fn take_reply(
        &mut self,
        reply: Reply,
        current: bool,
    ) -> Option<(Pair, Vec<u8>, OwnedSemaphorePermit)> {
        let (serial, pair, data, budget, generation) = reply;
        drop(generation);
        if !current || !self.touch(pair, serial) {
            add(&self.stats.counts.reply_stale);
            return None;
        }
        Some((pair, data, budget))
    }
    // Delayed responses from a retired generation must not reach a reused pair.
    pub fn touch(&mut self, (src, dst): Pair, serial: u64) -> bool {
        let Some(r) = self
            .clients
            .get_mut(&src)
            .and_then(|c| c.paths.get_mut(&dst))
        else {
            return false;
        };
        if r.serial != serial {
            return false;
        }
        r.last = Instant::now();
        if r.generation.strong_count() == 0 {
            self.remove((src, dst), serial);
        }
        true
    }
    fn full(&self, (src, _): Pair, local: bool) -> Option<bool> {
        let l = self.stats.limits;
        match self.clients.get(&src) {
            None if local && self.local >= self.stats.max_local() => Some(true),
            None if self.clients.len() >= l.clients => Some(false),
            Some(c) if c.paths.len() >= l.destinations => Some(false),
            _ if self.routes >= l.routes => Some(false),
            _ => None,
        }
    }

    pub fn dispatch(&mut self, pair: Pair, local: bool, port: u16, data: &[u8]) {
        let (src, dst) = pair;
        let now = Instant::now();
        if local
            && self
                .stats
                .ports
                .lock()
                .unwrap()
                .refs
                .contains_key(&src.port())
        {
            self.stats.reject(now, false, true);
            return;
        }
        let existing = self.clients.get(&src).and_then(|c| c.paths.get(&dst));
        let new = existing.is_none_or(|r| r.tx.is_closed() || now.duration_since(r.last) >= IDLE);
        if new {
            if let Some(route) = existing {
                self.remove(pair, route.serial);
            }
            if let Some(&(until, quic)) = self.refused.get(&pair) {
                if now < until {
                    add(&self.stats.counts.refused_hits);
                    if quic {
                        add(&self.stats.counts.quic);
                    }
                    return;
                }
                self.refused.remove(&pair);
            }
            if self.full(pair, local).is_some()
                && now.duration_since(self.last_reap) >= Duration::from_secs(1)
            {
                self.reap(now);
            }
            if let Some(local_cap) = self.full(pair, local) {
                self.stats.reject(now, local_cap, false);
                return;
            }
        }
        let header = if dst.is_ipv4() { 10 } else { 22 };
        let cost = (header + data.len()).max(MIN_CHARGE.min(self.stats.limits.queue_bytes));
        let Some(global) = self.stats.reserve(cost) else {
            return;
        };
        let device = match self.clients.get(&src) {
            Some(c) => c.device.clone(),
            None => self.device(src.ip()),
        };
        let Ok(device_permit) = device.clone().try_acquire_many_owned(cost as u32) else {
            add(&self.stats.counts.device_drops);
            return;
        };
        if new {
            let host = dst.ip().to_string();
            let flow = Flow {
                host: &host,
                port: dst.port(),
                process: &src.ip().to_string(),
                path: "",
                user: "",
                strict: false,
                udp: true,
                source: Some(src),
                in_port: Some(port),
                kind: "TPROXY",
                in_name: "tproxy",
            };
            let Ok(plan) = self.state.plan(flow) else {
                return;
            };
            if udp::refuse_quic(&plan, dst.port()) {
                add(&self.stats.counts.quic);
                self.refuse(pair, now, true);
                return;
            }
            if matches!(plan.exit, Exit::Reject | Exit::StrictDenied | Exit::Dns) {
                self.refuse(pair, now, false);
                return;
            }
            if matches!(&plan.exit,Exit::Proxy(n) if !n.supports_udp()) {
                plan.trace.fail("udp-unsupported");
                self.refuse(pair, now, false);
                return;
            }
            let c = self.clients.entry(src).or_insert_with(|| {
                self.local += usize::from(local);
                Client {
                    pool: udp::Pool::with_budget(self.stats.clone()),
                    device,
                    local,
                    paths: HashMap::new(),
                }
            });
            self.serial = self.serial.wrapping_add(1);
            let serial = self.serial;
            let (tx, rx) = mpsc::channel(ROUTE_PACKETS);
            let state = self.state.clone();
            let pool = c.pool.clone();
            let token = Arc::new(());
            let generation = Arc::downgrade(&token);
            let endpoint = udp::Endpoint::Route(Box::new(TproxyPath {
                generation: token,
                pair,
                serial,
                reply: self.reply.clone(),
                stats: self.stats.clone(),
            }));
            let encoded: Arc<[u8]> = wire::encode(&host, dst.port()).into();
            let addr = encoded.clone();
            let worker = self.tasks.spawn_on(
                async move {
                    let _ = udp::serve_route(&endpoint, rx, plan, &addr, dst.port(), &state, &pool)
                        .await;
                    (pair, serial)
                },
                &self.handles[serial as usize % self.handles.len()],
            );
            c.paths.insert(
                dst,
                Route {
                    generation,
                    budget: Arc::new(Semaphore::new(ROUTE_BYTES)),
                    addr: encoded,
                    serial,
                    last: now,
                    worker,
                    tx,
                },
            );
            self.routes += 1;
            self.publish();
        }
        let route = self
            .clients
            .get_mut(&src)
            .unwrap()
            .paths
            .get_mut(&dst)
            .unwrap();
        let Ok(target) = route.budget.clone().try_acquire_many_owned(cost as u32) else {
            add(&self.stats.counts.route_drops);
            return;
        };
        let slot = match route.tx.try_reserve() {
            Ok(slot) => slot,
            Err(mpsc::error::TrySendError::Closed(())) => {
                add(&self.stats.counts.closed_drops);
                return;
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                add(&self.stats.counts.route_drops);
                return;
            }
        };
        let mut packet = Vec::with_capacity(header + data.len());
        packet.extend_from_slice(&[0; 3]);
        packet.extend_from_slice(&route.addr);
        packet.extend_from_slice(data);
        slot.send((
            packet,
            Queued {
                _global: global,
                _device: device_permit,
                _route: target,
                since: now,
                stats: self.stats.clone(),
            },
        ));
        route.last = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_establishment_is_separate_from_queue_delay() {
        use crate::udp::QueuePermit;
        let stats = Arc::new(Stats::new(Limits::default()));
        let ready = Instant::now();
        let item = Queued {
            _global: stats.reserve(1).unwrap(),
            _device: stats.reserve(1).unwrap(),
            _route: stats.reserve(1).unwrap(),
            since: ready - Duration::from_secs(2),
            stats: stats.clone(),
        };
        item.dequeue(ready);
        let m = &stats.snapshot(json!({}))["tproxyUDP"];
        assert_eq!(m["routeSetupWait"]["maxUs"], 2_000_000);
        assert_eq!(m["queueWait"]["dequeued"], 1);
        assert_eq!(m["queuedBytes"], 0);
    }

    #[test]
    fn udp_drop_reasons_keep_total_and_do_not_expose_peers() {
        let stats = Arc::new(Stats::new(Limits::default()));
        let (reply, rx) = mpsc::channel(1);
        let addr = "192.0.2.2:443".parse().unwrap();
        let path = TproxyPath {
            generation: Arc::new(()),
            pair: (addr, addr),
            serial: 1,
            reply,
            stats: stats.clone(),
        };
        path.send(b"a");
        path.send(b"b");
        drop(rx);
        path.send(b"c");
        assert!(stats.reserve(stats.limits.queue_bytes + 1).is_none());
        let lease = stats.register(45678).unwrap();
        lease.dropped(mpsc::error::TrySendError::Full(()));
        stats.reply_sent(41641);
        stats.reply_error("bind", &io::Error::from_raw_os_error(libc::EADDRINUSE));
        let m = &stats.snapshot(json!({}))["tproxyUDP"];
        assert_eq!(m["queueDropped"], 4);
        assert_eq!(m["replySent"], 1);
        assert_eq!(m["replyPort41641Sent"], 1);
        assert_eq!(
            m["queueDrops"],
            json!({"replyFull":1,"directFull":1,"closed":1,"byteBudget":1,"deviceFull":0,"routeFull":0})
        );
        assert_eq!(m["queuedBytes"], 0);
        assert_eq!(m["replyErrors"], 1);
        assert_eq!(
            m["lastReplyError"],
            json!({"stage":"bind","errno":libc::EADDRINUSE})
        );
        assert!(!m.to_string().contains("192.0.2.2"));
    }

    #[test]
    fn leases_count_sockets_not_distinct_ports() {
        let stats = Arc::new(Stats::new(Limits {
            direct_sockets: 2,
            queue_bytes: 100,
            ..Default::default()
        }));
        let a = stats.register(1234).unwrap();
        let b = stats.register(1234).unwrap();
        assert!(stats.register(2345).is_err());
        let permit = a.reserve(80).unwrap();
        assert!(b.reserve(21).is_none());
        drop(a);
        assert!(stats.ports.lock().unwrap().refs.contains_key(&1234));
        drop((b, permit));
        assert!(stats.ports.lock().unwrap().refs.is_empty());
        assert_eq!(stats.budget.available_permits(), 100);
        assert_eq!(
            stats.snapshot(json!({}))["directUDPSockets"],
            json!({"active":0,"peak":2,"limit":2,"rejected":1})
        );
    }

    #[tokio::test]
    async fn large_packets_hit_target_then_device_but_leave_other_devices_room() {
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let stats = Arc::new(Stats::new(Limits::default()));
        let mut sessions = Sessions::new(
            core.state.clone(),
            stats.clone(),
            vec![Handle::current()],
            mpsc::channel(1).0,
        );
        let src = "192.0.2.2:4000".parse().unwrap();
        let a = "198.51.100.1:5000".parse().unwrap();
        let b = "198.51.100.2:5001".parse().unwrap();
        // 16 KiB with the internal IPv4 address header. No writer has run yet.
        let size = 16 * 1024;
        let data = vec![0; size - 10];
        for _ in 0..=ROUTE_BYTES / size {
            sessions.dispatch((src, a), false, 7893, &data);
        }
        assert_eq!(get(&stats.counts.route_drops), 1);
        for _ in 0..=(DEVICE_BYTES - ROUTE_BYTES) / size {
            sessions.dispatch((src, b), false, 7893, &data);
        }
        assert_eq!(get(&stats.counts.device_drops), 1);
        sessions.dispatch(("192.0.2.3:4000".parse().unwrap(), a), false, 7893, &data);
        assert_eq!(
            stats.budget.available_permits(),
            stats.limits.queue_bytes - DEVICE_BYTES - size
        );
        assert_eq!(stats.snapshot(json!({}))["tproxyUDP"]["queueDropped"], 2);
        sessions.reset();
        tokio::task::yield_now().await;
        assert_eq!(stats.budget.available_permits(), stats.limits.queue_bytes);
        assert_eq!(get(&stats.counts.dequeued), 0);
    }

    #[tokio::test]
    async fn joined_route_drains_queued_replies_unless_revoked() {
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let stats = Arc::new(Stats::new(Limits::default()));
        let (tx, mut rx) = mpsc::channel(2);
        let mut sessions = Sessions::new(
            core.state.clone(),
            stats.clone(),
            vec![Handle::current()],
            tx,
        );
        let pair = (
            "192.0.2.2:3456".parse().unwrap(),
            "198.51.100.2:5555".parse().unwrap(),
        );
        for revoke in [false, true] {
            sessions.dispatch(pair, false, 7893, b"request");
            let route = &sessions.clients[&pair.0].paths[&pair.1];
            let serial = route.serial;
            let path = TproxyPath {
                pair,
                serial,
                generation: route.generation.upgrade().unwrap(),
                reply: sessions.reply.clone(),
                stats: stats.clone(),
            };
            path.send(b"first");
            path.send(b"last");
            drop(path);
            // Deterministically retire the worker before the owner polls rx.
            route.worker.abort();
            let _ = sessions.tasks.join_next().await;
            sessions.finished(pair, serial);
            sessions.reap(Instant::now());
            assert_eq!(sessions.routes, 1);
            let first = sessions.take_reply(rx.try_recv().unwrap(), true).unwrap();
            assert_eq!(first.1, b"first");
            drop(first);
            if revoke {
                sessions.reset();
            }
            let last = sessions.take_reply(rx.try_recv().unwrap(), true);
            if revoke {
                assert!(last.is_none());
            } else {
                assert_eq!(last.unwrap().1, b"last");
            }
            assert_eq!(sessions.routes, 0);
            assert_eq!(stats.budget.available_permits(), stats.limits.queue_bytes);
        }
        assert_eq!(get(&stats.counts.reply_stale), 1);
    }

    #[tokio::test]
    async fn queues_are_isolated_and_old_tasks_cannot_touch_replacement() {
        // No yield: workers stay queued on this current-thread runtime.
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let stats = Arc::new(Stats::new(Limits::default()));
        let mut sessions = Sessions::new(
            core.state.clone(),
            stats.clone(),
            vec![Handle::current()],
            mpsc::channel(1).0,
        );
        let pair = (
            "192.0.2.2:3456".parse().unwrap(),
            "198.51.100.2:5555".parse().unwrap(),
        );
        let port = stats.register(3456).unwrap();
        sessions.dispatch(pair, true, 7893, b"loop");
        assert_eq!(get(&stats.counts.loops), 1);
        for _ in 0..=ROUTE_PACKETS {
            sessions.dispatch(pair, false, 7893, b"x");
        }
        assert_eq!(get(&stats.counts.route_drops), 1);
        let mut other = pair;
        other.1.set_port(5556);
        sessions.dispatch(other, false, 7893, b"sibling");
        assert_eq!(sessions.routes, 2);
        assert_eq!(stats.snapshot(json!({}))["tproxyUDP"]["queueDropped"], 1);
        assert_eq!(
            stats.budget.available_permits(),
            stats.limits.queue_bytes - (ROUTE_PACKETS + 1) * MIN_CHARGE
        );
        let old = sessions.clients[&pair.0].paths[&pair.1].serial;
        sessions.reset();
        drop(port);
        sessions.dispatch(pair, true, 7893, b"new");
        assert!(!sessions.touch(pair, old));
        sessions.finished(pair, old);
        assert!(sessions.touch(pair, sessions.serial));
        assert_eq!((sessions.routes, sessions.local), (1, 1));
        sessions.reap(Instant::now() + IDLE);
        assert_eq!((sessions.routes, sessions.local), (0, 0));
        assert!(sessions.clients.is_empty());
        tokio::task::yield_now().await;
        assert_eq!(stats.budget.available_permits(), stats.limits.queue_bytes);
    }

    #[tokio::test]
    async fn sockets_of_one_device_share_its_byte_limit() {
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let stats = Arc::new(Stats::new(Limits::default()));
        let mut sessions = Sessions::new(
            core.state.clone(),
            stats.clone(),
            vec![Handle::current()],
            mpsc::channel(1).0,
        );
        let size = 16 * 1024;
        let data = vec![0; size - 10];
        // One packet per source port and target: no route or socket limit
        // applies, only the device's shared allowance.
        for i in 0..=(DEVICE_BYTES / size) as u16 {
            let src = SocketAddr::from(([192, 0, 2, 2], 4000 + i));
            let dst = SocketAddr::from(([198, 51, 100, 1], 5000 + i));
            sessions.dispatch((src, dst), false, 7893, &data);
        }
        assert_eq!(get(&stats.counts.device_drops), 1);
        assert_eq!(sessions.devices.len(), 1);
        let other = SocketAddr::from(([192, 0, 2, 3], 4000));
        sessions.dispatch(
            (other, "198.51.100.1:5000".parse().unwrap()),
            false,
            7893,
            &data,
        );
        assert_eq!(get(&stats.counts.device_drops), 1);
        assert_eq!(
            stats.budget.available_permits(),
            stats.limits.queue_bytes - DEVICE_BYTES - size
        );
        sessions.reset();
        // Aborted writers drop their queued packets, and the permits with them,
        // when the runtime next polls each of them.
        for _ in 0..1000 {
            if stats.budget.available_permits() == stats.limits.queue_bytes {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(stats.budget.available_permits(), stats.limits.queue_bytes);
        sessions.reap(Instant::now());
        assert!(sessions.devices.is_empty());
    }

    #[tokio::test]
    async fn refused_pairs_skip_planning_until_expiry_or_reload() {
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,REJECT"}"#).unwrap();
        let stats = Arc::new(Stats::new(Limits::default()));
        let mut sessions = Sessions::new(
            core.state.clone(),
            stats.clone(),
            vec![Handle::current()],
            mpsc::channel(1).0,
        );
        let quic = (
            "192.0.2.2:4000".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
        );
        let other = (
            "192.0.2.2:4001".parse().unwrap(),
            "198.51.100.1:5000".parse().unwrap(),
        );
        for _ in 0..3 {
            sessions.dispatch(quic, false, 7893, b"initial");
            sessions.dispatch(other, false, 7893, b"x");
        }
        assert_eq!(sessions.routes, 0);
        assert_eq!(sessions.refused.len(), 2);
        assert_eq!(get(&stats.counts.refused_hits), 4);
        // Every refused QUIC datagram still counts as blocked.
        assert_eq!(get(&stats.counts.quic), 3);
        assert_eq!(stats.budget.available_permits(), stats.limits.queue_bytes);
        sessions.reap(Instant::now() + REFUSED_FOR);
        assert!(sessions.refused.is_empty());
        sessions.dispatch(other, false, 7893, b"x");
        assert_eq!(get(&stats.counts.refused_hits), 4);
        sessions.reset();
        assert!(sessions.refused.is_empty());
        let m = &stats.snapshot(json!({}))["tproxyUDP"];
        assert_eq!(m["refusedCached"], 4);
        assert_eq!(m["quicBlocked"], 3);
    }
}
