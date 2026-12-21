// Preserve the client's source port across DIRECT destinations. A pool
// belongs to one native flow, SOCKS association or tunnel, never a process.
// A reply is delivered only to a live destination the caller actually used.
use super::{PacketBuffer, SocketAddr, UdpSocket};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, Weak},
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit},
    task::AbortHandle,
};

pub(super) struct Packet {
    pub data: Vec<u8>,
    /// The datagram's share of a gateway's reply budget (`SocketBudget`).
    pub budget: Option<OwnedSemaphorePermit>,
}

/// A gateway's accounting of the direct sockets it opens for its clients
/// (RR2): each socket's port is registered, and each buffered reply holds
/// part of a shared byte budget.
pub(crate) trait SocketBudget: Send + Sync {
    /// Registers a new socket's local port for as long as its reader runs.
    fn register(self: Arc<Self>, port: u16) -> io::Result<Box<dyn PortLease>>;
}

/// One registered socket (`SocketBudget::register`).
pub(crate) trait PortLease: Send + Sync {
    /// Budget for a reply of `bytes`; `None` drops it.
    fn reserve(&self, bytes: usize) -> Option<OwnedSemaphorePermit>;
    /// A reply its route's queue could not take.
    fn dropped(&self, err: mpsc::error::TrySendError<()>);
}
// `None` once the reader has stopped: the socket is dead and must not be
// handed to a new destination, which would never see a reply.
type Peers = Arc<Mutex<Option<HashMap<SocketAddr, mpsc::Sender<Packet>>>>>;
type Key = (Option<SocketAddr>, bool);

#[derive(Default, Clone)]
pub(crate) struct Pool {
    sockets: Arc<Mutex<HashMap<Key, Weak<Shared>>>>,
    budget: Option<Arc<dyn SocketBudget>>,
    meters: Option<Arc<crate::metrics::Metrics>>,
}

struct Shared {
    socket: Arc<UdpSocket>,
    peers: Peers,
    task: AbortHandle,
}
impl Drop for Shared {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Peer {
    shared: Arc<Shared>,
    pub addr: SocketAddr,
    pub packets: tokio::sync::Mutex<mpsc::Receiver<Packet>>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(peers) = self.shared.peers.lock().unwrap().as_mut() {
            peers.remove(&self.addr);
        }
    }
}

impl Peer {
    pub async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        self.shared.socket.send_to(bytes, self.addr).await?;
        Ok(())
    }
}

impl Pool {
    pub(super) fn measured(meters: Arc<crate::metrics::Metrics>) -> Self {
        Self {
            meters: Some(meters),
            ..Self::default()
        }
    }

    /// A pool whose sockets a gateway accounts for (`SocketBudget`).
    pub(crate) fn with_budget(budget: Arc<dyn SocketBudget>) -> Self {
        Self {
            budget: Some(budget),
            ..Self::default()
        }
    }
    // Two different names can point to the same peer. Use a dedicated
    // connected socket in that case to preserve the correct reply label.
    pub(super) fn register(
        &self,
        prep: &crate::platform::SocketPrep,
        src: Option<SocketAddr>,
        dst: SocketAddr,
    ) -> io::Result<Option<Peer>> {
        let key = (src, dst.is_ipv4());
        let mut pool = self.sockets.lock().unwrap();
        let live = pool
            .get(&key)
            .and_then(Weak::upgrade)
            .filter(|s| s.peers.lock().unwrap().is_some());
        let shared = if let Some(s) = live {
            s
        } else {
            let bind = if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let socket = prep.outbound_udp(bind, dst)?;

            let socket = Arc::new(UdpSocket::from_std(socket)?);
            let peers: Peers = Arc::new(Mutex::new(Some(HashMap::new())));
            let port = self
                .budget
                .as_ref()
                .map(|b| b.clone().register(socket.local_addr()?.port()))
                .transpose()?;
            let task = tokio::spawn(read(
                socket.clone(),
                peers.clone(),
                port,
                self.meters.clone(),
            ))
            .abort_handle();
            let s = Arc::new(Shared {
                socket,
                peers,
                task,
            });
            pool.retain(|_, socket| socket.strong_count() != 0);
            pool.insert(key, Arc::downgrade(&s));
            s
        };
        // A router reader can receive a burst before its route is scheduled.
        // The shared byte semaphore still covers every buffered datagram.
        let depth = if self.budget.is_some() { 128 } else { 16 };
        let (sender, packets) = mpsc::channel(depth);
        {
            let mut guard = shared.peers.lock().unwrap();
            let Some(peers) = guard.as_mut() else {
                // The reader stopped after the liveness check above.
                drop(guard);
                pool.remove(&key);
                drop(pool);
                return self.register(prep, src, dst);
            };
            if peers.contains_key(&dst) {
                if let Some(budget) = &self.budget {
                    // Alias to the same real peer: use a separate registered socket.
                    drop(guard);
                    drop(pool);
                    return Self::with_budget(budget.clone()).register(prep, src, dst);
                }
                return Ok(None);
            }
            peers.insert(dst, sender);
        }
        Ok(Some(Peer {
            shared,
            addr: dst,
            packets: packets.into(),
        }))
    }
}

async fn read(
    socket: Arc<UdpSocket>,
    peers: Peers,
    // The lease outlives all users of the socket, including this reader.
    port: Option<Box<dyn PortLease>>,
    meters: Option<Arc<crate::metrics::Metrics>>,
) {
    let mut burst = 0;
    while socket.readable().await.is_ok() {
        // Give the per-destination queues a chance to drain during sustained bursts.
        // No waiting on a slow peer and no increase to the global memory budget.
        if port.is_some() && burst == 32 {
            tokio::task::yield_now().await;
            burst = 0;
        }
        let mut buf = PacketBuffer::take();
        match socket.try_recv_from(&mut buf.0) {
            Ok((n, addr)) => {
                if port.is_some() {
                    burst += 1;
                }
                if let Some(tx) = peers.lock().unwrap().as_ref().and_then(|p| p.get(&addr)) {
                    let budget = match &port {
                        Some(p) => match p.reserve(n) {
                            Some(b) => Some(b),
                            None => continue,
                        },
                        None => None,
                    };
                    use std::sync::atomic::Ordering::Relaxed;
                    if let Some(m) = &meters {
                        m.native_direct_received.fetch_add(1, Relaxed);
                    }
                    match tx.try_reserve() {
                        Ok(permit) => {
                            if let Some(m) = &meters {
                                m.native_direct_peak
                                    .fetch_max((tx.max_capacity() - tx.capacity()) as u64, Relaxed);
                            }
                            permit.send(Packet {
                                data: buf.0[..n].to_vec(),
                                budget,
                            })
                        }
                        Err(err) => {
                            if matches!(err, mpsc::error::TrySendError::Full(_)) {
                                if let Some(m) = &meters {
                                    m.native_direct_full.fetch_add(1, Relaxed);
                                }
                            }
                            if let Some(lease) = &port {
                                lease.dropped(err);
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                burst = 0;
                continue;
            }
            Err(_) => break,
        }
    }
    // Closing the map drops every sender, so current flows see the end and a
    // later register opens a new socket instead of reusing this one (#42).
    peers.lock().unwrap().take();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_native_queue_counts_drops_and_bounds_memory() {
        use std::sync::atomic::Ordering::Relaxed;
        let meters = Arc::new(crate::metrics::Metrics::default());
        let pool = Pool::measured(meters.clone());
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = pool
            .register(
                crate::platform::SocketPrep::unbound(),
                None,
                echo.local_addr().unwrap(),
            )
            .unwrap()
            .unwrap();
        peer.send(b"ping").await.unwrap();
        let (_, from) = echo.recv_from(&mut [0; 8]).await.unwrap();
        for i in 1..=24 {
            echo.send_to(b"reply", from).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while meters.native_direct_received.load(Relaxed) < i {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        assert_eq!(meters.native_direct_full.load(Relaxed), 8);
        assert_eq!(meters.native_direct_peak.load(Relaxed), 16);
    }

    #[tokio::test]
    async fn a_socket_whose_reader_stopped_is_not_reused() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = echo.local_addr().unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = other.local_addr().unwrap();
        let pool = Pool::default();
        let old = pool
            .register(crate::platform::SocketPrep::unbound(), None, first)
            .unwrap()
            .unwrap();
        // What the reader does when try_recv_from fails for good.
        old.shared.peers.lock().unwrap().take();
        assert!(old.packets.lock().await.recv().await.is_none());

        let new = pool
            .register(crate::platform::SocketPrep::unbound(), None, second)
            .unwrap()
            .unwrap();
        assert!(!Arc::ptr_eq(&old.shared, &new.shared));
        new.send(b"ping").await.unwrap();
        let mut buf = [0; 16];
        let (n, from) = other.recv_from(&mut buf).await.unwrap();
        other.send_to(&buf[..n], from).await.unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            new.packets.lock().await.recv().await
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply.data, b"ping");
    }
}
