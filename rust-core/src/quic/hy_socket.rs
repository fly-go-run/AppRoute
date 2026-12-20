// One QUIC connection sees a stable peer. A port list refers to multiple
// forwarding ports on the same server, never distinct upstream servers.
use super::*;
use blake2::{digest::consts::U32, Blake2b, Digest};
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Runtime, UdpPoller,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{fmt, io::IoSliceMut, time::Instant};
use zeroize::Zeroizing;

pub(super) struct Options {
    key: Zeroizing<Vec<u8>>,
    ranges: Vec<(u16, u16)>,
    total: usize,
    interval: u64,
}
impl Options {
    pub fn parse(n: &Node) -> Result<Option<Arc<Self>>, String> {
        if n.ports.is_none()
            && n.hop_interval.is_none()
            && n.obfs.is_none()
            && n.obfs_password.is_none()
        {
            return Ok(None);
        }
        if !matches!(n.kind, Protocol::Hysteria2) {
            return Err("Hysteria2 options on another node".into());
        }
        let key = match (n.obfs.as_deref(), n.obfs_password.as_deref()) {
            (None, None) => vec![],
            (Some("salamander"), Some(k)) if (4..=4096).contains(&k.len()) => k.as_bytes().to_vec(),
            _ => return Err("invalid Hysteria2 obfuscation options".into()),
        };
        let mut ranges = Vec::new();
        let mut total = 0;
        let parse = |s: &str| {
            s.parse::<u16>()
                .ok()
                .filter(|v| *v > 0)
                .ok_or("invalid hop port")
        };
        if let Some(spec) = &n.ports {
            for range in spec.split(',') {
                if ranges.len() >= 256 {
                    return Err("too many port ranges".into());
                }
                let (a, b) = range.split_once('-').unwrap_or((range, range));
                let (a, b) = (parse(a)?, parse(b)?);
                if a > b || ranges.iter().any(|&(lo, hi)| a <= hi && lo <= b) {
                    return Err("invalid or overlapping hop ranges".into());
                }
                ranges.push((a, b));
                total += usize::from(b - a) + 1;
            }
        } else if n.hop_interval.is_some() {
            return Err("hop interval requires ports".into());
        }
        let interval = n.hop_interval.unwrap_or(30);
        if !(1..=86400).contains(&interval) {
            return Err("invalid hop interval".into());
        }
        Ok(Some(Arc::new(Self {
            key: Zeroizing::new(key),
            ranges,
            total,
            interval,
        })))
    }
    fn port(&self, mut index: usize) -> u16 {
        for &(lo, hi) in &self.ranges {
            if index <= usize::from(hi - lo) {
                return lo + index as u16;
            }
            index -= usize::from(hi - lo) + 1;
        }
        unreachable!()
    }
    pub fn endpoint(
        self: &Arc<Self>,
        prep: &crate::platform::SocketPrep,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> io::Result<Endpoint> {
        let runtime = Arc::new(quinn::TokioRuntime);
        let socket = prep.outbound_udp(local, remote)?;

        let mut rnd = [0; 4];
        SystemRandom::new().fill(&mut rnd).map_err(|_| invalid())?;
        let wrapped = Socket {
            inner: runtime.wrap_udp_socket(socket)?,
            options: self.clone(),
            remote,
            start: Instant::now(),
            offset: u32::from_be_bytes(rnd) as usize,
        };
        Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(wrapped),
            runtime,
        )
    }
    fn mask(&self, salt: &[u8], data: &mut [u8]) {
        let mask = Blake2b::<U32>::new()
            .chain_update(&*self.key)
            .chain_update(salt)
            .finalize();
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i % 32];
        }
    }
}
struct Socket {
    inner: Arc<dyn AsyncUdpSocket>,
    options: Arc<Options>,
    remote: SocketAddr,
    start: Instant,
    offset: usize,
}
impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hysteria2 UDP")
    }
}
impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    // Quinn sizes its receive slices from the GRO capacity of the socket.
    // TX stays single-segment because each packet needs its own salt.
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        if tx.destination != self.remote || tx.segment_size.is_some_and(|s| s < tx.contents.len()) {
            return Err(invalid());
        }
        let opt = &self.options;
        let mut dest = self.remote;
        if opt.total > 0 {
            let epoch = self.start.elapsed().as_secs() / opt.interval;
            dest.set_port(opt.port(self.offset.wrapping_add(epoch as usize) % opt.total));
        }
        let mut bytes = Vec::new();
        let contents = if opt.key.is_empty() {
            tx.contents
        } else {
            bytes.reserve(tx.contents.len() + 8);
            bytes.resize(8, 0);
            SystemRandom::new()
                .fill(&mut bytes)
                .map_err(|_| invalid())?;
            bytes.extend(tx.contents);
            let (salt, data) = bytes.split_at_mut(8);
            opt.mask(salt, data);
            &bytes
        };
        self.inner.try_send(&Transmit {
            destination: dest,
            contents,
            segment_size: None,
            ..*tx
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let opt = &self.options;
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for i in 0..n {
            let m = &mut meta[i];
            let peer = m.addr;
            if peer.ip() != self.remote.ip()
                || if opt.total == 0 {
                    peer.port() != self.remote.port()
                } else {
                    !opt.ranges
                        .iter()
                        .any(|&(a, b)| (a..=b).contains(&peer.port()))
                }
            {
                m.len = 0;
                m.stride = 1;
                continue;
            }
            m.addr = self.remote;
            if opt.key.is_empty() {
                continue;
            }
            let buf = &mut bufs[i][..m.len];
            let stride = m.stride.max(1);
            let mut dst = 0;
            for pos in (0..buf.len()).step_by(stride) {
                let end = (pos + stride).min(buf.len());
                if end - pos <= 8 {
                    break;
                }
                let (salt, data) = buf[pos..end].split_at_mut(8);
                opt.mask(salt, data);
                buf.copy_within(pos + 8..end, dst);
                dst += end - pos - 8;
            }
            m.len = dst;
            m.stride = stride.saturating_sub(8).max(1);
        }
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Aggregated(Vec<u8>);
    impl AsyncUdpSocket for Aggregated {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!()
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            unreachable!()
        }
        fn max_receive_segments(&self) -> usize {
            64
        }
        fn may_fragment(&self) -> bool {
            false
        }
        fn try_send(&self, _: &Transmit<'_>) -> io::Result<()> {
            unreachable!()
        }
        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let len = self.0.len();
            bufs[0][..len].copy_from_slice(&self.0);
            meta[0].len = len;
            meta[0].stride = 1208;
            meta[0].addr = "127.0.0.1:443".parse().unwrap();
            Poll::Ready(Ok(1))
        }
    }

    #[test]
    fn gro_preserves_each_datagram_and_short_final_segment() {
        let options = Arc::new(Options {
            key: Zeroizing::new(b"test".to_vec()),
            ranges: vec![],
            total: 0,
            interval: 30,
        });
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for (i, n) in [1200, 1200, 731].into_iter().enumerate() {
            let salt = [i as u8; 8];
            let mut data = vec![i as u8; n];
            expected.extend_from_slice(&data);
            options.mask(&salt, &mut data);
            wire.extend(salt);
            wire.extend(data);
        }
        let socket = Socket {
            inner: Arc::new(Aggregated(wire)),
            options,
            remote: "127.0.0.1:443".parse().unwrap(),
            start: Instant::now(),
            offset: 0,
        };
        assert_eq!(socket.max_receive_segments(), 64);
        assert!(!socket.may_fragment());
        assert_eq!(socket.max_transmit_segments(), 1);
        let mut buf = vec![0; 1500 * socket.max_receive_segments()];
        let mut meta = [RecvMeta::default()];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            socket.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut meta),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(meta[0].stride, 1200);
        assert_eq!(&buf[..meta[0].len], expected);
    }
}
