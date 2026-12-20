use super::*;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU16, AtomicU32, Ordering},
        Mutex as Lock,
    },
};
use tokio::{sync::mpsc, time::Instant};
const MAX_DATA: usize = 65507;
const MAX_PENDING: usize = 8;
const MAX_FRAGMENTS: usize = 96;
const MAX_AGE: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(super) struct Routes {
    next: AtomicU32,
    active: Lock<HashMap<u32, Route>>,
}
struct Route {
    tx: mpsc::Sender<Fragment>,
    target: Arc<[u8]>,
}
struct Fragment {
    packet: u16,
    index: u8,
    count: u8,
    payload: Bytes,
}
struct Partial {
    created: Instant,
    chunks: Vec<Option<Bytes>>,
    total: usize,
    stored: usize,
}
type Pending = HashMap<u16, Partial>;
fn assemble(pending: &mut Pending, f: Fragment) -> Option<Bytes> {
    pending.retain(|_, p| p.created.elapsed() < MAX_AGE);
    if f.count == 1 {
        pending.remove(&f.packet);
        return Some(f.payload);
    }
    if pending.len() >= MAX_PENDING && !pending.contains_key(&f.packet) {
        let oldest = *pending.iter().min_by_key(|(_, v)| v.created)?.0;
        pending.remove(&oldest);
    }
    let part = pending.entry(f.packet).or_insert_with(|| Partial {
        created: Instant::now(),
        chunks: vec![None; usize::from(f.count)],
        total: 0,
        stored: 0,
    });
    if part.chunks.len() != usize::from(f.count) || part.total + f.payload.len() > MAX_DATA {
        pending.remove(&f.packet);
        return None;
    }
    let slot = part.chunks.get_mut(usize::from(f.index))?;
    if slot.is_some() {
        return None;
    }
    part.total += f.payload.len();
    part.stored += 1;
    *slot = Some(f.payload);
    if part.stored != part.chunks.len() {
        return None;
    }
    let part = pending.remove(&f.packet)?;
    let mut out = Vec::with_capacity(part.total);
    for chunk in part.chunks {
        out.extend_from_slice(&chunk?);
    }
    Some(out.into())
}

fn decode(mode: Mode, mut data: Bytes) -> Option<(u32, Bytes, Fragment)> {
    use bytes::Buf;
    if data.len() < 9 {
        return None;
    }
    let route = if mode == Mode::Hy2 {
        data.get_u32()
    } else {
        if data.get_u16() != 0x0502 {
            return None;
        }
        u32::from(data.get_u16())
    };
    let packet = data.get_u16();
    let (index, count) = if mode == Mode::Hy2 {
        (data.get_u8(), data.get_u8())
    } else {
        let count = data.get_u8();
        (data.get_u8(), count)
    };
    if index >= count || usize::from(count) > MAX_FRAGMENTS {
        return None;
    }
    let source;
    if mode == Mode::Hy2 {
        let first = data.get_u8();
        let extra = (1usize << (first >> 6)) - 1;
        if data.len() < extra {
            return None;
        }
        let mut len = u64::from(first & 63);
        for _ in 0..extra {
            len = (len << 8) | u64::from(data.get_u8());
        }
        if len > 2048 || (len == 0 && index == 0) || len as usize > data.len() {
            return None;
        }
        source = data.split_to(len as usize);
    } else {
        if data.len() < 3 {
            return None;
        }
        let size = usize::from(data.get_u16());
        let start = data.clone();
        let skip = match data.get_u8() {
            0 if !data.is_empty() && data[0] > 0 => usize::from(data[0]) + 3,
            1 => 6,
            2 => 18,
            255 if index != 0 => 0,
            _ => return None,
        };
        if data.len() != size + skip {
            return None;
        }
        source = start.slice(..skip + 1);
        data.advance(skip);
    }
    if data.len() > MAX_DATA {
        return None;
    }
    Some((
        route,
        source,
        Fragment {
            packet,
            index,
            count,
            payload: data,
        },
    ))
}

// Each association is pinned to one destination. Domain targets can return
// the resolved IP instead of the original name. Later fragments may omit it.
fn matches_source(mode: Mode, target: &[u8], source: &[u8]) -> bool {
    if mode == Mode::Hy2 {
        if source.is_empty() {
            return true;
        }
        let offset = 1usize << (target[0] >> 6);
        let dest = &target[offset..];
        if dest == source {
            return true;
        }
        let split = |bytes: &[u8]| {
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|s| s.rsplit_once(':'))
                .and_then(|(host, port)| {
                    Some((
                        host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('['),
                        port.parse::<u16>().ok()?,
                    ))
                })
        };
        return matches!((split(dest),split(source)),(Some((false,a)),Some((_,b))) if a==b);
    }
    source == [255]
        || source == target
        || (target[0] == 0 && source[source.len() - 2..] == target[target.len() - 2..])
}

impl Routes {
    fn dispatch(&self, mode: Mode, bytes: Bytes) {
        if let Some((route, source, frame)) = decode(mode, bytes) {
            if let Ok(map) = self.active.lock() {
                if let Some(s) = map.get(&route) {
                    if matches_source(mode, &s.target, &source) {
                        let _ = s.tx.try_send(frame);
                    }
                }
            }
        }
    }
}
pub(super) fn start(mode: Mode, conn: &Connection, routes: &Arc<Routes>, tasks: &mut JoinSet<()>) {
    let (reader, table) = (conn.clone(), routes.clone());
    tasks.spawn(async move {
        while let Ok(packet) = reader.read_datagram().await {
            table.dispatch(mode, packet);
        }
    });
    if mode != Mode::Hy2 {
        let (reader, table) = (conn.clone(), routes.clone());
        tasks.spawn(async move{
            let mut jobs=JoinSet::new();
            loop{
                tokio::select!{
                    Some(_)=jobs.join_next(),if !jobs.is_empty()=>{},
                    result=reader.accept_uni(),if jobs.len()<16=>{
                        let Ok(mut stream)=result else {break;};
                        let table=table.clone();
                        jobs.spawn(async move{
                            if let Ok(Ok(buf))=tokio::time::timeout(Duration::from_secs(5),stream.read_to_end(65536+270)).await{
                                table.dispatch(mode,buf.into());
                            }
                        });
                    }
                }
            }
        });
    }
}

pub struct Association {
    session: Arc<Session>,
    id: u32,
    target: Arc<[u8]>,
    next: AtomicU16,
    receiver: Mutex<(mpsc::Receiver<Fragment>, Pending)>,
}

impl Drop for Association {
    fn drop(&mut self) {
        if let Ok(mut routes) = self.session.routes.active.lock() {
            routes.remove(&self.id);
        }
        if self.session.mode != Mode::Hy2 {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let conn = self.session.conn.clone();
                let id = (self.id as u16).to_be_bytes();
                rt.spawn(async move {
                    if let Ok(Ok(mut tx)) =
                        tokio::time::timeout(Duration::from_secs(1), conn.open_uni()).await
                    {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(1),
                            tx.write_all(&[5, 3, id[0], id[1]]),
                        )
                        .await;
                        let _ = tx.finish();
                    }
                });
            }
        }
    }
}

impl Association {
    pub(super) fn open(session: Arc<Session>, target: Vec<u8>) -> io::Result<Self> {
        if !session.udp {
            return Err(ErrorKind::Unsupported.into());
        }
        let target: Arc<[u8]> = target.into();
        let (tx, rx) = mpsc::channel(128);
        let id = {
            let mut routes = session.routes.active.lock().map_err(|_| invalid())?;
            let id = (0..=routes.len())
                .find_map(|_| {
                    let raw = session.routes.next.fetch_add(1, Ordering::Relaxed);
                    let id = if session.mode == Mode::Hy2 {
                        raw
                    } else {
                        raw & 0xffff
                    };
                    (!routes.contains_key(&id)).then_some(id)
                })
                .ok_or_else(invalid)?;
            routes.insert(
                id,
                Route {
                    tx,
                    target: target.clone(),
                },
            );
            id
        };
        Ok(Self {
            session,
            id,
            target,
            next: AtomicU16::new(1),
            receiver: Mutex::new((rx, Pending::new())),
        })
    }

    pub async fn send(&self, payload: &[u8]) -> io::Result<()> {
        let conn = &self.session.conn;
        let mode = self.session.mode;
        let mtu = if mode == Mode::TuicStreams {
            65535 + 270
        } else {
            conn.max_datagram_size()
                .ok_or(ErrorKind::Unsupported)?
                .min(1350)
        };
        let overhead = if mode == Mode::Hy2 { 8 } else { 10 };
        let capacity = mtu
            .checked_sub(overhead + self.target.len())
            .filter(|&x| x != 0)
            .ok_or_else(invalid)?;
        let total = payload.len().div_ceil(capacity).max(1);
        if total > MAX_FRAGMENTS || payload.len() > MAX_DATA {
            return Err(invalid());
        }
        let packet = self.next.fetch_add(1, Ordering::Relaxed);
        for i in 0..total {
            let part = &payload[i * capacity..payload.len().min((i + 1) * capacity)];
            let bytes = encode(
                mode,
                self.id,
                packet,
                i as u8,
                total as u8,
                &self.target,
                part,
            );
            if mode == Mode::TuicStreams {
                let mut tx = conn.open_uni().await.map_err(closed)?;
                tx.write_all(&bytes).await.map_err(closed)?;
                tx.finish().map_err(closed)?;
            } else {
                conn.send_datagram_wait(bytes).await.map_err(closed)?;
            }
        }
        Ok(())
    }

    pub async fn recv(&self, buf: &mut Vec<u8>, offset: usize) -> io::Result<usize> {
        let mut guard = self.receiver.lock().await;
        let (rx, pending) = &mut *guard;
        loop {
            let expiry = pending.values().map(|p| p.created + MAX_AGE).min();
            let fragment = tokio::select! {
                frame=rx.recv()=>frame.ok_or(ErrorKind::BrokenPipe)?,
                _=self.session.conn.closed()=>return Err(ErrorKind::BrokenPipe.into()),
                _ = tokio::time::sleep_until(expiry.unwrap_or_else(Instant::now)), if expiry.is_some() => {
                    pending.retain(|_, p| p.created.elapsed() < MAX_AGE);
                    continue;
                }
            };
            if let Some(bytes) = assemble(pending, fragment) {
                if bytes.len() > 65535 {
                    return Err(invalid());
                }
                buf.truncate(offset);
                buf.extend_from_slice(&bytes);
                return Ok(bytes.len());
            }
        }
    }
}

fn encode(
    mode: Mode,
    id: u32,
    packet: u16,
    index: u8,
    count: u8,
    target: &[u8],
    payload: &[u8],
) -> Bytes {
    let mut buf = Vec::with_capacity(10 + target.len() + payload.len());
    if mode == Mode::Hy2 {
        buf.extend(id.to_be_bytes());
        buf.extend(packet.to_be_bytes());
        buf.extend([index, count]);
        buf.extend(target);
    } else {
        buf.extend([5, 2]);
        buf.extend((id as u16).to_be_bytes());
        buf.extend(packet.to_be_bytes());
        buf.extend([count, index]);
        buf.extend((payload.len() as u16).to_be_bytes());
        if index == 0 {
            buf.extend(target);
        } else {
            buf.push(255);
        }
    }
    buf.extend(payload);
    buf.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(packet: u16, index: u8, data: &'static [u8]) -> Fragment {
        Fragment {
            packet,
            index,
            count: 2,
            payload: Bytes::from_static(data),
        }
    }

    #[test]
    fn out_of_order_fragments_and_association_isolation() {
        for mode in [Mode::Hy2, Mode::TuicDatagrams, Mode::TuicStreams] {
            for host in ["127.0.0.1", "::1", "example.test"] {
                let routes = Routes::default();
                let (tx, mut rx) = mpsc::channel(4);
                let target = address(mode, host, 443).unwrap();
                routes.active.lock().unwrap().insert(
                    11,
                    Route {
                        tx,
                        target: target.clone().into(),
                    },
                );
                let wrong = address(mode, host, 444).unwrap();
                routes.dispatch(mode, encode(mode, 11, 0, 0, 1, &wrong, b"wrong"));
                let mut pending = Pending::new();
                for (id, i, text) in [
                    (12, 0, "other"),
                    (11, 1, "last"),
                    (11, 1, "duplicate"),
                    (11, 0, "first"),
                ] {
                    routes.dispatch(mode, encode(mode, id, 42, i, 2, &target, text.as_bytes()));
                }
                assert!(assemble(&mut pending, rx.try_recv().unwrap()).is_none());
                assert!(assemble(&mut pending, rx.try_recv().unwrap()).is_none());
                assert_eq!(
                    &assemble(&mut pending, rx.try_recv().unwrap()).unwrap()[..],
                    b"firstlast"
                );
                assert!(rx.try_recv().is_err() && pending.is_empty());
            }
        }
    }

    #[test]
    fn pending_limits_age_and_conflicts() {
        let mut p = Pending::new();
        for id in 0..20 {
            assert!(assemble(&mut p, piece(id, 0, b"a")).is_none());
            assert!(p.len() <= MAX_PENDING);
        }
        assert_eq!(p.len(), MAX_PENDING);
        for v in p.values_mut() {
            v.created -= MAX_AGE;
        }
        let mut single = piece(77, 0, b"ok");
        single.count = 1;
        assert!(assemble(&mut p, single).is_some() && p.is_empty());
        assemble(&mut p, piece(0, 0, b"x"));
        let mut f = piece(0, 1, b"y");
        f.count = 3;
        assert!(assemble(&mut p, f).is_none() && p.is_empty());
        assemble(&mut p, piece(0, 0, b"x"));
        let mut f = piece(0, 1, b"y");
        f.payload = Bytes::from(vec![0; MAX_DATA]);
        assert!(assemble(&mut p, f).is_none() && p.is_empty());
    }

    #[test]
    fn truncated_headers_and_invalid_fragments() {
        for mode in [Mode::Hy2, Mode::TuicDatagrams] {
            let addr = address(mode, "::1", 443).unwrap();
            let raw = encode(mode, 0, 0, 0, 1, &addr, b"");
            assert!(decode(mode, raw.clone()).is_some());
            for n in 0..raw.len() {
                assert!(decode(mode, raw.slice(..n)).is_none());
            }
            for (index, count) in [(1, 1), (0, 0), (0, 97)] {
                assert!(decode(mode, encode(mode, 1, 0, index, count, &addr, b"x")).is_none());
            }
        }
        assert!(decode(
            Mode::TuicStreams,
            Bytes::from_static(&[5, 3, 0, 0, 0, 0, 1, 0, 0, 0, 1])
        )
        .is_none());
        assert!(decode(
            Mode::Hy2,
            Bytes::from_static(&[0, 0, 0, 0, 0, 0, 0, 1, 255])
        )
        .is_none());
    }
}
