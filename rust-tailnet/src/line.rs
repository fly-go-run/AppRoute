//! macOS only. The caller supplies the configured node reached through the
//! authenticated controller.
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket},
    sync::{
        Arc, LazyLock, Mutex, OnceLock,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Key {
    server: SocketAddrV4,
    domestic: bool,
    tcp: bool,
}

type Hop = (Ipv4Addr, Duration);
#[derive(Serialize, Debug)]
struct Station {
    name: &'static str,
    server: bool,
    rtt: u64,
    hops: Vec<Ipv4Addr>,
}
#[derive(Serialize, Debug)]
struct Line {
    line: &'static str,
    isp: &'static str,
    rtt: u64,
    stations: Vec<Station>,
    #[serde(rename = "measuredAt")]
    measured_at: u128,
}
fn ms(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else {
        ((d.as_micros() + 500) / 1000).max(1) as u64
    }
}
const NAMES: [&str; 6] = [
    "电信 CN2",
    "电信 163",
    "联通 9929",
    "联通 4837",
    "移动 CMI",
    "移动 CMNET",
];
fn carrier(ip: Ipv4Addr) -> Option<usize> {
    Some(match ip.octets() {
        [59, 43, ..] => 0,
        [202, 97, ..] => 1,
        [218, 105, ..] | [210, 51, ..] => 2,
        [219, 158, ..] => 3,
        [223, 120, ..] => 4,
        [221, 183, ..] => 5,
        _ => return None,
    })
}
fn classify(hops: &[Hop], server: Ipv4Addr, rtt: Duration, domestic: bool) -> Line {
    let mut stations: Vec<Station> = vec![];
    let mut counts = [0; 6];
    let mut isp = "";
    let last = hops.iter().rposition(|h| carrier(h.0).is_some());
    let mut leading = true;
    let mut run = "";
    for (i, &(ip, d)) in hops.iter().enumerate() {
        let name = if let Some(n) = carrier(ip) {
            leading = false;
            if ip != server {
                counts[n] += 1;
                if isp.is_empty() {
                    isp = ["电信", "联通", "移动"][n / 2];
                }
            }
            NAMES[n]
        } else if ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || matches!(ip.octets(), [100, 64..=127, ..])
        {
            if !leading {
                continue;
            }
            "本地网络"
        } else {
            leading = false;
            if !last.is_some_and(|n| i > n) {
                run = "";
                continue;
            }
            "境外"
        };
        if run != name {
            run = name;
            stations.push(Station {
                name,
                server: false,
                rtt: 0,
                hops: vec![],
            });
        }
        let station = stations.last_mut().unwrap();
        station.rtt = ms(d);
        station.hops.push(ip);
    }
    stations.push(Station {
        name: "",
        server: true,
        rtt: ms(rtt),
        hops: vec![server],
    });
    let line = if domestic {
        "国内中转"
    } else if counts[0] > counts[1] {
        "CN2 GIA"
    } else if counts[0] > 0 {
        "CN2 GT"
    } else if counts[1] > 0 {
        "163"
    } else {
        (2..6)
            .find(|&i| counts[i] > 0)
            .map_or("未识别", |i| NAMES[i])
    };
    Line {
        line,
        isp,
        rtt: ms(rtt),
        stations,
        measured_at: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    }
}

const LIMIT: usize = 24;
fn payload(ip: &[u8]) -> Option<&[u8]> {
    let ihl = (ip.first()? & 15) as usize * 4;
    if ip[0] >> 4 != 4 || ihl < 20 || *ip.get(9)? != 1 {
        return None;
    }
    ip.get(ihl..)
}
fn reply(mut b: &[u8], id: u16) -> Option<(usize, bool)> {
    if *b.first()? >> 4 == 4 {
        b = payload(b)?;
    }
    let echo = match *b.first()? {
        0 => true,
        11 => {
            b = payload(b.get(8..)?)?;
            if *b.first()? != 8 {
                return None;
            }
            false
        }
        _ => return None,
    };
    let seq = u16::from_be_bytes(b.get(6..8)?.try_into().ok()?);
    let ttl = (seq & 31) as usize;
    (seq >> 5 == id && (1..=LIMIT).contains(&ttl)).then_some((ttl, echo))
}
fn trace(server: Ipv4Addr) -> Option<(Vec<Hop>, Duration)> {
    static SERIAL: AtomicU16 = AtomicU16::new(1);
    let id = SERIAL.fetch_add(1, Ordering::Relaxed) & 2047;
    let socket: UdpSocket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
        .ok()?
        .into();
    let mut sent = [None; LIMIT + 1];
    for (ttl, at) in sent.iter_mut().enumerate().skip(1) {
        // Type 8, echo request. The checksum below needs an even length.
        let mut b = *b"\x08\0\0\0\0\0\0\0rabbo\0\0\0";
        b[4..6].copy_from_slice(&id.to_be_bytes());
        b[6..8].copy_from_slice(&((id << 5) | ttl as u16).to_be_bytes());
        let sum = b
            .chunks_exact(2)
            .map(|w| u16::from_be_bytes([w[0], w[1]]) as u32)
            .sum::<u32>();
        let sum = (sum >> 16) + (sum & 0xffff);
        b[2..4].copy_from_slice(&(!((sum + (sum >> 16)) as u16)).to_be_bytes());
        socket.set_ttl(ttl as u32).ok()?;
        let now = Instant::now();
        if socket.send_to(&b, SocketAddrV4::new(server, 0)).is_ok() {
            *at = Some(now);
        }
    }
    if sent.iter().all(Option::is_none) {
        return None;
    }
    let mut until = Instant::now() + Duration::from_secs(3);
    let mut answers = [None; LIMIT + 1];
    let mut reached = LIMIT + 1;
    let mut buf = [0u8; 1500];
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        if left.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(left)).ok()?;
        let Ok((n, std::net::SocketAddr::V4(from))) = socket.recv_from(&mut buf) else {
            break;
        };
        let Some((ttl, echo)) = reply(&buf[..n], id) else {
            continue;
        };
        let Some(started) = sent[ttl] else {
            continue;
        };
        if answers[ttl].is_some() || (echo && *from.ip() != server) {
            continue;
        }
        answers[ttl] = Some((*from.ip(), started.elapsed()));
        if echo && ttl < reached {
            reached = ttl;
            until = until.min(Instant::now() + Duration::from_millis(800));
        }
        if reached <= LIMIT && answers[1..reached].iter().all(Option::is_some) {
            break;
        }
    }
    let rtt = answers
        .get(reached)
        .and_then(|a| *a)
        .map_or(Duration::ZERO, |h| h.1);
    Some((answers[1..reached].iter().flatten().copied().collect(), rtt))
}
fn measure(key: Key) -> Option<Vec<u8>> {
    let ip = *key.server.ip();
    let (mut hops, mut rtt) = trace(ip)?;
    if rtt.is_zero() && classify(&hops, ip, rtt, false).line == "未识别" {
        std::thread::sleep(Duration::from_secs(1));
        if let Some(retry) = trace(ip) {
            (hops, rtt) = retry;
        }
    }
    let mut line = classify(&hops, ip, rtt, key.domestic);
    if key.tcp && rtt >= Duration::from_millis(40) {
        let start = Instant::now();
        if let Ok(_connection) =
            TcpStream::connect_timeout(&key.server.into(), Duration::from_secs(3))
        {
            let elapsed = start.elapsed();
            if !elapsed.is_zero() && elapsed * 4 < rtt {
                line.line = "网关接管";
            }
        }
    }
    serde_json::to_vec(&line).ok()
}

type Entry = OnceLock<(Instant, Option<Vec<u8>>)>;
#[derive(Default)]
struct Cache {
    slots: usize,
    entries: HashMap<Key, Arc<Entry>>,
}
static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
fn cached(key: Key, refresh: bool) -> Option<Vec<u8>> {
    let mut c = CACHE.lock().ok()?;
    if let Some(e) = c.entries.get(&key).cloned() {
        if e.get()
            .is_none_or(|(t, _)| !refresh && t.elapsed() < Duration::from_secs(86400))
        {
            drop(c);
            return e.wait().1.clone();
        }
    }
    if c.slots >= 4 {
        return None;
    }
    if c.entries.len() >= 1024 {
        if let Some(k) = c
            .entries
            .iter()
            .find(|(_, v)| v.get().is_some())
            .map(|(&k, _)| k)
        {
            c.entries.remove(&k);
        }
    }
    c.slots += 1;
    let e = Arc::new(Entry::new());
    c.entries.insert(key, e.clone());
    drop(c);
    let data = std::panic::catch_unwind(|| measure(key)).ok().flatten();
    let _ = e.set((Instant::now(), data.clone()));
    let mut c = CACHE.lock().ok()?;
    c.slots -= 1;
    if data.is_none() && c.entries.get(&key).is_some_and(|p| Arc::ptr_eq(p, &e)) {
        c.entries.remove(&key);
    }
    data
}
#[unsafe(no_mangle)]
pub extern "C" fn ArMacClearLines() {
    if let Ok(mut c) = CACHE.lock() {
        c.entries.clear();
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArMacLine(ip: u32, port: u16, flags: u8, out: *mut u8, size: i32) -> i32 {
    super::boundary(|| {
        let addr = Ipv4Addr::from(ip);
        if port == 0
            || out.is_null()
            || size <= 0
            || addr.is_unspecified()
            || addr.is_multicast()
            || addr.is_broadcast()
        {
            return None;
        }
        let data = cached(
            Key {
                server: SocketAddrV4::new(addr, port),
                domestic: flags & 1 != 0,
                tcp: flags & 2 != 0,
            },
            flags & 4 != 0,
        )?;
        if data.len() > size as usize {
            return None;
        }
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
        Some(data.len() as i32)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths() {
        for (route, label) in [
            ("202.97 59.43 59.43", "CN2 GIA"),
            ("202.97 59.43", "CN2 GT"),
            ("202.97", "163"),
            ("218.105 219.158", "联通 9929"),
            ("210.51", "联通 9929"),
            ("219.158", "联通 4837"),
            ("221.183 223.120", "移动 CMI"),
            ("221.183", "移动 CMNET"),
            ("192.0", "未识别"),
        ] {
            let hops = route
                .split_whitespace()
                .map(|s| {
                    (
                        format!("{s}.0.1").parse().unwrap(),
                        Duration::from_micros(200),
                    )
                })
                .collect::<Vec<_>>();
            let l = classify(&hops, Ipv4Addr::LOCALHOST, Duration::ZERO, false);
            assert_eq!(l.line, label);
            assert!(l.stations.last().unwrap().server);
            assert_eq!(
                classify(&hops, Ipv4Addr::LOCALHOST, Duration::ZERO, true).line,
                "国内中转"
            );
        }
    }
    #[test]
    fn replies() {
        let mut packet = [0u8; 36];
        packet[0] = 11;
        packet[8] = 0x45;
        packet[17] = 1;
        packet[28] = 8;
        packet[35] = 35;
        for n in 0..packet.len() {
            assert_eq!(reply(&packet[..n], 1), None);
        }
        assert_eq!(reply(&packet, 1), Some((3, false)));
        assert_eq!(reply(&packet, 2), None);
        packet[28] = 0;
        assert_eq!(reply(&packet[28..], 1), Some((3, true)));
    }
}
