// The destination name a TCP flow opened by address carries in its first
// bytes: the server_name of a TLS ClientHello (RFC 8446 4.1.2, RFC 6066 3) or
// the Host of an HTTP/1 request (RFC 9112 3.2, 7.2). Apps that resolve names
// themselves (HTTPDNS) reach the core with an address only; without the name
// no domain rule applies and the flow falls through to the IP rules and MATCH.
// Ported from the Go dispatcher (V2/dispatch/sniff.go). TLS is never
// terminated: every byte read here is replayed to the exit unchanged.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt};

// How long the first byte is waited for (a server-first protocol never sends
// one), then how long the rest of what the parse asks for, in all.
const FIRST_BYTE: Duration = Duration::from_secs(1);
const REST: Duration = Duration::from_secs(1);
const MAX_BUFFER: usize = 64 << 10;
const TLS_MAX_RECORD: usize = 1 << 14;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Proto {
    Tls,
    Http,
}

// 443 and 8443 are TLS, 80 and 8080 to 8880 HTTP, as in Go.
fn proto_for(port: u16) -> Option<Proto> {
    match port {
        443 | 8443 => Some(Proto::Tls),
        80 | 8080..=8880 => Some(Proto::Http),
        _ => None,
    }
}

pub(crate) fn port(port: u16) -> bool {
    proto_for(port).is_some()
}

// The local network and the tailnet keep their address, so the built-in local
// network rules still match them and a strict flow stays exempt there (Go:
// LocalNetworkRanges and the Tailscale ranges in core/engine/v2dispatch.go).
pub(crate) fn skips_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let [a, b, ..] = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || (a == 100 && b & 0xc0 == 64)
        }
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unicast_link_local() || v.is_multicast() || v.is_unique_local()
        }
    }
}

#[derive(PartialEq, Debug)]
enum Parse {
    // Not enough bytes yet: the total the parse wants.
    More(usize),
    Found(String),
    No,
}

fn be16(b: &[u8], at: usize) -> usize {
    (b[at] as usize) << 8 | b[at + 1] as usize
}

// A ClientHello may be split over several records; it is read across them.
fn tls(b: &[u8]) -> Parse {
    let mut hello = Vec::new();
    let mut wire = 0;
    loop {
        if b.len() - wire < 5 {
            return Parse::More(wire + 5);
        }
        let h = &b[wire..wire + 5];
        if h[0] != 0x16 || h[1] != 3 {
            return Parse::No;
        }
        let n = be16(h, 3);
        if n == 0 || n > TLS_MAX_RECORD {
            return Parse::No;
        }
        let (start, end) = (wire + 5, wire + 5 + n);
        let avail = b.len().min(end);
        if avail > start {
            hello.extend_from_slice(&b[start..avail]);
        }
        match client_hello_name(&hello) {
            Hello::Found(name) => return Parse::Found(name),
            Hello::No => return Parse::No,
            // If this record is complete too, the rest is in the next one.
            Hello::More(missing) if avail < end => {
                return Parse::More(avail + missing.min(end - avail))
            }
            Hello::More(_) => wire = end,
        }
    }
}

enum Hello {
    // How many more bytes of the handshake message are needed.
    More(usize),
    Found(String),
    No,
}

// A reader of a prefix must not trust a length it cannot check yet: waiting
// only makes sense up to the declared size, and a field that points past it
// means this is not a hello.
fn client_hello_name(m: &[u8]) -> Hello {
    if m.len() < 4 {
        return Hello::More(4 - m.len());
    }
    if m[0] != 1 {
        return Hello::No;
    }
    let size = 4 + ((m[1] as usize) << 16 | be16(m, 2));
    let m = &m[..m.len().min(size)];
    let have = |n: usize| n <= m.len();
    let more = |total: usize| {
        if total > size {
            Hello::No
        } else {
            Hello::More(total - m.len())
        }
    };
    let mut p = 4 + 2 + 32; // handshake header, legacy_version, random
    if !have(p + 1) {
        return more(p + 1);
    }
    p += 1 + m[p] as usize; // session_id
    if !have(p + 2) {
        return more(p + 2);
    }
    p += 2 + be16(m, p); // cipher_suites
    if !have(p + 1) {
        return more(p + 1);
    }
    p += 1 + m[p] as usize; // compression_methods
    if p >= size {
        return Hello::No; // past the message, or no extensions and so no name
    }
    if !have(p + 2) {
        return more(p + 2);
    }
    let ext_end = p + 2 + be16(m, p);
    p += 2;
    if ext_end > size {
        return Hello::No;
    }
    while p + 4 <= ext_end {
        if !have(p + 4) {
            return more(p + 4);
        }
        let (kind, n) = (be16(m, p), be16(m, p + 2));
        p += 4;
        if p + n > ext_end {
            return Hello::No;
        }
        if kind != 0 {
            p += n;
            continue;
        }
        // server_name: a list of (type, length, name); the first host_name
        // (type 0) is the name.
        if !have(p + n) {
            return more(p + n);
        }
        let list = &m[p..p + n];
        if list.len() < 2 || be16(list, 0) != list.len() - 2 {
            return Hello::No;
        }
        let mut list = &list[2..];
        while list.len() >= 3 {
            let (kind, len) = (list[0], be16(list, 1));
            if 3 + len > list.len() {
                return Hello::No;
            }
            if kind == 0 {
                if len == 0 {
                    return Hello::No;
                }
                return Hello::Found(String::from_utf8_lossy(&list[3..3 + len]).into_owned());
            }
            list = &list[3 + len..];
        }
        return Hello::No;
    }
    Hello::No
}

const METHODS: [&str; 9] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH", "TRACE",
];

fn cut<'a>(b: &'a [u8], sep: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let i = b.windows(sep.len()).position(|w| w == sep)?;
    Some((&b[..i], &b[i + sep.len()..]))
}

// The host of an absolute-form or authority-form target, else the Host header.
fn http(b: &[u8]) -> Parse {
    let Some(sp) = b.iter().position(|&c| c == b' ') else {
        // Still a prefix of a method?
        return if METHODS
            .iter()
            .any(|m| b.len() <= m.len() && m.as_bytes().starts_with(b))
        {
            Parse::More(b.len() + 1)
        } else {
            Parse::No
        };
    };
    if !METHODS.iter().any(|m| m.as_bytes() == &b[..sp]) {
        return Parse::No;
    }
    let Some((line, mut rest)) = cut(b, b"\r\n") else {
        return Parse::More(b.len() + 1);
    };
    let target = match cut(&line[sp + 1..], b" ") {
        Some((t, _)) if !t.is_empty() => t,
        _ => return Parse::No,
    };
    if target[0] != b'/' && target[0] != b'*' {
        let mut t = target;
        if let Some((_, after)) = cut(t, b"://") {
            t = after;
        }
        if let Some(i) = t.iter().position(|c| b"/?#".contains(c)) {
            t = &t[..i];
        }
        if let Some(i) = t.iter().rposition(|&c| c == b'@') {
            t = &t[i + 1..];
        }
        if let Some(host) = std::str::from_utf8(t).ok().and_then(clean_host) {
            return Parse::Found(host);
        }
    }
    loop {
        let Some((header, after)) = cut(rest, b"\r\n") else {
            return Parse::More(b.len() + 1);
        };
        rest = after;
        if header.is_empty() {
            return Parse::No; // the header section ended without a Host
        }
        let Some((name, value)) = cut(header, b":") else {
            continue;
        };
        if !name.eq_ignore_ascii_case(b"host") {
            continue;
        }
        return std::str::from_utf8(value)
            .ok()
            .and_then(|v| clean_host(v.trim()))
            .map_or(Parse::No, Parse::Found);
    }
}

// host[:port] to a domain name; an IPv6 literal or an address is not one.
fn clean_host(s: &str) -> Option<String> {
    if s.starts_with('[') {
        return None;
    }
    let s = s.rfind(':').map_or(s, |i| &s[..i]);
    valid_name(s)
}

// A lower-case domain name a rule could judge: letters, digits, hyphen,
// underscore and dots, labels of 1 to 63 bytes, 253 in all, no trailing dot,
// not an IP address.
fn valid_name(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > 253 || s.ends_with('.') || s.parse::<IpAddr>().is_ok() {
        return None;
    }
    let ok = s.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    });
    ok.then(|| s.to_ascii_lowercase())
}

// Destinations whose first bytes were not a protocol the sniffer knows (a
// server that speaks first on port 443, say): after a few failures such a
// destination is not waited for any more, for a while.
pub(crate) struct Skips(Mutex<HashMap<SocketAddr, (u8, Instant)>>);

const SKIP_AFTER: u8 = 5;
const SKIP_FOR: Duration = Duration::from_secs(600);
const SKIP_ENTRIES: usize = 128;

impl Skips {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    fn skipped(&self, dst: SocketAddr, now: Instant) -> bool {
        let mut m = self.0.lock().unwrap();
        match m.get(&dst) {
            Some(&(_, last)) if now.duration_since(last) > SKIP_FOR => {
                m.remove(&dst);
                false
            }
            Some(&(n, _)) => n > SKIP_AFTER,
            None => false,
        }
    }

    fn failed(&self, dst: SocketAddr, now: Instant) {
        let mut m = self.0.lock().unwrap();
        if !m.contains_key(&dst) && m.len() >= SKIP_ENTRIES {
            if let Some(oldest) = m.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k) {
                m.remove(&oldest);
            }
        }
        let e = m.entry(dst).or_insert((0, now));
        if now.duration_since(e.1) > SKIP_FOR {
            e.0 = 0;
        }
        if e.0 <= SKIP_AFTER {
            e.0 += 1;
        }
        e.1 = now;
    }

    fn succeeded(&self, dst: SocketAddr) {
        self.0.lock().unwrap().remove(&dst);
    }
}

// Read until data holds at least n bytes, taking whatever has arrived (up
// to the buffer limit) so a long header is not read a byte at a time; every
// byte read is replayed anyway. Reads are cancel-safe: bytes that arrived
// stay in data when a timeout drops this future.
async fn fill(io: &mut (impl AsyncRead + Unpin), data: &mut Vec<u8>, n: usize) -> bool {
    while data.len() < n {
        let room = MAX_BUFFER.saturating_sub(data.len()).min(4096);
        if room == 0 {
            return false;
        }
        // Read straight into the replay buffer. No scratch array in the
        // suspended future and no unfilled bytes if the deadline wins.
        data.reserve(room);
        match (&mut *io).take(room as u64).read_buf(data).await {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
    }
    true
}

// Read ahead until the name is known, the protocol is ruled out or the time
// is up. Whatever was read is returned for the exit to send first, once,
// whether or not a name was found.
pub(crate) async fn read(
    io: &mut (impl AsyncRead + Unpin),
    dst: SocketAddr,
    skips: &Skips,
) -> Option<(Option<String>, Vec<u8>)> {
    let mut data = Vec::new();
    let Some(proto) = proto_for(dst.port()) else {
        return Some((None, data));
    };
    if skips.skipped(dst, Instant::now()) {
        return Some((None, data));
    }
    match tokio::time::timeout(FIRST_BYTE, fill(io, &mut data, 1)).await {
        // A cancelled connection says nothing about the next TLS handshake.
        Ok(false) => return None,
        Ok(true) => {}
        Err(_) => {
            skips.failed(dst, Instant::now());
            return Some((None, Vec::new()));
        }
    }
    let deadline = tokio::time::Instant::now() + REST;
    loop {
        let parse = match proto {
            Proto::Tls => tls(&data),
            Proto::Http => http(&data),
        };
        let need = match parse {
            Parse::Found(host) => {
                let name = valid_name(&host);
                match name {
                    Some(_) => skips.succeeded(dst),
                    None => skips.failed(dst, Instant::now()),
                }
                return Some((name, data));
            }
            Parse::No => {
                skips.failed(dst, Instant::now());
                return Some((None, data));
            }
            Parse::More(need) => need.max(data.len() + 1),
        };
        if need > MAX_BUFFER
            || !matches!(
                tokio::time::timeout_at(deadline, fill(io, &mut data, need)).await,
                Ok(true)
            )
        {
            skips.failed(dst, Instant::now());
            return Some((None, data));
        }
    }
}

// A ClientHello as rustls writes it, so the parser is checked against a
// real client rather than a hand-made one.
#[cfg(test)]
pub(crate) fn client_hello(name: &str) -> Vec<u8> {
    use std::sync::Arc;
    use tokio_rustls::rustls::{
        pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore,
    };
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let config = ClientConfig::builder()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let mut conn = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(name.to_owned()).unwrap(),
    )
    .unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_name_from_a_real_hello_and_every_prefix_asks_for_more() {
        let hello = client_hello("p3-pc.douyinpic.com");
        assert_eq!(tls(&hello), Parse::Found("p3-pc.douyinpic.com".into()));
        // The name may be found before the hello ends; the rest stays in the
        // stream for the exit.
        for cut in 0..hello.len() {
            match tls(&hello[..cut]) {
                Parse::More(need) => assert!(need > cut && need <= hello.len(), "{cut}: {need}"),
                Parse::Found(name) => assert_eq!(name, "p3-pc.douyinpic.com"),
                Parse::No => panic!("prefix {cut}"),
            }
        }
    }

    #[test]
    fn tls_hello_split_over_records() {
        let hello = client_hello("sf3-cdn-tos.douyinstatic.com");
        let body = &hello[5..];
        let mut split = Vec::new();
        for part in [&body[..40], &body[40..]] {
            split.extend_from_slice(&[0x16, 3, 1]);
            split.extend_from_slice(&(part.len() as u16).to_be_bytes());
            split.extend_from_slice(part);
        }
        assert_eq!(
            tls(&split),
            Parse::Found("sf3-cdn-tos.douyinstatic.com".into())
        );
        assert!(matches!(tls(&split[..60]), Parse::More(_)));
    }

    #[test]
    fn not_tls_or_no_name() {
        assert_eq!(tls(b"GET / HTTP/1.1\r\n"), Parse::No);
        assert_eq!(tls(&[0x16, 3, 1, 0, 0]), Parse::No);
        let mut hello = client_hello("example.com");
        hello[5] = 2; // a ServerHello
        assert_eq!(tls(&hello), Parse::No);
        // A session_id that points past the declared message is not a hello.
        let mut hello = client_hello("example.com");
        let size = 4 + be16(&hello, 7);
        hello[5 + 38] = 0xff;
        hello.truncate(5 + size);
        assert_eq!(tls(&hello), Parse::No);
    }

    #[test]
    fn http_host_and_targets() {
        let get = b"GET /a HTTP/1.1\r\nUser-Agent: x\r\nHost: P26.Douyinpic.com:80\r\n\r\n";
        assert_eq!(http(get), Parse::Found("p26.douyinpic.com".into()));
        assert_eq!(
            http(b"GET http://u@a.example.com:8080/x HTTP/1.1\r\n\r\n"),
            Parse::Found("a.example.com".into())
        );
        assert_eq!(http(b"GE"), Parse::More(3));
        assert_eq!(http(b"GET /a HTTP/1.1\r\nHost: a.b"), Parse::More(27));
        assert_eq!(http(b"GET /a HTTP/1.1\r\n\r\n"), Parse::No);
        assert_eq!(http(b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n"), Parse::No);
        assert_eq!(http(b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"), Parse::No);
        assert_eq!(http(b"SSH-2.0-x\r\n"), Parse::No);
    }

    #[test]
    fn names() {
        assert_eq!(
            valid_name("A-b_c.Example.com").as_deref(),
            Some("a-b_c.example.com")
        );
        for bad in ["", "a..b", "a.", ".a", "1.2.3.4", "::1", "a b", "ä.com"] {
            assert_eq!(valid_name(bad), None, "{bad}");
        }
        assert_eq!(valid_name(&"a".repeat(64)), None);
    }

    #[test]
    fn local_network_and_tailnet_keep_their_address() {
        for ip in [
            "192.168.1.2",
            "10.0.0.1",
            "100.100.1.1",
            "169.254.1.1",
            "fd7a:115c:a1e0::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(skips_address(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "122.14.230.10", "2408:8000::1"] {
            assert!(!skips_address(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn read_returns_every_byte_read_and_learns_server_first_destinations() {
        let skips = Skips::new();
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let hello = client_hello("p9.douyinpic.com");
        let (mut app, mut core) = tokio::io::duplex(1 << 16);
        tokio::io::AsyncWriteExt::write_all(&mut app, &hello)
            .await
            .unwrap();
        let (name, data) = read(&mut core, dst, &skips).await.unwrap();
        assert_eq!(name.as_deref(), Some("p9.douyinpic.com"));
        let mut rest = vec![0; hello.len() - data.len()];
        tokio::io::AsyncReadExt::read_exact(&mut core, &mut rest)
            .await
            .unwrap();
        assert_eq!([data, rest].concat(), hello);

        // Not TLS: no name, the bytes read are still handed back.
        tokio::io::AsyncWriteExt::write_all(&mut app, b"\x00hello")
            .await
            .unwrap();
        drop(app);
        let (name, data) = read(&mut core, dst, &skips).await.unwrap();
        assert_eq!((name, &data[..]), (None, &b"\x00hello"[..]));

        // Empty cancelled attempts do not suppress a later ClientHello.
        for _ in 0..=SKIP_AFTER {
            assert!(read(&mut core, dst, &skips).await.is_none());
        }
        assert!(!skips.skipped(dst, Instant::now()));
        let mut input = hello.as_slice();
        assert!(read(&mut input, dst, &skips).await.unwrap().0.is_some());
        // Keep partial input on half-close and suppress repeated non-TLS attempts.
        for _ in 0..=SKIP_AFTER {
            let mut partial = &b"abc"[..];
            assert_eq!(
                read(&mut partial, dst, &skips).await,
                Some((None, b"abc".to_vec()))
            );
        }
        assert!(skips.skipped(dst, Instant::now()));
        assert!(!skips.skipped("1.2.3.4:80".parse().unwrap(), Instant::now()));
        assert!(!skips.skipped(dst, Instant::now() + SKIP_FOR + Duration::from_secs(1)));
    }
}
