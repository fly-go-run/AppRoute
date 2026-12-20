// SOCKS5 and HTTP handshakes. No local resolution of target names on a proxy route.
use crate::{
    platform::SocketPrep,
    policy::{Exit, Node, Protocol},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{stream, StreamExt};
use std::future::Future;
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

pub fn validate(host: &str, port: u16) -> io::Result<()> {
    if port == 0 || host.is_empty() || host.len() > 253 {
        return Err(invalid());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || host
            .strip_suffix('.')
            .unwrap_or(host)
            .split('.')
            .any(|s| s.is_empty() || s.len() > 63)
    {
        return Err(invalid());
    }
    Ok(())
}

pub struct Request {
    pub host: String,
    pub port: u16,
    pub socks: bool,
    pub udp: bool,
    pub early: Vec<u8>,
    #[cfg(feature = "modules")]
    pub http: bool,
    #[cfg(feature = "modules")]
    pub debug: bool,
}

pub(crate) async fn address(s: &mut (impl AsyncRead + Unpin), kind: u8) -> io::Result<String> {
    Ok(match kind {
        1 => {
            let mut ip = [0; 4];
            s.read_exact(&mut ip).await?;
            IpAddr::from(ip).to_string()
        }
        4 => {
            let mut ip = [0; 16];
            s.read_exact(&mut ip).await?;
            IpAddr::from(ip).to_string()
        }
        3 => {
            let mut name = vec![0; s.read_u8().await? as usize];
            s.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| invalid())?
        }
        _ => return Err(invalid()),
    })
}

async fn headers(s: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut b = Vec::with_capacity(1024);
    loop {
        let start = b.len().saturating_sub(3);
        let mut chunk = [0; 1024];
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        b.extend_from_slice(&chunk[..n]);
        if b[start..].windows(4).any(|x| x == b"\r\n\r\n") {
            return Ok(b);
        }
        if b.len() >= 16384 {
            return Err(invalid());
        }
    }
}

pub async fn request(s: &mut TcpStream) -> io::Result<Request> {
    let mut reader = BufReader::with_capacity(512, s);
    let socks = reader
        .fill_buf()
        .await?
        .first()
        .copied()
        .ok_or_else(invalid)?
        == 5;
    #[cfg(feature = "modules")]
    let mut debug = false;
    let (host, port, early) = if socks {
        let mut greeting = [0; 2];
        reader.read_exact(&mut greeting).await?;
        let mut buf = [0; 255];
        let methods = &mut buf[..greeting[1] as usize];
        reader.read_exact(methods).await?;
        if !methods.contains(&0) {
            reader.get_mut().write_all(&[5, 255]).await?;
            return Err(invalid());
        }
        reader.get_mut().write_all(&[5, 0]).await?;
        let mut hdr = [0; 4];
        reader.read_exact(&mut hdr).await?;
        if hdr[0] != 5 || hdr[2] != 0 || !matches!(hdr[1], 1 | 3) {
            reply(reader.get_mut(), true, 7).await?;
            return Err(invalid());
        }
        let host = address(&mut reader, hdr[3]).await?;
        let port = reader.read_u16().await?;
        if hdr[1] == 3 {
            return Ok(Request {
                host,
                port,
                socks,
                udp: true,
                #[cfg(feature = "modules")]
                http: false,
                #[cfg(feature = "modules")]
                debug: false,
                early: Vec::new(),
            });
        }
        (host, port, reader.buffer().to_vec())
    } else {
        let buf = headers(&mut reader).await?;
        let mut fields = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut fields);
        let httparse::Status::Complete(n) = req.parse(&buf).map_err(|_| invalid())? else {
            return Err(invalid());
        };
        #[cfg(feature = "modules")]
        if req.method != Some("CONNECT") {
            let mut early = buf;
            early.extend_from_slice(reader.buffer());
            return Ok(Request {
                host: String::new(),
                port: 0,
                socks: false,
                udp: false,
                early,
                http: true,
                debug: false,
            });
        } else {
            debug = req
                .headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("X-AppRoute-Debug") && h.value == b"1");
        }
        #[cfg(not(feature = "modules"))]
        if req.method != Some("CONNECT") {
            reader.get_mut().write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\n\r\n",
            )
            .await?;
            return Err(invalid());
        }
        let authority = req.path.ok_or_else(invalid)?;
        let (host, port) = if let Ok(addr) = authority.parse::<SocketAddr>() {
            if addr.to_string().contains('%') {
                return Err(invalid());
            }
            (addr.ip().to_string(), addr.port())
        } else {
            let (name, port) = authority.split_once(':').ok_or_else(invalid)?;
            (name.to_owned(), port.parse().map_err(|_| invalid())?)
        };
        let mut early = buf[n..].to_vec();
        early.extend_from_slice(reader.buffer());
        (host, port, early)
    };
    if validate(&host, port).is_err() {
        reply(reader.get_mut(), socks, 8).await?;
        return Err(invalid());
    }
    Ok(Request {
        host,
        port,
        socks,
        udp: false,
        early,
        #[cfg(feature = "modules")]
        http: false,
        #[cfg(feature = "modules")]
        debug,
    })
}

pub async fn reply(s: &mut TcpStream, socks: bool, code: u8) -> io::Result<()> {
    if socks {
        s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
    } else {
        s.write_all(match code {
            0 => b"HTTP/1.1 200 Connection Established\r\n\r\n",
            2 => b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
            _ => b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
        })
        .await
    }
}

pub fn encode(host: &str, port: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(20);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            msg.push(1);
            msg.extend(ip.octets())
        }
        Ok(IpAddr::V6(ip)) => {
            msg.push(4);
            msg.extend(ip.octets())
        }
        Err(_) => {
            msg.extend([3, host.len() as u8]);
            msg.extend(host.as_bytes())
        }
    }
    msg.extend(port.to_be_bytes());
    msg
}

pub async fn socks(
    s: &mut (impl AsyncRead + AsyncWrite + Unpin),
    node: &Node,
    command: u8,
    host: &str,
    port: u16,
) -> io::Result<(String, u16)> {
    let auth = if node.username.is_empty() { 0 } else { 2 };
    s.write_all(&[5, 1, auth]).await?;
    s.flush().await?;
    let mut selected = [0; 2];
    s.read_exact(&mut selected).await?;
    if selected != [5, auth] {
        return Err(invalid());
    }
    if auth == 2 {
        let mut msg = vec![1, node.username.len() as u8];
        msg.extend(node.username.as_bytes());
        msg.push(node.password.len() as u8);
        msg.extend(node.password.as_bytes());
        s.write_all(&msg).await?;
        s.flush().await?;
        s.read_exact(&mut selected).await?;
        if selected != [1, 0] {
            return Err(invalid());
        }
    }
    let mut msg = vec![5, command, 0];
    msg.extend(encode(host, port));
    s.write_all(&msg).await?;
    s.flush().await?;
    let mut hdr = [0; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[..3] != [5, 0, 0] {
        return Err(invalid());
    }
    Ok((address(s, hdr[3]).await?, s.read_u16().await?))
}

async fn http_connect(
    s: &mut (impl AsyncRead + AsyncWrite + Unpin),
    node: &Node,
    host: &str,
    port: u16,
) -> io::Result<Vec<u8>> {
    let dest = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n");
    if !node.username.is_empty() {
        let auth = STANDARD.encode(format!("{}:{}", node.username, node.password));
        req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let buf = headers(s).await?;
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut fields);
    let httparse::Status::Complete(n) = resp.parse(&buf).map_err(|_| invalid())? else {
        return Err(invalid());
    };
    if !matches!(resp.code, Some(200..=299)) {
        return Err(ErrorKind::ConnectionRefused.into());
    }
    Ok(buf[n..].to_vec())
}

pub enum Link {
    Secure(crate::secure::Stream, bool),
    Plain {
        socket: TcpStream,
        early: Vec<u8>,
        ss: Option<(std::sync::Arc<crate::ss::Keys>, Vec<u8>)>,
    },
}

// Alternate address families in resolver order. Keep the same bounds as
// netSockets.dial, including for names with unusually large answer sets.
fn schedule(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut families = [Vec::new(), Vec::new()];
    for &address in addresses {
        let family = &mut families[usize::from(address.is_ipv6())];
        if family.len() < 16 && !family.contains(&address) {
            family.push(address);
        }
    }
    let first = usize::from(addresses.first().is_some_and(SocketAddr::is_ipv6));
    (0..16)
        .flat_map(|i| [families[first].get(i), families[1 - first].get(i)])
        .flatten()
        .take(16)
        .copied()
        .collect()
}

pub(crate) async fn system_lookup(
    prep: &SocketPrep,
    host: &str,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    prep.allow_system_lookup()?;
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

async fn connect_one(prep: &SocketPrep, address: SocketAddr) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    prep.prepare(&socket, address)?;
    let socket = socket.connect(address).await?;
    let options = socket2::TcpKeepalive::new()
        .with_time(prep.keepalive())
        .with_interval(Duration::from_secs(2))
        .with_retries(3);
    // Some interfaces reject socket tuning. Keep a connected socket usable.
    let _ = socket2::SockRef::from(&socket).set_tcp_keepalive(&options);
    Ok(socket)
}

pub(crate) async fn connect_tcp(
    prep: &SocketPrep,
    addresses: &[SocketAddr],
) -> io::Result<TcpStream> {
    if let [only] = addresses {
        return connect_one(prep, *only).await;
    }
    let mut pending = stream::iter(schedule(addresses))
        .map(|a| connect_one(prep, a))
        .buffer_unordered(6);
    let mut failure = None;
    while let Some(result) = pending.next().await {
        match result {
            Ok(socket) => return Ok(socket),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    Err(failure.unwrap_or_else(|| ErrorKind::NotFound.into()))
}

fn dial_failure(error: &io::Error) -> &'static str {
    match error.kind() {
        ErrorKind::ConnectionRefused => "refused",
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::NetworkDown => {
            "offline"
        }
        ErrorKind::TimedOut => "timeout",
        ErrorKind::NotFound => "dns",
        ErrorKind::ConnectionReset
        | ErrorKind::UnexpectedEof
        | ErrorKind::BrokenPipe
        | ErrorKind::PermissionDenied
        | ErrorKind::InvalidData => "auth",
        _ => "unknown",
    }
}

fn dns_failure(error: io::Error) -> io::Error {
    if matches!(
        error.kind(),
        ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::TimedOut
    ) {
        error
    } else {
        ErrorKind::NotFound.into()
    }
}

const DIRECT_BUDGET: Duration = Duration::from_secs(75);
const PROXY_BUDGET: Duration = Duration::from_secs(10);

pub async fn dial(
    plan: crate::engine::Plan,
    port: u16,
) -> io::Result<(Link, bool, crate::control::Trace)> {
    let live = plan.trace.live.clone();
    tokio::select! {
        biased;
        _ = live.cancelled() => Err(ErrorKind::Interrupted.into()),
        result = Box::pin(dial_live(plan, port)) => result,
    }
}

async fn dial_live(
    plan: crate::engine::Plan,
    port: u16,
) -> io::Result<(Link, bool, crate::control::Trace)> {
    let plan = tokio::time::timeout(PROXY_BUDGET, Box::pin(plan.resolve(port))).await??;
    let budget = if matches!(plan.exit, Exit::Direct) {
        DIRECT_BUDGET
    } else {
        PROXY_BUDGET
    };
    let (link, local, winner) = tokio::time::timeout(budget, dial_candidates(&plan, port))
        .await
        .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()))
        .inspect_err(|err| {
            if !matches!(plan.exit, Exit::Reject | Exit::StrictDenied) {
                plan.trace.fail(dial_failure(err));
                if matches!(plan.exit, Exit::Proxy(_)) {
                    if let Some(group) = &plan.automatic {
                        group.dial_failed();
                    }
                }
            }
        })?;
    if let Some(ip) = local {
        let _ = plan.trace.live.local.set(ip);
    }
    if let Some(node) = winner {
        plan.trace.decide(&Exit::Proxy(node), None, &plan.rule);
    }
    plan.trace.ready();
    Ok((link, matches!(plan.exit, Exit::Direct), plan.trace))
}

// Only automatic groups may try a second proxy. No application bytes are
// supplied to any candidate. Dropping the other futures closes their sockets.
async fn dial_candidates(
    plan: &crate::engine::Plan,
    port: u16,
) -> io::Result<(Link, Option<IpAddr>, Option<Arc<Node>>)> {
    // Protocol handshakes have large futures. Keep them out of the stack
    // frame of every caller, especially when three attempts overlap.
    let mut primary = Box::pin(dial_resolved(plan, port, plan.exit.clone()));
    let (Some(group), Exit::Proxy(first), None) = (&plan.automatic, &plan.exit, &plan.entry) else {
        return primary.await.map(|(link, ip)| (link, ip, None));
    };
    let wait = group.allowance(&first.name);
    let mut pending = Vec::with_capacity(3);
    let mut failure = match tokio::time::timeout(wait, &mut primary).await {
        Ok(Ok((link, ip))) => return Ok((link, ip, None)),
        Ok(Err(error)) => {
            group.dial_failed();
            Some(error)
        }
        Err(_) => {
            pending.push((None, primary));
            None
        }
    };
    let mut candidates = group.alternatives(first).into_iter().peekable();
    loop {
        let mut delay = wait;
        if let Some((node, allowance)) = candidates.next() {
            delay = allowance;
            if pending.len() == 3 {
                // Only a timer reaches capacity. Retire the oldest overdue
                // handshake so that three silent nodes cannot stall the race.
                drop(pending.remove(0));
                group.dial_failed();
            }
            let attempt = Box::pin(dial_resolved(plan, port, Exit::Proxy(node.clone())));
            pending.push((Some(node), attempt));
        }
        if pending.is_empty() {
            return Err(failure.unwrap_or_else(|| ErrorKind::TimedOut.into()));
        }

        // Poll in launch order. No task outlives the request and only the
        // winner can see application data, even when two finish together.
        let completed = std::future::poll_fn(|cx| {
            for (i, (_, attempt)) in pending.iter_mut().enumerate() {
                if let std::task::Poll::Ready(result) = attempt.as_mut().poll(cx) {
                    return std::task::Poll::Ready((i, result));
                }
            }
            std::task::Poll::Pending
        });
        let (index, result) = tokio::select! {
            biased;
            result = completed => result,
            _ = tokio::time::sleep(delay), if candidates.peek().is_some() => continue,
        };
        let (node, _) = pending.remove(index);
        match result {
            Ok((link, ip)) => {
                if node.is_some() && failure.is_none() {
                    group.dial_failed();
                }
                return Ok((link, ip, node));
            }
            Err(error) => {
                group.dial_failed();
                failure = Some(error);
            }
        }
    }
}

async fn dial_resolved(
    plan: &crate::engine::Plan,
    port: u16,
    exit: Exit,
) -> io::Result<(Link, Option<IpAddr>)> {
    let host = plan.host.as_str();
    if let Exit::Proxy(n) = &exit {
        if let Some(entry) = &plan.entry {
            let stream = Box::pin(through(entry, n, &plan.dns)).await?;
            return Ok((landing(stream, n, host, port).await?, None));
        }
        let servers = Box::pin(plan.dns.real(&n.server, n.port))
            .await
            .map_err(dns_failure)?;
        if let Some(client) = &n.quic {
            return Ok((
                Box::pin(client.stream(plan.dns.sockets(), &servers, host, port, true)).await?,
                None,
            ));
        }
        return proxy_tcp(plan.dns.sockets(), &servers, n, host, port).await;
    }
    match &exit {
        Exit::Lookup | Exit::Group(_) | Exit::Dns | Exit::Reject | Exit::StrictDenied => {
            Err(ErrorKind::PermissionDenied.into())
        }
        #[cfg(unix)]
        Exit::Tailnet(bridge) => Ok((
            Link::Secure(Box::new(bridge.open(host, port, false).await?), false),
            None,
        )),
        Exit::Direct => dial_direct(plan, port).await,
        Exit::Proxy(_) => unreachable!(),
    }
}

async fn dial_direct(plan: &crate::engine::Plan, port: u16) -> io::Result<(Link, Option<IpAddr>)> {
    let host = plan.host.as_str();
    let prep = plan.dns.sockets();
    let s = if !plan.direct_addresses.is_empty() {
        connect_tcp(prep, &plan.direct_addresses).await?
    } else if let Some(app) = plan.app_addr.filter(|_| plan.pinned) {
        connect_one(prep, SocketAddr::new(app, port)).await?
    } else if !plan.strict && plan.dns.prefer_domestic(host) {
        // SN1 keeps the app's Apple address as DNS6's system fallback.
        let (primary, fallback) = Box::pin(plan.dns.apple_addresses(host, port, plan.app_addr))
            .await
            .map_err(dns_failure)?;
        Box::pin(apple_connect(prep, &primary, &fallback)).await?
    } else if let Some(app) = plan.app_addr {
        let app = SocketAddr::new(app, port);
        if plan.dns.intranet(host) {
            // An intranet or split-zone name: the app's address, final.
            connect_one(prep, app).await?
        } else {
            // Keep the DNS state machine out of every branch in app_first.
            // Inlining it here has overflowed the extension worker stack.
            app_first(prep, app, Box::pin(plan.dns.direct(host, port))).await?
        }
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        connect_one(prep, SocketAddr::new(ip, port)).await?
    } else {
        let real = Box::pin(plan.dns.direct(host, port))
            .await
            .map_err(dns_failure)?;
        connect_tcp(prep, &real).await?
    };
    let local = s.local_addr().ok().map(|a| a.ip().to_canonical());
    s.set_nodelay(true)?;
    Ok((
        Link::Plain {
            socket: s,
            early: Vec::new(),
            ss: None,
        },
        local,
    ))
}

// A1: a reachable but slow system CDN must not win a simultaneous race.
// A hard failure starts fallback immediately. On a stall the first socket
// can still win, and neither path receives application bytes until then.
async fn apple_connect(
    prep: &SocketPrep,
    primary: &[SocketAddr],
    fallback: &[SocketAddr],
) -> io::Result<TcpStream> {
    let mut first = Box::pin(connect_tcp(prep, primary));
    if fallback.is_empty() {
        return first.await;
    }
    match tokio::time::timeout(APP_HEAD_START, &mut first).await {
        Ok(Ok(socket)) => Ok(socket),
        Ok(Err(_)) => connect_tcp(prep, fallback).await,
        Err(_) => {
            let mut second = Box::pin(connect_tcp(prep, fallback));
            tokio::select! {
                result = &mut first => match result { Ok(s) => Ok(s), Err(_) => second.await },
                result = &mut second => match result { Ok(s) => Ok(s), Err(_) => first.await },
            }
        }
    }
}

// SN1 (docs/specs/SN1-sniffed-flow-direct-dials-app-address.md): a sniffed
// flow the rules send DIRECT goes to the address the app chose, which its own
// resolver picked for this network. The name is looked up only when that
// address fails, or after a head start without a connection; the first
// attempt keeps running and can still win.
const APP_HEAD_START: std::time::Duration = std::time::Duration::from_secs(2);

async fn app_first(
    prep: &SocketPrep,
    app: SocketAddr,
    lookup: impl std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
) -> io::Result<TcpStream> {
    let first = connect_one(prep, app);
    tokio::pin!(first);
    let first_err = match tokio::time::timeout(APP_HEAD_START, &mut first).await {
        Ok(Ok(s)) => return Ok(s),
        Ok(Err(e)) => Some(e),
        Err(_) => None,
    };
    // The lookup's addresses race each other; the first to connect wins.
    let second = async {
        let others: Vec<_> = lookup.await?.into_iter().filter(|a| *a != app).collect();
        connect_tcp(prep, &others).await
    };
    tokio::pin!(second);
    let Some(first_err) = first_err else {
        return tokio::select! {
            r = &mut first => match r {
                Ok(s) => Ok(s),
                Err(e) => second.await.map_err(|_| e),
            },
            r = &mut second => match r {
                Ok(s) => Ok(s),
                Err(_) => first.await,
            },
        };
    };
    second.await.map_err(|_| first_err)
}

/// Probe and encrypted DNS bootstrap connections may run on a short-lived
/// runtime. Do not lend them a session from a long-lived packet worker.
/// `prep` is the instance's (`Resolver::sockets`); without a core,
/// `SocketPrep::unbound`.
pub(crate) async fn bootstrap(
    node: &std::sync::Arc<Node>,
    host: &str,
    port: u16,
    dns: Option<&crate::dns::Resolver>,
    prep: &SocketPrep,
) -> io::Result<Link> {
    if let Some(entry) = node.entry_node()? {
        return landing(
            through_inner(&entry, node, dns, false, prep).await?,
            node,
            host,
            port,
        )
        .await;
    }
    let servers = match dns {
        Some(d) => Box::pin(d.real(&node.server, node.port)).await?,
        None => system_lookup(prep, &node.server, node.port).await?,
    };
    if let Some(client) = &node.quic {
        return Box::pin(client.stream(prep, &servers, host, port, false)).await;
    }
    Ok(proxy_tcp(prep, &servers, node, host, port).await?.0)
}

async fn proxy_tcp(
    prep: &SocketPrep,
    servers: &[SocketAddr],
    node: &Arc<Node>,
    host: &str,
    port: u16,
) -> io::Result<(Link, Option<IpAddr>)> {
    let attempt = || async {
        let socket = connect_tcp(prep, servers).await?;
        let local = socket.local_addr().ok().map(|a| a.ip().to_canonical());
        let link = Box::pin(handshake(socket, Exit::Proxy(node.clone()), host, port)).await?;
        Ok((link, local))
    };
    match attempt().await {
        // A REALITY server can require the other key share form. The
        // authenticator signals this explicitly before app bytes are sent.
        Err(err) if node.reality.is_some() && crate::reality::retry(&err) => attempt().await,
        result => result,
    }
}

async fn handshake(mut s: TcpStream, exit: Exit, host: &str, port: u16) -> io::Result<Link> {
    s.set_nodelay(true)?;
    let mut early = Vec::new();
    let mut ss = None;
    if let Exit::Proxy(n) = exit {
        if n.proxy_tls.is_some() {
            return landing(Box::new(s), &n, host, port).await;
        }
        match n.kind {
            Protocol::Tuic | Protocol::Hysteria2 => return Err(invalid()),
            Protocol::Trojan | Protocol::Vless | Protocol::Vmess | Protocol::Anytls => {
                let stream = n
                    .secure
                    .as_ref()
                    .ok_or_else(invalid)?
                    .connect(Box::new(s), host, port, false)
                    .await?;
                return Ok(Link::Secure(
                    stream,
                    matches!(n.kind, Protocol::Vless) && n.flow.is_empty(),
                ));
            }
            Protocol::Socks5 => {
                socks(&mut s, &n, 1, host, port).await?;
            }
            Protocol::Ss => {
                if let Some(keys) = &n.modern {
                    return Ok(Link::Secure(
                        keys.stream(Box::new(s), host, port).await?,
                        false,
                    ));
                }
                let keys = n.keys.as_ref().ok_or_else(invalid)?;
                ss = Some((keys.clone(), encode(host, port)));
            }
            Protocol::Http => early = http_connect(&mut s, &n, host, port).await?,
        }
    }
    Ok(Link::Plain {
        socket: s,
        early,
        ss,
    })
}

// Only the entry server is resolved locally. Hand the landing name to it
// unmodified, including during probes and encrypted DNS bootstrap.
pub async fn through(
    entry: &std::sync::Arc<Node>,
    node: &Node,
    dns: &crate::dns::Resolver,
) -> io::Result<crate::secure::Stream> {
    through_inner(entry, node, Some(dns), true, dns.sockets()).await
}
async fn through_inner(
    entry: &std::sync::Arc<Node>,
    node: &Node,
    dns: Option<&crate::dns::Resolver>,
    share: bool,
    prep: &SocketPrep,
) -> io::Result<crate::secure::Stream> {
    let servers = match dns {
        Some(d) => Box::pin(d.real(&entry.server, entry.port)).await?,
        None => system_lookup(prep, &entry.server, entry.port).await?,
    };
    let link = if let Some(q) = &entry.quic {
        Box::pin(q.stream(prep, &servers, &node.server, node.port, share)).await?
    } else {
        proxy_tcp(prep, &servers, entry, &node.server, node.port)
            .await?
            .0
    };
    Ok(crate::transport::adapt(move |local| {
        crate::relay::relay(tokio::io::split(local), link, Vec::new())
    }))
}

async fn landing(
    mut stream: crate::secure::Stream,
    node: &Node,
    host: &str,
    port: u16,
) -> io::Result<Link> {
    if let Some(tls) = &node.proxy_tls {
        stream = tls.connect(stream).await?;
    }
    match node.kind {
        Protocol::Socks5 => {
            socks(&mut stream, node, 1, host, port).await?;
        }
        Protocol::Http => {
            let early = http_connect(&mut stream, node, host, port).await?;
            if !early.is_empty() {
                stream = crate::transport::adapt(move |mut local| async move {
                    local.write_all(&early).await?;
                    tokio::io::copy_bidirectional(&mut local, &mut stream).await?;
                    Ok(())
                });
            }
        }
        Protocol::Ss => {
            if let Some(keys) = &node.modern {
                return Ok(Link::Secure(keys.stream(stream, host, port).await?, false));
            }
            let keys = node.keys.clone().ok_or_else(invalid)?;
            let addr = encode(host, port);
            stream = crate::transport::adapt(move |local| async move {
                let (rx, tx) = tokio::io::split(local);
                let (r, w) = tokio::io::split(stream);
                let active = std::sync::atomic::AtomicBool::new(false);
                tokio::try_join!(
                    crate::ss::send(rx, w, &keys, addr, Vec::new(), &active),
                    crate::ss::receive(r, tx, &keys, &active)
                )?;
                Ok(())
            });
        }
        Protocol::Hysteria2 | Protocol::Tuic => return Err(invalid()),
        _ => {
            stream = node
                .secure
                .as_ref()
                .ok_or_else(invalid)?
                .connect(stream, host, port, false)
                .await?
        }
    }
    Ok(Link::Secure(
        stream,
        matches!(node.kind, Protocol::Vless) && node.flow.is_empty(),
    ))
}

#[cfg(test)]
mod app_first_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    // No sockets or runtime needed. Inspect the concrete futures before
    // boxing, since constructing a large Box::pin argument can itself
    // overflow the stack of a Network Extension worker.
    #[test]
    fn dial_futures_fit_on_extension_workers() {
        macro_rules! check {
            ($f:ident, $($a:ident),+) => {{
                fn bytes<$($a,)+ F: std::future::Future>(_: impl FnOnce($($a),+) -> F) -> usize {
                    std::mem::size_of::<F>()
                }
                let size = bytes($f);
                assert!(size <= 4096, "{} future uses {size} bytes", stringify!($f));
            }};
        }
        check!(dial, A, B);
        check!(dial_live, A, B);
        check!(dial_candidates, A, B);
        check!(dial_resolved, A, B, C);
        check!(dial_direct, A, B);
        check!(connect_tcp, A, B);
        check!(bootstrap, A, B, C, D, E);
        check!(through_inner, A, B, C, D, E);
        check!(proxy_tcp, A, B, C, D, E);
        check!(handshake, A, B, C, D);
        check!(landing, A, B, C, D);
    }

    async fn listener() -> (tokio::net::TcpListener, SocketAddr) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        (l, addr)
    }

    #[tokio::test]
    async fn apple_keeps_the_system_address_in_reserve() {
        let (l, primary) = listener().await;
        let (_r, fallback) = listener().await;
        let first = apple_connect(SocketPrep::unbound(), &[primary], &[fallback])
            .await
            .unwrap();
        assert_eq!(first.peer_addr().unwrap(), primary);
        drop(first);
        drop(l);
        let second = apple_connect(SocketPrep::unbound(), &[primary], &[fallback])
            .await
            .unwrap();
        assert_eq!(second.peer_addr().unwrap(), fallback);
    }

    #[tokio::test]
    async fn the_app_address_is_dialled_without_a_lookup() {
        let (_l, app) = listener().await;
        let asked = AtomicBool::new(false);
        let s = app_first(SocketPrep::unbound(), app, async {
            asked.store(true, Ordering::Relaxed);
            Ok(vec![])
        })
        .await
        .unwrap();
        assert_eq!(s.peer_addr().unwrap(), app);
        assert!(!asked.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn a_refused_app_address_falls_back_to_the_name() {
        let (l, dead) = listener().await;
        drop(l);
        let (_l, good) = listener().await;
        let s = app_first(SocketPrep::unbound(), dead, async { Ok(vec![dead, good]) })
            .await
            .unwrap();
        assert_eq!(s.peer_addr().unwrap(), good);

        // The lookup's addresses race: a dead first one does not hold up
        // the next (Go: netSockets.dial).
        let (l2, dead2) = listener().await;
        drop(l2);
        let (_l3, good2) = listener().await;
        let s = app_first(SocketPrep::unbound(), dead, async {
            Ok(vec![dead2, good2])
        })
        .await
        .unwrap();
        assert_eq!(s.peer_addr().unwrap(), good2);

        // Both fail: the app address's error is reported.
        let err = app_first(SocketPrep::unbound(), dead, async {
            Err(ErrorKind::NotFound.into())
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    }
}
