// A separate, explicit control-plane operation. Loading an untrusted profile
// never downloads any of its URLs. Callers own the secret and the last good body.
use std::{
    io::{self, ErrorKind},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

// Only the final response can report quota. Ignore malformed or
// overflowing values without rejecting otherwise valid node data.
#[derive(Clone, Copy, Default, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Usage {
    pub used: Option<i64>,
    pub total: Option<i64>,
    pub expire: Option<i64>,
}
fn usage(headers: &[httparse::Header<'_>]) -> Usage {
    let mut info = Usage::default();
    let (mut up, mut down) = (None, None);
    for h in headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("subscription-userinfo"))
    {
        let Ok(value) = std::str::from_utf8(h.value) else {
            continue;
        };
        for field in value.split(';') {
            let Some((k, v)) = field.split_once('=') else {
                continue;
            };
            let Ok(n) = v.trim().parse::<i64>() else {
                continue;
            };
            if n < 0 {
                continue;
            }
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => up = Some(n),
                "download" => down = Some(n),
                "total" if n > 0 => info.total = Some(n),
                "expire" if n > 0 => info.expire = Some(n),
                _ => {}
            }
        }
    }
    if up.is_some() || down.is_some() {
        info.used = up.unwrap_or(0).checked_add(down.unwrap_or(0));
    }
    info
}
enum Response {
    Body(Vec<u8>, Usage),
    Redirect(String),
}

pub(crate) async fn response(
    s: impl AsyncRead + Unpin,
    limit: usize,
    dns: bool,
) -> io::Result<Vec<u8>> {
    match read_response(s, limit, dns).await? {
        Response::Body(body, _) => Ok(body),
        Response::Redirect(_) => Err(invalid()),
    }
}

async fn read_response(s: impl AsyncRead + Unpin, limit: usize, dns: bool) -> io::Result<Response> {
    let mut reader = BufReader::with_capacity(4096, s);
    let mut header = Vec::new();
    loop {
        let n = (&mut reader)
            .take(8193 - header.len() as u64)
            .read_until(b'\n', &mut header)
            .await?;
        if n == 0 || header.len() > 8192 {
            return Err(invalid());
        }
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut fields);
    if !resp.parse(&header).map_err(|_| invalid())?.is_complete() {
        return Err(invalid());
    }
    if !dns && matches!(resp.code, Some(301 | 302 | 303 | 307 | 308)) {
        let mut locations = resp
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("location"));
        let location = std::str::from_utf8(locations.next().ok_or_else(invalid)?.value)
            .map_err(|_| invalid())?;
        if locations.next().is_some() || location.is_empty() {
            return Err(invalid());
        }
        return Ok(Response::Redirect(location.to_owned()));
    }
    if resp.code != Some(200) {
        return Err(invalid());
    }
    let mut length = None;
    let mut chunked = false;
    let mut media = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
                return Err(invalid());
            }
            let size = std::str::from_utf8(h.value)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&n| n <= limit)
                .ok_or_else(invalid)?;
            length = Some(size);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !h.value.eq_ignore_ascii_case(b"chunked") {
                return Err(invalid());
            }
            chunked = true;
        } else if h.name.eq_ignore_ascii_case("content-type") {
            if media.replace(h.value).is_some() {
                return Err(invalid());
            }
        } else if h.name.eq_ignore_ascii_case("content-encoding")
            && !h.value.eq_ignore_ascii_case(b"identity")
        {
            return Err(invalid());
        }
    }
    if dns && !media.is_some_and(|v| v.eq_ignore_ascii_case(b"application/dns-message")) {
        return Err(invalid());
    }
    let info = usage(resp.headers);
    if let Some(n) = length {
        if chunked {
            return Err(invalid());
        }
        let mut body = vec![0; n];
        reader.read_exact(&mut body).await?;
        return Ok(Response::Body(body, info));
    }
    let mut body = Vec::new();
    if !chunked {
        reader
            .take((limit + 1) as u64)
            .read_to_end(&mut body)
            .await?;
        return if body.len() <= limit {
            Ok(Response::Body(body, info))
        } else {
            Err(invalid())
        };
    }
    let mut line = Vec::new();
    for _ in 0..16384 {
        line.clear();
        (&mut reader).take(128).read_until(b'\n', &mut line).await?;
        let raw = line.strip_suffix(b"\r\n").ok_or_else(invalid)?;
        if raw.is_empty() || !raw.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid());
        }
        let n = usize::from_str_radix(std::str::from_utf8(raw).map_err(|_| invalid())?, 16)
            .map_err(|_| invalid())?;
        if n > limit - body.len() {
            return Err(invalid());
        }
        let start = body.len();
        body.resize(start + n, 0);
        reader.read_exact(&mut body[start..]).await?;
        if reader.read_u16().await? != 0x0d0a {
            return Err(invalid());
        }
        if n == 0 {
            return Ok(Response::Body(body, info));
        }
    }
    Err(invalid())
}

/// An `https://` or plain `http://` address (owner, 2026-12-18: a
/// subscription may be served from a local or LAN host without TLS): whether
/// it is TLS, its authority and the rest (path and query). The scheme is
/// matched without case, as RFC 3986 says and the apps' forms do.
fn parts(url: &str) -> io::Result<(bool, &str, &str)> {
    let scheme = url.find("://").ok_or_else(invalid)?;
    let tls = match &url[..scheme] {
        s if s.eq_ignore_ascii_case("https") => true,
        s if s.eq_ignore_ascii_case("http") => false,
        _ => return Err(invalid()),
    };
    let rest = &url[scheme + 3..];
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    Ok((tls, authority, path))
}

/// The host and port an authority names: `h`, `h:p`, `[v6]` or `[v6]:p`,
/// the host in lower case and without brackets. The scheme's port only when
/// none is written; a written port must be one (1-65535).
fn endpoint(tls: bool, authority: &str) -> io::Result<(String, u16)> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (inner, after) = rest.split_once(']').ok_or_else(invalid)?;
            inner.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
            match after {
                "" => (inner, None),
                _ => (inner, Some(after.strip_prefix(':').ok_or_else(invalid)?)),
            }
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        None if tls => 443,
        None => 80,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(invalid)?,
        Some(_) => return Err(invalid()),
    };
    if host.is_empty() || host.contains('@') {
        return Err(invalid());
    }
    Ok((host.to_ascii_lowercase(), port))
}

/// An `https://` or `http://` address: whether it is TLS, and the host and
/// port the downloader dials. Every check of a source's address takes it
/// (`sources::valid_subscription_url`, `document::manual::check_url`), so
/// what they accept is what the downloader can fetch.
pub(crate) fn address(url: &str) -> io::Result<(bool, String, u16)> {
    let (tls, authority, _) = parts(url)?;
    let (host, port) = endpoint(tls, authority)?;
    Ok((tls, host, port))
}

// Never move a secret URL to an arbitrary origin or off TLS: the same origin
// and scheme, or plain HTTP upgraded to HTTPS on the same host (any port);
// HTTPS never goes back to HTTP. GitHub serves its public /raw/ files on a
// dedicated HTTPS host. A relative location keeps the current scheme.
fn redirect(url: &str, location: &str) -> io::Result<String> {
    let (tls, origin, path) = parts(url)?;
    if location.is_empty()
        || location.starts_with("//")
        || location.contains(['#', '\\'])
        || !location.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(invalid());
    }
    let first = location.split(['/', '?']).next().unwrap_or("");
    if first.contains(':') {
        let (next_tls, target, _) = parts(location)?;
        // By host and effective port: `nas.local` and `nas.local:80` are one.
        let (from, to) = (endpoint(tls, origin)?, endpoint(next_tls, target)?);
        let allowed = match (tls, next_tls) {
            (true, true) => {
                to == from
                    || (from == ("github.com".into(), 443)
                        && path.split('?').next().unwrap_or("").contains("/raw/")
                        && to == ("raw.githubusercontent.com".into(), 443))
            }
            (false, false) => to == from,
            (false, true) => to.0 == from.0,
            (true, false) => false,
        };
        return if allowed {
            Ok(location.to_owned())
        } else {
            Err(invalid())
        };
    }
    let base = path.split('?').next().unwrap_or("");
    let prefix = if location.starts_with('/') {
        ""
    } else if location.starts_with('?') {
        base
    } else {
        &base[..base.rfind('/').map_or(0, |i| i + 1)]
    };
    let sep = if prefix.is_empty() && !location.starts_with('/') {
        "/"
    } else {
        ""
    };
    let scheme = if tls { "https" } else { "http" };
    Ok(format!("{scheme}://{origin}{prefix}{sep}{location}"))
}

/// Rule sets stay HTTPS (`policy.rs` refuses any other); only subscriptions
/// may be plain HTTP. A redirect never leaves HTTPS, so the first address
/// decides.
fn https_only(url: &str) -> io::Result<()> {
    match parts(url)? {
        (true, _, _) => Ok(()),
        _ => Err(invalid()),
    }
}

pub(crate) async fn download_rule(url: &str, policy: &crate::policy::Policy) -> io::Result<String> {
    https_only(url)?;
    download_source(url, policy).await.map(|v| v.0)
}

/// Blocking: an external rule set for the hosts' FFI and documents.
pub(crate) fn fetch_rule(url: &str) -> io::Result<String> {
    https_only(url)?;
    fetch_info(url).map(|v| v.0)
}

/// The core's own download path: through 节点选择's node first, then direct
/// by the policy's resolver. Subscriptions and rule sets both take it.
pub(crate) async fn download_source(
    url: &str,
    policy: &crate::policy::Policy,
) -> io::Result<(String, Usage)> {
    use crate::policy::Exit;
    let node = match policy
        .groups
        .get(crate::defaults::SELECT)
        .map(|g| g.exit().selected())
    {
        // A source on the local network never goes through a node: a
        // plain-HTTP request would reach the node's operator, and the
        // node's own LAN may answer for that address (LAN1, CLAUDE.md).
        Some(Exit::Proxy(node)) if !Box::pin(on_local_network(url, policy)).await => Some(node),
        _ => None,
    };
    if let Some(node) = node {
        if let Ok(Ok(got)) = tokio::time::timeout(
            Duration::from_secs(5),
            Box::pin(download_with_usage(
                url,
                "",
                Some(&policy.dns),
                Some(node),
                None,
            )),
        )
        .await
        {
            return Ok(got);
        }
    }
    download_with_usage(url, "", Some(&policy.dns), None, Some(policy)).await
}

/// A public-looking name can resolve to a LAN address. Only perform
/// the LAN check over DNS when the direct path itself is permitted.
/// Otherwise keep known internal names off the proxy and fail closed.
async fn on_local_network(url: &str, policy: &crate::policy::Policy) -> bool {
    let Ok((_, host, port)) = address(url) else {
        return false;
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return local_address(ip);
    }
    let name = host.strip_suffix('.').unwrap_or(&host);
    if !policy.allows_direct(name) {
        return policy.dns.local_source(name);
    }
    policy.dns.direct(&host, port).await.map_or_else(
        |_| policy.dns.local_source(name),
        |addresses| addresses.iter().any(|a| local_address(a.ip())),
    )
}

fn local_address(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
        }
        IpAddr::V6(v) => {
            let tailnet = v.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0];
            v.is_loopback()
                || v.is_unicast_link_local()
                || v.is_multicast()
                || (v.is_unique_local() && !tailnet)
        }
    }
}

/// Before any core runs (a host's cold start): direct, by the system resolver.
pub(crate) async fn download_direct(url: &str) -> io::Result<(String, Usage)> {
    download_with_usage(url, "", None, None, None).await
}
async fn download_with_usage(
    url: &str,
    ca: &str,
    dns: Option<&crate::dns::Resolver>,
    node: Option<&std::sync::Arc<crate::policy::Node>>,
    direct: Option<&crate::policy::Policy>,
) -> io::Result<(String, Usage)> {
    let mut current = url.to_owned();
    for hop in 0..=5 {
        match Box::pin(request(&current, ca, dns, 4 << 20, node, direct)).await? {
            Response::Redirect(location) if hop < 5 => current = redirect(&current, &location)?,
            Response::Redirect(_) => return Err(invalid()),
            Response::Body(bytes, info) => {
                // The C/Swift control plane transports UTF-8. Keep a binary
                // rule set opaque until its declared format is checked.
                if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
                    use base64::{engine::general_purpose::STANDARD, Engine};
                    return Ok((format!("mrs:{}", STANDARD.encode(bytes)), info));
                }
                let body = String::from_utf8(bytes).map_err(|_| invalid())?;
                if body.contains('\0') {
                    return Err(invalid());
                }
                return Ok((body, info));
            }
        }
    }
    Err(invalid())
}

async fn request(
    url: &str,
    ca: &str,
    dns: Option<&crate::dns::Resolver>,
    limit: usize,
    node: Option<&std::sync::Arc<crate::policy::Node>>,
    direct: Option<&crate::policy::Policy>,
) -> io::Result<Response> {
    let (tls, authority, path) = parts(url)?;
    if url.len() > 8192 || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains(['#', '\\']) {
        return Err(invalid());
    }
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let (host, port) = endpoint(tls, authority)?;
    crate::wire::validate(&host, port)?;
    if direct.is_some_and(|policy| !policy.allows_direct(host.strip_suffix('.').unwrap_or(&host))) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let tls = tls
        .then(|| crate::secure::tls_client(&host, ca))
        .transpose()
        .map_err(|_| invalid())?;
    let _relay;
    let s: crate::secure::Stream = if let Some(node) = node {
        let prep = match dns {
            Some(d) => d.sockets(),
            None => crate::platform::SocketPrep::unbound(),
        };
        let link = Box::pin(crate::wire::bootstrap(node, &host, port, dns, prep)).await?;
        let (app, task) = crate::relay::local_stream(link);
        _relay = task;
        Box::new(app)
    } else {
        Box::new(match dns {
            Some(dns) => {
                let addresses = dns.direct(&host, port).await?;
                crate::wire::connect_tcp(dns.sockets(), &addresses).await?
            }
            None => {
                // Keep the host downloader's existing Tokio connect semantics.
                // No core, so no host socket preparation: the router always
                // supplies its explicit resolver.
                tokio::net::TcpStream::connect((host.as_str(), port)).await?
            }
        })
    };
    // Match the Go downloader: subscription panels select the response format by UA.
    let req=format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: mihomo/1.19.32\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n");
    match tls {
        Some((tls, name)) => exchange(tls.connect(name, s).await?, &req, limit).await,
        None => exchange(s, &req, limit).await,
    }
}

async fn exchange(
    mut io: impl AsyncRead + AsyncWrite + Unpin,
    req: &str,
    limit: usize,
) -> io::Result<Response> {
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;
    read_response(io, limit, false).await
}

// N2: use the same direct TLS transport, but never follow a redirect or
// retain the returned document. A portal's redirect is itself an answer.
pub(crate) async fn readiness(dns: &crate::dns::Resolver) -> io::Result<bool> {
    let url = "https://www.apple.com/library/test/success.html";
    match request(url, "", Some(dns), 16 << 10, None, None).await? {
        Response::Redirect(_) => Ok(false),
        Response::Body(body, _) => Ok(body.windows(7).any(|s| s == b"Success")),
    }
}

// Keep mixed subscriptions intact for the per-node importer, including
// its skipped count. Never accept an error page as a successful refresh.
pub(crate) fn valid_nodes(body: &str) -> bool {
    crate::document::source_nodes(body, false).is_ok()
}
/// Blocking, direct by the system resolver, with the quota the server reports.
fn fetch_info(url: &str) -> io::Result<(String, Usage)> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(ErrorKind::WouldBlock.into());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), download_direct(url)).await
    });
    rt.shutdown_background();
    result
        .map_err(|_| io::Error::from(ErrorKind::TimedOut))?
        .map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn redirects_are_bounded_to_trusted_https_origins_and_not_doh() {
        let base = "https://github.com/org/rules/raw/main/file?token=secret";
        let dest = "https://raw.githubusercontent.com/org/rules/main/file";
        let raw = format!("HTTP/1.1 302 Found\r\nLocation: {dest}\r\n\r\n");
        let Response::Redirect(location) = read_response(raw.as_bytes(), 4, false).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(redirect(base, &location).unwrap(), dest);
        assert!(read_response(raw.as_bytes(), 4, true).await.is_err());
        assert_eq!(redirect(base, "/next").unwrap(), "https://github.com/next");
        assert_eq!(
            redirect(base, "next").unwrap(),
            "https://github.com/org/rules/raw/main/next"
        );
        for bad in [
            "http://github.com/x",
            "http://github.com/org/rules/raw/main/next",
            "https://evil.test/x",
            "//evil.test",
            "https://github.com@evil.test/x",
            "https://127.0.0.1/x",
        ] {
            assert!(redirect(base, bad).is_err());
        }
        let dup = b"HTTP/1.1 307 Redirect\r\nLocation: /a\r\nLocation: /b\r\n\r\n";
        assert!(read_response(&dup[..], 10, false).await.is_err());
    }

    #[test]
    fn addresses_take_the_schemes_port_only_when_none_is_written() {
        for (url, want) in [
            ("http://[fd00::2]/sub", (false, "fd00::2", 80)),
            ("https://[FD00::2]/sub", (true, "fd00::2", 443)),
            ("http://[::1]:8080/sub", (false, "::1", 8080)),
            ("http://NAS.local/sub", (false, "nas.local", 80)),
            ("https://192.168.1.2:8443?x=1", (true, "192.168.1.2", 8443)),
        ] {
            let (tls, host, port) = address(url).unwrap();
            assert_eq!((tls, host.as_str(), port), want, "{url}");
        }
        for bad in [
            "http://nas.local:99999/sub",
            "http://nas.local:0/sub",
            "http://nas.local:/sub",
            "http://nas.local:8a/sub",
            "http://[fd00::2/sub",
            "http://[fd00::2]x/sub",
            "http://[not-v6]/sub",
            "http://a:b:c/sub",
            "http://user@nas.local/sub",
            "http:///sub",
        ] {
            assert!(address(bad).is_err(), "{bad}");
            assert!(!crate::sources::valid_subscription_url(bad), "{bad}");
        }
        assert!(crate::sources::valid_subscription_url(
            "http://[fd00::2]/sub"
        ));
    }

    #[test]
    fn a_redirect_compares_hosts_and_effective_ports() {
        for (from, to) in [
            ("http://nas.local/sub", "http://nas.local:80/list"),
            ("http://nas.local:80/sub", "http://NAS.local/list"),
            ("https://a.test/x", "https://a.test:443/y"),
            ("http://[fd00::2]/s", "http://[fd00::2]:80/t"),
            ("http://[fd00::2]/s", "https://[fd00::2]:8443/t"),
        ] {
            assert_eq!(redirect(from, to).unwrap(), to, "{from} -> {to}");
        }
        for (from, to) in [
            ("http://nas.local/sub", "http://nas.local:8080/list"),
            ("https://a.test/x", "https://a.test:8443/y"),
            ("https://a.test/x", "http://a.test/y"),
            ("http://nas.local/sub", "http://nas.local:99999/list"),
        ] {
            assert!(redirect(from, to).is_err(), "{from} -> {to}");
        }
    }

    #[test]
    fn plain_http_redirects_upgrade_but_never_downgrade() {
        let plain = "http://nas.lan:8080/sub/list?token=x";
        // The same origin and scheme; a relative location stays plain.
        for (location, next) in [
            ("/other", "http://nas.lan:8080/other"),
            ("next", "http://nas.lan:8080/sub/next"),
            ("?page=2", "http://nas.lan:8080/sub/list?page=2"),
            ("http://NAS.lan:8080/x", "http://NAS.lan:8080/x"),
        ] {
            assert_eq!(redirect(plain, location).unwrap(), next, "{location}");
        }
        // Upgraded to HTTPS on the same host, on any port.
        for ok in [
            "https://nas.lan/sub",
            "https://nas.lan:8443/sub",
            "HTTPS://nas.lan/sub",
        ] {
            assert_eq!(redirect(plain, ok).unwrap(), ok);
        }
        assert_eq!(
            redirect("http://[fd00::2]:8080/s", "https://[fd00::2]/s").unwrap(),
            "https://[fd00::2]/s"
        );
        for bad in [
            "http://nas.lan/x",
            "http://other.lan:8080/x",
            "https://other.lan/x",
            "https://nas.lan.evil.test/x",
            "https://nas.lan@evil.test/x",
            "https://nas.lan:8443@evil.test/x",
            "ftp://nas.lan:8080/x",
            "mailto:me@nas.lan",
            "//nas.lan:8080/x",
            "/x#frag",
        ] {
            assert!(redirect(plain, bad).is_err(), "{bad}");
        }
        assert!(redirect("http://[fd00::2]:8080/s", "https://[fd00::3]/s").is_err());
        // HTTPS never goes back to plain HTTP, not even on its own origin.
        let secure = "https://sub.example/list?token=x";
        for bad in [
            "http://sub.example/list",
            "http://sub.example:443/list",
            "HTTP://sub.example/list",
        ] {
            assert!(redirect(secure, bad).is_err(), "{bad}");
        }
        assert_eq!(redirect(secure, "/a").unwrap(), "https://sub.example/a");
        // GitHub's raw host is an HTTPS exception only.
        let github = "http://github.com/org/rules/raw/main/file";
        for bad in [
            "https://raw.githubusercontent.com/org/rules/main/file",
            "http://raw.githubusercontent.com/org/rules/main/file",
        ] {
            assert!(redirect(github, bad).is_err(), "{bad}");
        }
    }

    /// A plain HTTP server on loopback: each connection gets the next
    /// response; the join handle returns the request heads it read.
    fn serve(
        responses: impl FnOnce(u16) -> Vec<String>,
    ) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let responses = responses(port);
        let server = std::thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (mut s, _) = listener.accept().unwrap();
                    let (mut head, mut byte) = (Vec::new(), [0]);
                    while !head.ends_with(b"\r\n\r\n") {
                        s.read_exact(&mut byte).unwrap();
                        head.push(byte[0]);
                    }
                    s.write_all(response.as_bytes()).unwrap();
                    String::from_utf8(head).unwrap()
                })
                .collect()
        });
        (port, server)
    }

    #[tokio::test]
    async fn protected_sources_do_not_probe_or_fall_back_to_direct_dns() {
        let trap = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        for (strict, host) in [
            (true, "public.test"),
            (false, "x.Guard.test."),
            (false, "guard.test"),
        ] {
            let cfg = serde_json::json!({"version":1, "strict":strict, "rules":"MATCH,DIRECT",
                "strictDestinations":{"domains":["guard.test"]},
                "dns":{"upstream":trap.local_addr().unwrap().to_string()}});
            let policy = crate::policy::Policy::compile(&cfg.to_string()).unwrap();
            let url = format!("https://{host}/list");
            assert!(!on_local_network(&url, &policy).await);
            assert!(matches!(download_source(&url, &policy).await,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
            if strict {
                assert!(on_local_network("http://nas.lan/list", &policy).await);
                assert!(on_local_network("http://nas/list", &policy).await);
            }
        }
        assert_eq!(
            trap.recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn https_subscription_preserves_path_and_checks_chunked_nodes() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use tokio_rustls::{rustls, TlsAcceptor};

        crate::init_tls();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let ca = STANDARD.encode(cert.cert.der());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        let tls = TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://{}/fixture?secret=value",
            listener.local_addr().unwrap()
        );
        let link = "trojan://test@127.0.0.1:443?sni=proxy.test#TLS";
        let mixed = format!("{link}\nunknown://unsupported");
        for (body, valid) in [(link, true), (&mixed, true), ("<html>error</html>", false)] {
            let serve = async {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(tls.accept(tcp).await.unwrap());
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
                }
                assert!(head.starts_with("GET /fixture?secret=value HTTP/1.1\r\n"));
                let response = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            };
            let fetch = download_with_usage(&url, &ca, None, None, None);
            let ((), result) =
                tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(serve, fetch) })
                    .await
                    .unwrap();
            let (received, _) = result.unwrap();
            assert_eq!(received, body);
            assert_eq!(valid_nodes(&received), valid);
        }
    }

    #[test]
    fn subscriptions_download_over_plain_http() {
        let body = "socks5://198.51.100.5:1080#lan\n";
        let (port, server) = serve(|port| {
            vec![
                // A relative redirect, then an absolute one on the same origin.
                "HTTP/1.1 302 Found\r\nLocation: next?token=x\r\nContent-Length: 0\r\n\r\n".into(),
                format!("HTTP/1.1 301 Moved\r\nLocation: http://127.0.0.1:{port}/final\r\n\r\n"),
                format!(
                    "HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=1; download=2; total=9\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                ),
            ]
        });
        let url = format!("http://127.0.0.1:{port}/sub/list?token=x");
        let (got, usage) = fetch_info(&url).unwrap();
        assert_eq!(got, body);
        assert_eq!((usage.used, usage.total), (Some(3), Some(9)));
        assert!(valid_nodes(&got));
        let heads = server.join().unwrap();
        let host = format!("Host: 127.0.0.1:{port}\r\n");
        for (head, line) in heads.iter().zip([
            "GET /sub/list?token=x HTTP/1.1\r\n",
            "GET /sub/next?token=x HTTP/1.1\r\n",
            "GET /final HTTP/1.1\r\n",
        ]) {
            assert!(head.starts_with(line), "{head}");
            assert!(head.contains(&host), "{head}");
        }

        // The download path every host's sources take, direct by the
        // policy's resolver.
        let (port, server) = serve(|_| {
            vec![format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )]
        });
        let policy =
            crate::policy::Policy::compile(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let url = format!("http://127.0.0.1:{port}/sub");
        let (got, _) = rt.block_on(download_source(&url, &policy)).unwrap();
        assert_eq!(got, body);
        server.join().unwrap();

        let mapped = crate::policy::Policy::compile(
            r#"{"version":1,"rules":"MATCH,DIRECT","dns":{"hosts":{"public.test":"203.0.113.1","nas.test":"192.168.1.2"}}}"#,
        ).unwrap();
        assert!(!rt.block_on(on_local_network("https://public.test/list", &mapped)));
        assert!(rt.block_on(on_local_network("http://nas.test/list", &mapped)));
        // A source on this device or the local network never goes through
        // 节点选择's node: the node here would hold the request for 5 s.
        let node = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        node.set_nonblocking(true).unwrap();
        let cfg = serde_json::json!({"version": 1, "appProfile": {"version": 1}, "rules": "MATCH,节点选择",
            "shareLinks": format!("socks5://127.0.0.1:{}#node", node.local_addr().unwrap().port())});
        let policy = crate::policy::Policy::compile(&cfg.to_string()).unwrap();
        assert!(matches!(
            policy.groups["节点选择"].exit().selected(),
            crate::policy::Exit::Proxy(_)
        ));
        let (port, server) = serve(|_| {
            vec![format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )]
        });
        let started = std::time::Instant::now();
        let url = format!("http://127.0.0.1:{port}/sub");
        let (got, _) = rt.block_on(download_source(&url, &policy)).unwrap();
        assert_eq!(got, body);
        server.join().unwrap();
        assert!(node.accept().is_err(), "the node was dialled");
        assert!(started.elapsed() < Duration::from_secs(4));
        for (ip, local) in [
            ("10.1.2.3", true),
            ("172.16.0.1", true),
            ("192.168.1.2", true),
            ("169.254.1.1", true),
            ("127.0.0.1", true),
            ("::1", true),
            ("fe80::1", true),
            ("fd00::2", true),
            ("::ffff:192.168.1.2", true),
            ("100.64.0.1", false),
            ("fd7a:115c:a1e0::1", false),
            ("203.0.113.1", false),
            ("2001:db8::1", false),
        ] {
            assert_eq!(local_address(ip.parse().unwrap()), local, "{ip}");
        }
    }

    #[test]
    fn plain_http_keeps_every_limit_and_never_leaves_its_origin() {
        // A cross-origin redirect is refused before anything follows it.
        let (port, server) =
            serve(|_| vec!["HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2/x\r\n\r\n".into()]);
        assert!(fetch_info(&format!("http://127.0.0.1:{port}/sub")).is_err());
        assert_eq!(server.join().unwrap().len(), 1);
        // A body over the limit, an error status.
        let (port, server) = serve(|_| {
            vec![
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", 5 << 20),
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(),
            ]
        });
        for _ in 0..2 {
            assert!(fetch_info(&format!("http://127.0.0.1:{port}/sub")).is_err());
        }
        server.join().unwrap();
        // Refused before any connection: a fragment, a backslash, a length
        // over 8 KiB, another scheme.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        for bad in [
            format!("http://127.0.0.1:{port}/sub#x"),
            format!("http://127.0.0.1:{port}/a\\b"),
            format!("http://127.0.0.1:{port}/{}", "a".repeat(8192)),
            format!("ftp://127.0.0.1:{port}/sub"),
            format!("http//127.0.0.1:{port}/sub"),
        ] {
            assert!(fetch_info(&bad).is_err(), "{bad}");
        }
        // Rule sets stay HTTPS.
        assert!(fetch_rule(&format!("http://127.0.0.1:{port}/set.txt")).is_err());
        listener.set_nonblocking(true).unwrap();
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn quota_is_bounded_and_optional() {
        let raw=b"HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=5; download=7; total=99; expire=33\r\nContent-Length: 2\r\n\r\nok";
        let Response::Body(body, info) = read_response(&raw[..], 10, false).await.unwrap() else {
            panic!()
        };
        assert_eq!(body, b"ok");
        assert_eq!(
            info,
            Usage {
                used: Some(12),
                total: Some(99),
                expire: Some(33)
            }
        );
        assert_eq!(
            usage(&[httparse::Header {
                name: "Subscription-Userinfo",
                value: b"upload=9223372036854775807; download=3; total=-1"
            }]),
            Usage::default()
        );
    }

    #[tokio::test]
    async fn framing_and_limits() {
        for (fields, body, ok) in [
            ("Content-Length: 3", "abc", true),
            (
                "Transfer-Encoding: chunked",
                "1\r\na\r\n2\r\nbc\r\n0\r\n\r\n",
                true,
            ),
            (
                "Content-Length: 3\r\nTransfer-Encoding: chunked",
                "abc",
                false,
            ),
            ("Content-Length: 4", "abcd", false),
            ("Content-Length: 3", "a", false),
            ("Transfer-Encoding: chunked", "ffffffffffffffff\r\n", false),
            (
                "Transfer-Encoding: chunked",
                "2\r\naa\r\n2\r\nbb\r\n0\r\n\r\n",
                false,
            ),
        ] {
            let data = format!("HTTP/1.1 200 OK\r\n{fields}\r\n\r\n{body}");
            let result = response(data.as_bytes(), 3, false).await;
            if ok {
                assert_eq!(result.unwrap(), b"abc")
            } else {
                assert!(result.is_err())
            }
        }
    }
}
