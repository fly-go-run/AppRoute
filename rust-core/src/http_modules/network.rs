//! Explicit HTTPS destinations for standalone jobs. HTTP rewrite programs never receive a client.
use super::{actions::safe_header, Task};
use crate::{
    engine::State,
    policy::{Exit, Flow},
    wire,
};
use bytes::Bytes;
use http::{header::*, Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

// Process-wide like the script workers (`super::WORK`).
static SLOTS: Semaphore = Semaphore::const_new(super::MODULES.fetches);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    url: String,
    method: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    timeout: Option<f64>,
}

pub fn valid_host(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && !name.ends_with(".localhost")
        && !name.ends_with(".local")
        && !name.ends_with(".internal")
        && name
            .rsplit('.')
            .next()
            .is_some_and(|s| s.bytes().any(|b| b.is_ascii_lowercase()))
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => !matches!(
            v.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v) => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, ..]
                )
        }
    }
}

fn build(raw: Value, hosts: &[String]) -> Result<(String, Request<Full<Bytes>>, Duration), ()> {
    let o: Options = serde_json::from_value(raw).map_err(|_| ())?;
    if o.url.len() > 4096
        || o.url.contains(['#', '\\'])
        || !o.url.bytes().all(|b| b.is_ascii_graphic())
        || o.body.len() > 32768
        || o.headers.len() > 24
    {
        return Err(());
    }
    let uri: Uri = o.url.parse().map_err(|_| ())?;
    let host = uri.host().ok_or(())?.to_ascii_lowercase();
    let authority = uri.authority().ok_or(())?.as_str().to_ascii_lowercase();
    if uri.scheme_str() != Some("https")
        || !valid_host(&host)
        || !hosts.contains(&host)
        || !(authority == host || authority == format!("{host}:443"))
    {
        return Err(());
    }
    let method: Method = o.method.parse().map_err(|_| ())?;
    if !matches!(
        method,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    ) || (!o.body.is_empty() && matches!(method, Method::GET | Method::HEAD))
    {
        return Err(());
    }
    let mut builder = Request::builder()
        .method(method)
        .uri(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header(HOST, host.as_str())
        .header(CONNECTION, "close")
        .header(ACCEPT_ENCODING, "identity");
    let mut size = 0;
    for (k, v) in o.headers {
        let name = safe_header(&k)?;
        size += k.len() + v.len();
        if size > 8192
            || name == ACCEPT_ENCODING
            || name.as_str().starts_with("proxy-")
            || name.as_str().starts_with("sec-")
        {
            return Err(());
        }
        builder = builder.header(name, v);
    }
    let timeout = Duration::from_secs_f64(o.timeout.unwrap_or(6.0).clamp(0.1, 8.0));
    Ok((
        host,
        builder
            .body(Full::new(Bytes::from(o.body)))
            .map_err(|_| ())?,
        timeout,
    ))
}

async fn exchange(
    io: crate::secure::Stream,
    request: Request<Full<Bytes>>,
    limit: usize,
) -> Result<Value, ()> {
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(32768)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|_| ())?;
    let _driver = Task(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let response = sender.send_request(request).await.map_err(|_| ())?;
    let status = response.status().as_u16();
    if response
        .headers()
        .get(CONTENT_ENCODING)
        .is_some_and(|v| v != "identity")
    {
        return Err(());
    }
    let mut headers = BTreeMap::new();
    for (name, value) in response.headers() {
        if safe_header(name.as_str()).is_ok() {
            if let Ok(s) = value.to_str() {
                headers.insert(name.to_string(), s.to_owned());
            }
        }
    }
    let bytes = Limited::new(response.into_body(), limit)
        .collect()
        .await
        .map_err(|_| ())?
        .to_bytes();
    let body = std::str::from_utf8(&bytes).map_err(|_| ())?;
    Ok(json!({"status":status,"statusCode":status,"headers":headers,"body":body}))
}

fn public_destination(addresses: &[std::net::SocketAddr]) -> Result<IpAddr, ()> {
    let first = addresses.first().ok_or(())?;
    if addresses.iter().any(|a| a.port() != 443 || !public(a.ip())) {
        return Err(());
    }
    Ok(first.ip())
}

async fn send(state: &Arc<State>, host: &str, request: Request<Full<Bytes>>) -> Result<Value, ()> {
    let mut plan = state
        .plan(Flow {
            host,
            port: 443,
            udp: false,
            process: "AppRoute",
            user: "module",
            path: "",
            kind: "HTTP",
            source: None,
            in_name: "module",
            in_port: None,
            strict: false,
        })
        .map_err(|_| ())?
        .resolve(443)
        .await
        .map_err(|_| ())?;
    if !matches!(plan.exit, Exit::Direct | Exit::Proxy(_)) || plan.fake {
        return Err(());
    }
    // Policy resolution may already have selected several DIRECT candidates.
    // Validate exactly what dial_direct will use. CONNECT also needs a vetted
    // literal address, while TLS continues to authenticate the original name.
    if plan.direct_addresses.is_empty() {
        plan.direct_addresses = plan.dns.direct(&plan.host, 443).await.map_err(|_| ())?;
    } else {
        plan.dns
            .check_direct(&plan.direct_addresses)
            .map_err(|_| ())?;
    }
    plan.host = public_destination(&plan.direct_addresses)?.to_string();
    let remote = wire::dial(plan, 443).await.map_err(|_| ())?;
    let (client, pipe) = tokio::io::duplex(32768);
    let meters = state.meters.clone();
    let _relay = Task(tokio::spawn(async move {
        let _ = crate::metrics::relay(tokio::io::split(pipe), remote, Vec::new(), &meters).await;
    }));
    let (connector, name) = crate::secure::tls_client(host, "").map_err(|_| ())?;
    let tls = connector.connect(name, client).await.map_err(|_| ())?;
    let limit = state
        .platform
        .budget
        .modules
        .map_or(0, |m| m.fetch_body_bytes);
    exchange(Box::new(tls), request, limit).await
}

pub async fn request(
    state: &Arc<State>,
    hosts: &[String],
    identity: &[u8; 32],
    raw: Value,
) -> Value {
    let Ok((host, request, timeout)) = build(raw, hosts) else {
        return json!({"error":"Request denied"});
    };
    let Ok(_slot) = SLOTS.try_acquire() else {
        return json!({"error":"Busy"});
    };
    let mut changed = state.reload.subscribe();
    let mut online = state.network.subscribe();
    if !*online.borrow()
        || !state.policy.read().ok().is_some_and(|p| {
            p.http_modules
                .as_ref()
                .is_some_and(|m| &m.fingerprint == identity)
        })
    {
        return json!({"error":"Not active"});
    }
    tokio::select! {
        biased;
        _=changed.changed()=>json!({"error":"Configuration changed"}),
        _=online.changed()=>json!({"error":"Network changed"}),
        outcome=tokio::time::timeout(timeout,send(state,&host,request))=>match outcome {
            Ok(Ok(value))=>value, Ok(Err(()))=>json!({"error":"Network error"}), Err(_)=>json!({"error":"Timeout"})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // PL1: concurrency is the build target's, process-wide; body and heap
    // limits are the compiling instance's.
    #[test]
    fn limits_come_from_the_platform() {
        use crate::platform::{Platform, Target};
        assert_eq!(
            Some(super::super::MODULES),
            Platform::current().budget.modules
        );
        for target in [Target::Macos, Target::Ios, Target::Android] {
            let budget = Platform::for_target(target).budget;
            let module = serde_json::from_value(
                json!({"http":["a.test"],"rules":[{"pattern":"^","action":"reject"}]}),
            )
            .unwrap();
            let engine = super::super::Engine::compile(vec![module], &budget)
                .unwrap()
                .unwrap();
            let m = budget.modules.unwrap();
            assert_eq!(
                (engine.limits.body, engine.limits.heap),
                (m.body_bytes, m.heap_bytes)
            );
            assert_eq!(engine.groups[0].rules[0].limits.body, m.body_bytes);
        }
        let module = serde_json::from_value(
            json!({"http":["a.test"],"rules":[{"pattern":"^","action":"reject"}]}),
        )
        .unwrap();
        assert!(super::super::Engine::compile(
            vec![module],
            &Platform::for_target(Target::Router).budget
        )
        .is_err());
    }

    #[test]
    fn every_dial_candidate_must_be_public_https() {
        let first = "1.1.1.1:443".parse::<std::net::SocketAddr>().unwrap();
        assert!(public_destination(&[]).is_err());
        assert_eq!(
            public_destination(&[first, "8.8.8.8:443".parse().unwrap()]),
            Ok(first.ip())
        );
        for denied in ["127.0.0.1:443", "[::ffff:192.168.1.1]:443", "8.8.8.8:80"] {
            assert!(public_destination(&[first, denied.parse().unwrap()]).is_err());
        }
    }

    #[test]
    fn boundaries() {
        for a in [
            "127.0.0.1",
            "::1",
            "100.64.0.1",
            "::ffff:192.168.1.1",
            "169.254.169.254",
            "198.18.0.1",
            "fc00::1",
            "2002:7f00:1::1",
        ] {
            assert!(!public(a.parse().unwrap()));
        }
        for url in [
            "http://api.example.org",
            "https://api.example.org:8443",
            "https://api.example.org@evil.test",
            "https://evil.test",
            "https://api.example.org.evil.test",
            "https://api.example.org/#bad",
        ] {
            assert!(build(
                json!({"url":url,"method":"GET"}),
                &["api.example.org".into()]
            )
            .is_err());
        }
        for k in [
            "Host",
            "Cookie",
            "Authorization",
            "Proxy-Authorization",
            "Connection",
            "Content-Length",
        ] {
            assert!(build(
                json!({"url":"https://api.example.org","method":"GET","headers":{k:"secret"}}),
                &["api.example.org".into()]
            )
            .is_err());
        }
    }

    #[tokio::test]
    async fn response_is_bounded_and_no_redirect_is_followed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_, req, _) = build(
            json!({"url":"https://api.example.org/path","method":"POST","body":"ok"}),
            &["api.example.org".into()],
        )
        .unwrap();
        let (client, mut mock) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            let n = mock.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"POST /path HTTP/1.1"));
            mock.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://other.test/\r\nSet-Cookie: token\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
        });
        let v = exchange(Box::new(client), req, 128 * 1024).await.unwrap();
        assert_eq!(v["status"], 302);
        assert_eq!(v["body"], "ok");
        assert!(v["headers"]["set-cookie"].is_null());
    }
}
