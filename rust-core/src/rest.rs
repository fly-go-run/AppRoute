// Loopback by default. Only the dedicated Linux gateway can provide a bind address. The host provisions the port and secret, never an imported
// subscription. One request per connection. No query string credentials.
use crate::{
    engine::State,
    gateway::Response,
    group::Target,
    policy::{Exit, Flow, Policy},
    Core,
};
use ring::{hmac, rand::SystemRandom};
use serde_json::{json, Value as V};
use std::{
    io::{self, ErrorKind},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
struct Auth {
    key: hmac::Key,
    tag: hmac::Tag,
}
impl Core {
    pub fn listen(&self, port: u16, secret: &str) -> io::Result<u16> {
        self.listen_at((std::net::Ipv4Addr::LOCALHOST, port).into(), secret)
    }
    pub(crate) fn listen_at(&self, addr: std::net::SocketAddr, secret: &str) -> io::Result<u16> {
        if secret.is_empty() || secret.len() > 1024 || !secret.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map_err(|_| ErrorKind::Other)?;
        let auth = Arc::new(Auth {
            tag: hmac::sign(&key, format!("Bearer {secret}").as_bytes()),
            key,
        });
        let handle = self.worker();
        let _guard = handle.enter();
        let socket = crate::platform::sys::listener(addr)?;
        let port = socket.local_addr()?.port();
        socket.set_nonblocking(true)?;
        let listener = TcpListener::from_std(socket)?;
        let state = self.state.clone();
        // Slow or incomplete headers must not consume authenticated request slots.
        let headers = Arc::new(Semaphore::new(64));
        let limit = Arc::new(Semaphore::new(32));
        handle.spawn(async move{
            loop{
                // EMFILE or an aborted handshake must not end the controller.
                let (mut s,_)=match listener.accept().await{
                    Ok(accepted)=>accepted,
                    Err(_)=>{tokio::time::sleep(Duration::from_millis(100)).await;continue}
                };
                let Ok(permit)=headers.clone().try_acquire_owned()else{continue};
                let limit=limit.clone();
                let (state,auth)=(state.clone(),auth.clone());
                tokio::spawn(async move{
                    let response=timeout(Duration::from_secs(30),request(&mut s,&state,&auth,permit,&limit)).await.unwrap_or(Err(504));
                    let (code,value)=response.unwrap_or_else(|code|(code,json!({"message":"request rejected"})));
                    if let Some(body)=state.gateway.get().map(|g|g.page()).filter(|page|code==200 && value.as_str()==Some(page)){
                        let head=format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",body.len());
                        let _=timeout(Duration::from_secs(3),async{ s.write_all(head.as_bytes()).await?;s.write_all(body.as_bytes()).await }).await;
                        return;
                    }
                    let body=if code==204{String::new()}else{value.to_string()};
                    let reason=match code{200=>"OK",204=>"No Content",401=>"Unauthorized",404=>"Not Found",503=>"Service Unavailable",504=>"Gateway Timeout",_=>"Bad Request"};
                    let reply=format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len());
                    let _=timeout(Duration::from_secs(3),s.write_all(reply.as_bytes())).await;
                });
            }
        });
        Ok(port)
    }
}
async fn request(
    s: &mut TcpStream,
    state: &Arc<State>,
    auth: &Auth,
    header: tokio::sync::OwnedSemaphorePermit,
    limit: &Semaphore,
) -> Response {
    let mut buf = Vec::new();
    let (method, path, start, len) = timeout(Duration::from_secs(1), async {
        let mut chunk = [0; 2048];
        loop {
            let n = s.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > 16384 {
                return None;
            }
            if buf.windows(4).any(|v| v == b"\r\n\r\n") {
                break;
            }
        }
        let mut fields = [httparse::EMPTY_HEADER; 48];
        let mut req = httparse::Request::new(&mut fields);
        let httparse::Status::Complete(start) = req.parse(&buf).ok()? else {
            return None;
        };
        let method = req.method?.to_owned();
        let path = req.path?.to_owned();
        let path = if let Some(g) = state.gateway.get() {
            match path.strip_prefix(g.base()) {
                Some("") => "/".into(),
                Some(rest) if rest.starts_with('/') => rest.to_string(),
                _ => path,
            }
        } else {
            path
        };
        let mut authenticated = false;
        let mut len = None;
        for h in req.headers {
            if h.name.eq_ignore_ascii_case("authorization") {
                if authenticated || hmac::verify(&auth.key, h.value, auth.tag.as_ref()).is_err() {
                    return None;
                }
                authenticated = true;
            } else if h.name.eq_ignore_ascii_case("content-length") {
                if len.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                len = Some(std::str::from_utf8(h.value).ok()?.parse::<usize>().ok()?);
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                return None;
            }
        }
        let len = len.unwrap_or(0);
        if state
            .gateway
            .get()
            .is_some_and(|g| g.public(&method, &path))
        {
            authenticated = true;
        }
        if !authenticated || len > 65536 || buf.len() > start + len {
            return None;
        }
        Some((method, path, start, len))
    })
    .await
    .map_err(|_| 400u16)?
    .ok_or(401u16)?;
    drop(header);
    let _permit = limit.try_acquire().map_err(|_| 503u16)?;
    let read = buf.len();
    buf.resize(start + len, 0);
    timeout(Duration::from_secs(4), s.read_exact(&mut buf[read..]))
        .await
        .map_err(|_| 400u16)?
        .map_err(|_| 400u16)?;
    if let Some(g) = state.gateway.get().filter(|g| g.public(&method, &path)) {
        return Ok((200, V::String(g.page().into())));
    }
    let body = buf.split_off(start);
    let decode = |s: &str| {
        percent_encoding::percent_decode_str(s)
            .decode_utf8()
            .map(|s| s.into_owned())
            .map_err(|_| 400u16)
    };
    let (url, q) = path.split_once('?').unwrap_or((&path, ""));
    let path = url
        .split('/')
        .skip(1)
        .map(decode)
        .collect::<Result<Vec<_>, _>>()?;
    let parts = path.iter().map(String::as_str).collect::<Vec<_>>();
    let query = |name: &str| {
        q.split('&')
            .filter_map(|s| s.split_once('='))
            .find(|(k, _)| *k == name)
            .and_then(|(_, v)| decode(v).ok())
    };
    let json_body = || serde_json::from_slice::<V>(&body).map_err(|_| 400u16);
    let p = state.policy.read().map_err(|_| 503u16)?.clone();
    let empty = || Ok((204, V::Null));
    // The gateway's own routes and the ones it answers itself (RR2).
    if let Some(reply) = state
        .gateway
        .get()
        .and_then(|g| g.route(state, &p, &method, &parts, &body))
    {
        return reply.await;
    }
    let result = match (method.as_str(), parts.as_slice()) {
        ("POST", ["reload"]) => {
            let path = state.source_path.get().ok_or(404u16)?.clone();
            let next = tokio::task::spawn_blocking(move || {
                if std::fs::metadata(&path).ok()?.len() > 8 << 20 {
                    return None;
                }
                Policy::compile_update(&std::fs::read_to_string(path).ok()?, Some(&p)).ok()
            })
            .await
            .map_err(|_| 503u16)?
            .ok_or(400u16)?;
            state
                .publish(next, &tokio::runtime::Handle::current())
                .map_err(|_| 400u16)?;
            return empty();
        }
        #[cfg(feature = "modules")]
        ("GET", ["module-panels"]) => p.http_modules.as_ref().map_or(json!([]), |m| m.panels()),
        #[cfg(feature = "modules")]
        ("POST", ["module-web", id]) => p
            .http_modules
            .as_ref()
            .ok_or(404u16)?
            .web_request(state, id.parse().map_err(|_| 400u16)?, json_body()?)
            .await
            .ok_or(403u16)?,
        #[cfg(feature = "modules")]
        ("POST", ["module-panels", id]) => {
            p.http_modules
                .as_ref()
                .ok_or(404u16)?
                .trigger(id.parse().map_err(|_| 400u16)?)
                .map_err(|_| 404u16)?;
            return empty();
        }
        ("GET", ["version"]) => json!({"version":"Rabbo Rust core 1"}),
        ("GET", ["status" | "metrics"]) => {
            serde_json::from_str(&state.status().map_err(|_| 503u16)?).map_err(|_| 503u16)?
        }
        ("GET", ["sources"]) => state
            .sources
            .get()
            .ok_or(404u16)?
            .manager()
            .status(std::time::Instant::now()),
        ("POST", ["sources", "refresh"]) => {
            let driver = state.sources.get().ok_or(404u16)?.clone();
            let ids = if body.is_empty() {
                Vec::new()
            } else {
                serde_json::from_value::<Option<Vec<String>>>(json_body()?["ids"].take())
                    .map_err(|_| 400u16)?
                    .unwrap_or_default()
            };
            driver
                .refresh(state.clone(), ids)
                .await
                .map_err(|_| 503u16)?
        }
        ("GET", ["traffic", "days"]) => state.traffic_days().ok_or(404u16)?,
        ("GET", ["providers", "rules"]) => {
            json!({"providers":*p.providers.read().map_err(|_|503u16)?})
        }
        ("PUT", ["providers", "rules", name]) => {
            if !p.sources.contains_key(*name) {
                return Err(404);
            }
            p.refresh_rule(name).await.map_err(|_| 503u16)?;
            state.reload.send_replace(());
            return empty();
        }
        ("GET", ["connections"]) => connections(state, true),
        ("GET", ["traffic", "summary"]) => connections(state, false),
        ("GET", ["traffic", "minute"]) => match state.book.minute() {
            Some(v) => v,
            None => return empty(),
        },
        ("GET", ["history"]) => state.book.list(true),
        ("DELETE", ["connections"]) => {
            state.book.close(None);
            return empty();
        }
        ("DELETE", ["connections", id]) => {
            if state.book.close(Some(id.parse().map_err(|_| 400u16)?)) == 0 {
                return Err(404);
            }
            return empty();
        }
        ("GET", ["proxies"]) => {
            let path = state.probe_path.load(std::sync::atomic::Ordering::Acquire);
            json!({"proxies":proxies(&p), "probePath":path})
        }
        ("GET", ["proxies", name]) => proxies(&p).get(*name).cloned().ok_or(404u16)?,
        ("PUT", ["proxies", name]) => {
            let input = json_body()?;
            let member = input["name"].as_str().ok_or(400u16)?;
            // A saved choice writes a file (PL2-M1): off the I/O thread.
            let selected = if state.selections.get().is_some() {
                let state = state.clone();
                let name = (*name).to_owned();
                let member = member.to_owned();
                tokio::task::spawn_blocking(move || state.select(&name, &member))
                    .await
                    .map_err(|_| 503u16)?
            } else {
                state.select(name, member)
            };
            return selected.map_or_else(refused, |()| empty());
        }
        ("GET", ["proxies", name, "line"]) => {
            let probe = state.desktop.as_ref().and_then(|d| d.line).ok_or(400u16)?;
            if !*state.network.borrow() {
                return Err(503);
            }
            crate::desktop::line(probe, &p, name, query("refresh").as_deref() == Some("1")).await?
        }
        ("GET", ["proxies", name, kind @ ("delay" | "quality")]) => {
            let node = if let Some(n) = p.nodes.get(*name) {
                n.clone()
            } else {
                let g = p.groups.get(*name).ok_or(404u16)?;
                let Exit::Proxy(n) = g.exit().selected() else {
                    return Err(400);
                };
                n.clone()
            };
            let url = query(if *kind == "quality" {
                "delayUrl"
            } else {
                "url"
            })
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
            let target = Target::parse(&url).ok_or(400u16)?;
            let wait = Duration::from_millis(
                query(if *kind == "quality" {
                    "sampleTimeout"
                } else {
                    "timeout"
                })
                .and_then(|v| v.parse().ok())
                .unwrap_or(5000)
                .clamp(1, 15000),
            );
            if *kind == "delay" {
                let path = state.probe_path.load(std::sync::atomic::Ordering::Acquire);
                let measurement = timeout(wait, target.check(&node, Some(&p.dns)))
                    .await
                    .map_err(|_| 504u16)
                    .and_then(|res| res.map_err(|_| 503u16));
                node.record_probe(measurement.as_ref().ok().copied(), path);
                let ms = measurement?;
                json!({"delay":ms})
            } else {
                let attempts = query("samples")
                    .and_then(|n| n.parse::<usize>().ok())
                    .unwrap_or(5)
                    .clamp(1, 10);
                let mut times = Vec::new();
                for _ in 0..attempts {
                    if let Ok(Ok(ms)) = timeout(
                        wait.min(Duration::from_secs(2)),
                        target.check(&node, Some(&p.dns)),
                    )
                    .await
                    {
                        times.push(ms)
                    }
                }
                let mut v = json!({"attempts":attempts,"succeeded":times.len(),"measuredAt":crate::control::now()});
                if times.len() > 1 {
                    v["jitter"] = json!(
                        times.windows(2).map(|w| w[0].abs_diff(w[1])).sum::<u64>()
                            / (times.len() - 1) as u64
                    );
                }
                if !times.is_empty() {
                    times.sort_unstable();
                    v["minDelay"] = json!(times[0]);
                    v["medianDelay"] = json!(times[times.len() / 2]);
                    v["maxDelay"] = json!(times.last());
                    let url = query("downloadUrl").unwrap_or_else(|| {
                        "https://speed.cloudflare.com/__down?bytes=10485760".into()
                    });
                    let amount = query("maxBytes")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(10 << 20)
                        .clamp(1, 16 << 20);
                    let duration = Duration::from_millis(
                        query("downloadTimeout")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(4000)
                            .clamp(100, 6000),
                    );
                    let download = Target::parse(&url).ok_or(400u16)?;
                    if let Ok(Ok((bytes, ms))) = timeout(
                        duration + Duration::from_secs(2),
                        download.download(&node, Some(&p.dns), amount, duration),
                    )
                    .await
                    {
                        v["downloadBytes"] = json!(bytes);
                        v["downloadDurationMs"] = json!(ms);
                        v["downloadBps"] = json!(bytes as u64 * 1000 / ms);
                    }
                }
                v
            }
        }
        ("POST", ["preview"]) => {
            let data = json_body()?;
            let host = data["host"].as_str().ok_or(400u16)?;
            let port = u16::try_from(data["port"].as_u64().unwrap_or(443)).map_err(|_| 400u16)?;
            crate::wire::validate(host, port).map_err(|_| 400u16)?;
            let net = data["network"].as_str().unwrap_or("tcp");
            if !matches!(net, "udp" | "tcp") {
                return Err(400);
            }
            let source = data["srcIP"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().map(|ip| std::net::SocketAddr::new(ip, 0)))
                .transpose()
                .map_err(|_| 400u16)?;
            let f = Flow {
                host,
                port,
                source,
                strict: data["strict"] == true,
                udp: net == "udp",
                in_port: None,
                process: "",
                path: "",
                user: "",
                kind: "TUNNEL",
                in_name: "native",
            };
            let (result, _) = preview(&p, f).await?;
            if let Some(inbound) = &p.inbound {
                return Ok((200, inbound.present_preview(&f, result)));
            }
            result
        }
        _ => return Err(404),
    };
    Ok((200, result))
}

/// A refused change with its reason: one of the core's own fixed texts,
/// which the log shows as well, never a value from the configuration.
pub(crate) fn refused(reason: String) -> Response {
    Ok((400, json!({"message":reason})))
}

/// How a new flow would be routed, and the text of the rule that decides
/// (empty before the rules). A gateway previews as a LAN device, or as
/// itself without a source, would be routed (RR2).
pub(crate) async fn preview(p: &Policy, f: Flow<'_>) -> Result<(V, String), u16> {
    let restored = p.dns.restore(f.host).map_err(|_| 400u16)?;
    let mut f = Flow {
        host: restored.as_deref().unwrap_or(f.host),
        ..f
    };
    if p.inbound.is_some() {
        f = p
            .identify(Flow {
                source: Some(f.source.unwrap_or_else(|| ([127, 0, 0, 1], 0).into())),
                in_name: if f.udp { "tproxy" } else { "redirect" },
                ..f
            })
            .map_err(|_| 400u16)?;
        if let Some(rule) = p.gateway_direct(&f, None) {
            return Ok((
                json!({"rule":rule,"payload":"","candidateChain":["DIRECT"],"outcome":"direct"}),
                String::new(),
            ));
        }
    }
    let mut answer = None;
    let mut text = p.preview(&f, answer);
    if text.is_none() {
        answer = Some(
            p.dns
                .real(f.host, f.port)
                .await
                .ok()
                .and_then(|a| a.first().map(|s| s.ip())),
        );
        text = p.preview(&f, answer);
    }
    let result = serde_json::from_str(&text.ok_or(400u16)?).map_err(|_| 400u16)?;
    Ok((result, p.routed(&f, answer).1))
}

pub(crate) fn timestamp(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
fn proxies(p: &Policy) -> V {
    let mut out = json!({});
    for (name, node) in &p.nodes {
        let probes = *node.last_probe.lock().unwrap();
        let history = probes.sample
            .map(|(time, delay, path)| json!([{"delay": delay, "time": timestamp(time as i64), "path":path}]))
            .unwrap_or_else(|| json!([]));
        out[name] = json!({"name":name,"type":node.kind,"probeID":probes.id,"history":history,"udp":node.supports_udp()});
    }
    for name in ["DIRECT", "REJECT"] {
        out[name] = json!({"name":name,"type":name.to_lowercase(),"history":[],"udp":true});
    }
    for (name, g) in &p.groups {
        let v = g.status();
        let mut all = Vec::new();
        for member in v["members"].as_array().unwrap() {
            let child = member["name"].as_str().unwrap();
            all.push(child);
        }
        let kind = match v["type"].as_str() {
            Some("select") => "selector",
            Some("url-test") => "urltest",
            _ => "fallback",
        };
        let udp_exit = g.udp_member().choice(true).0;
        let udp = matches!(udp_exit,Exit::Proxy(n) if n.supports_udp())
            || matches!(udp_exit, Exit::Direct);
        out[name] = json!({"name":name,"hidden":p.empty_groups.contains(name),"type":kind,"all":all,"now":v["selected"],"history":[],"udp":udp});
    }
    out["GLOBAL"] = json!({"name":"GLOBAL","type":"selector","now":"DIRECT","all":p.order,"udp":true,"history":[]});
    out
}
fn connections(state: &State, details: bool) -> V {
    let meters = state.meters.snapshot();
    let get = |k: &str| meters[k].as_u64().unwrap_or(0);
    let mut v = json!({"uploadTotal":get("tcpUploadBytes")+get("udpUploadBytes"),
        "downloadTotal":get("tcpDownloadBytes")+get("udpDownloadBytes"),"count":state.book.count()});
    if details {
        let mut list = Vec::new();
        for row in state.book.list(false).as_array().unwrap() {
            let mut chains = row["chain"].as_array().cloned().unwrap_or_default();
            chains.reverse();
            list.push(json!({"id":row["id"].to_string(),"upload":row["up"],"download":row["down"],"chains":chains,
                "start":timestamp(row["start"].as_i64().unwrap_or_default()),"rule":row["rule"],"rulePayload":row["payload"],
                "metadata":{"process":row["process"],"sourceIP":row["sourceIP"],"sourcePort":row["sourcePort"].to_string(),"destinationPort":row["destinationPort"].to_string(),
                "host":row["host"],"network":row["network"],"destinationIP":row["destinationIP"]}}));
        }
        v["connections"] = V::Array(list);
    }
    v
}
