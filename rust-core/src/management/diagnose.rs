// The UI owns the policy step. Keep the control API's policy result for
// standalone clients and strip it only in the Mac adapter.
use crate::{
    engine::State,
    policy::{Exit, Flow, Policy},
    wire, Core,
};
use serde_json::{json, Value};
use std::{
    io::{self, ErrorKind},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

fn step(name: &str, outcome: &str, began: Instant) -> Value {
    json!({"step":name,"outcome":outcome,"ms":began.elapsed().as_millis().max(1) as u64})
}
impl Core {
    pub fn diagnose(&self, input: &Value) -> Option<Value> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return None;
        }
        let host = input["host"].as_str()?;
        let port = u16::try_from(input["port"].as_u64()?).ok()?;
        wire::validate(host, port).ok()?;
        let budget =
            Duration::from_millis(input["timeoutMs"].as_u64().unwrap_or(15000).clamp(1, 15000));
        let flow = Flow {
            host,
            port,
            udp: false,
            strict: input["strict"] == true,
            source: None,
            in_port: None,
            kind: "TUNNEL",
            in_name: "native",
            process: input["process"].as_str().unwrap_or(""),
            path: input["path"].as_str().unwrap_or(""),
            user: input["user"].as_str().unwrap_or(""),
        };
        let direct = input["systemDirect"] == true;
        let p = self.state.policy.read().ok()?.clone();
        let result: Value = if direct {
            // Only the Mac host can diagnose a flow it would return to the
            // system. No override for strict, fake-IP or tailnet destinations.
            if self.state.desktop.is_none()
                || flow.strict
                || !p.allows_direct(host)
                || p.dns.restore(host).ok()?.is_some()
                || host.parse().is_ok_and(|ip: IpAddr| !p.dns.real_address(ip))
            {
                return None;
            }
            #[cfg(unix)]
            if host.parse().is_ok_and(crate::tailnet::contains) {
                return None;
            }
            json!({"outcome":"direct","candidateChain":["DIRECT"]})
        } else {
            serde_json::from_str(&self.preview(flow, true)?).ok()?
        };
        self.inspect(steps(&self.state, &p, flow, direct, budget, result))?
    }
}

/// Runs `flow` against its destination and adds `steps` to its preview
/// `result`. `direct`: the system would carry it, so no plan is made.
/// Bounded by `budget` (counted from here), 5 s for each step.
pub(crate) async fn steps(
    state: &Arc<State>,
    p: &Policy,
    flow: Flow<'_>,
    direct: bool,
    budget: Duration,
    mut result: Value,
) -> Option<Value> {
    let (host, port) = (flow.host, flow.port);
    let start = Instant::now();
    if !matches!(result["outcome"].as_str(), Some("direct" | "proxy")) {
        result["steps"] = json!([{"step":"policy","outcome":"blocked"}]);
        return Some(result);
    }
    let mut steps = vec![json!({"step":"policy","outcome":"ok"})];
    let remaining = || {
        budget
            .saturating_sub(start.elapsed())
            .min(Duration::from_secs(5))
    };
    let done: Option<()> = async {
        let mut plan = if direct {
            None
        } else {
            Some(state.plan(flow).ok()?)
        };
        let target = plan.as_ref().map_or(host, |p| p.host.as_str()).to_owned();
        let by_name = target.parse::<IpAddr>().is_err();
        let mut began = Instant::now();
        let mut relay = None;
        let mut trace = None;
        let stream: crate::secure::Stream = if direct || matches!(plan.as_ref()?.exit, Exit::Direct)
        {
            let Ok(Ok(addresses)) = timeout(remaining(), p.dns.direct(&target, port)).await else {
                steps.push(step("dns", "failed", began));
                return Some(());
            };
            if by_name {
                steps.push(step("dns", "ok", began));
                began = Instant::now();
            }
            match timeout(remaining(), wire::connect_tcp(p.dns.sockets(), &addresses)).await {
                Ok(Ok(s)) => {
                    if let Some(plan) = plan.take() {
                        plan.trace.ready();
                        trace = Some(plan.trace);
                    }
                    Box::new(s)
                }
                error => {
                    let outcome = match error {
                        Err(_) => "timeout",
                        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => "refused",
                        _ => "failed",
                    };
                    steps.push(step("target", outcome, began));
                    return Some(());
                }
            }
        } else {
            let mut route = plan.take()?;
            if matches!(route.exit, Exit::Lookup) {
                route = match timeout(remaining(), route.resolve(port)).await {
                    Ok(Ok(p)) => p,
                    _ => {
                        steps.push(step("dns", "failed", began));
                        return Some(());
                    }
                };
                steps.push(step("dns", "ok", began));
            } else if by_name {
                steps.push(json!({"step":"dns","outcome":"by-node"}));
            }
            if matches!(route.exit, Exit::Reject | Exit::StrictDenied | Exit::Dns) {
                result["outcome"] = json!("reject");
                steps = vec![json!({"step":"policy","outcome":"blocked"})];
                return Some(());
            }
            let proxy = !matches!(route.exit, Exit::Direct);
            began = Instant::now();
            match timeout(remaining(), Box::pin(wire::dial(route, port))).await {
                Ok(Ok((link, _, guard))) => {
                    trace = Some(guard);
                    if proxy {
                        steps.push(step("node", "ok", began));
                        began = Instant::now();
                    }
                    let (app, worker) = crate::relay::local_stream(link);
                    relay = Some(worker);
                    Box::new(app)
                }
                error => {
                    let outcome = match error {
                        Err(_) => "timeout",
                        Ok(Err(e)) if e.kind() == ErrorKind::TimedOut => "timeout",
                        Ok(Err(e))
                            if matches!(
                                e.kind(),
                                ErrorKind::InvalidData | ErrorKind::PermissionDenied
                            ) && proxy =>
                        {
                            "handshake"
                        }
                        _ if proxy => "unreachable",
                        _ => "failed",
                    };
                    steps.push(step(if proxy { "node" } else { "target" }, outcome, began));
                    return Some(());
                }
            }
        };
        let (outcome, detail) =
            match timeout(remaining(), check_target(stream, &target, port)).await {
                Err(_) => ("timeout", None),
                Ok(Err(e)) if e.kind() == ErrorKind::InvalidData => ("tls", None),
                Ok(Err(_)) => ("failed", None),
                Ok(Ok(code)) => (
                    if code.is_some_and(|n| n >= 500) {
                        "http5xx"
                    } else {
                        "ok"
                    },
                    code,
                ),
            };
        let mut last = step("target", outcome, began);
        if let Some(code) = detail {
            last["detail"] = json!(code.to_string())
        }
        steps.push(last);
        drop((relay, trace));
        Some(())
    }
    .await;
    done?;
    result["steps"] = Value::Array(steps);
    Some(result)
}

async fn check_target(
    mut stream: crate::secure::Stream,
    host: &str,
    port: u16,
) -> io::Result<Option<u16>> {
    if port == 443 {
        let (tls, name) =
            crate::secure::tls_client(host, "").map_err(|_| ErrorKind::InvalidData)?;
        stream = Box::new(
            tls.connect(name, stream)
                .await
                .map_err(|_| ErrorKind::InvalidData)?,
        );
    } else if port != 80 {
        return Ok(None);
    }
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let head = format!(
        "HEAD / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Rabbo\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    while data.len() < 8192 {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        let mut fields = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut fields);
        if resp
            .parse(&data)
            .map_err(|_| ErrorKind::InvalidInput)?
            .is_complete()
        {
            return Ok(resp.code);
        }
    }
    Err(ErrorKind::UnexpectedEof.into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn http_diagnosis_checks_status_without_fetching_a_body() {
        let (app, mut peer) = tokio::io::duplex(1024);
        let server = async {
            let mut b = [0; 256];
            let n = peer.read(&mut b).await.unwrap();
            assert!(b[..n].starts_with(b"HEAD / HTTP/1.1\r\nHost: example.test\r\n"));
            peer.write_all(b"HTTP/1.1 503 Unavailable\r\n\r\n")
                .await
                .unwrap();
        };
        let (code, _) = tokio::join!(check_target(Box::new(app), "example.test", 80), server);
        assert_eq!(code.unwrap(), Some(503));
    }
}
