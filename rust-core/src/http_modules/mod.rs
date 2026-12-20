//! Optional Apple and Android mixed-port HTTP processing. No OS trust changes and no
//! transparent TLS interception. Only explicitly marked CONNECT requests
//! can use the in-memory development identity.
mod actions;
mod jobs;
mod network;
use crate::{
    engine::State,
    policy::{Exit, Flow},
    wire,
};
use actions::{Limits, Message, Rule};
use bytes::Bytes;
use http::{header::*, Method, Request, Response, Uri};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Deserialize;
use std::{
    collections::BTreeSet, convert::Infallible, io, net::SocketAddr, sync::Arc, time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{
    rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig},
    TlsAcceptor,
};

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type Reply = Response<Body>;
static CONNECTIONS: Semaphore = Semaphore::const_new(24);
/// Script runs are limited process-wide, as before PL1: two cores alive at
/// once (a host replacing one) must not double the scripts' memory. The
/// count is the build target's `ModuleBudget::workers` and not overridable.
const MODULES: crate::platform::ModuleBudget =
    match crate::platform::Platform::current().budget.modules {
        Some(m) => m,
        None => panic!(
            "this target has no HTTP module budget (src/platform/defaults.rs): build it \
             without the default `modules` feature, --no-default-features --features proxy \
             or router, as scripts/build-rust-core.sh does"
        ),
    };
static WORK: Semaphore = Semaphore::const_new(MODULES.workers);
const MAX_HEADER: usize = 32 * 1024;
const CERT_PATH: &str = "/.well-known/approute-debug.pem";

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    #[serde(default)]
    #[serde(rename = "networkHosts")]
    network: Vec<String>,
    #[serde(default)]
    http: Vec<String>,
    #[serde(default)]
    https: Vec<String>,
    #[serde(default)]
    rules: Vec<actions::Definition>,
    #[serde(default)]
    jobs: Vec<jobs::Definition>,
}

struct Group {
    http: Vec<String>,
    https: Vec<String>,
    rules: Vec<Arc<Rule>>,
}

pub struct Engine {
    limits: Limits,
    jobs: Arc<jobs::Jobs>,
    pub fingerprint: [u8; 32],
    groups: Vec<Group>,
    tls: Option<Identity>,
}

struct Identity {
    names: BTreeSet<String>,
    listener: TlsAcceptor,
    public: String,
}

impl Identity {
    fn new(names: BTreeSet<String>) -> Result<Self, ()> {
        let key = rcgen::KeyPair::generate().map_err(|_| ())?;
        let mut params = rcgen::CertificateParams::new(names.iter().cloned().collect::<Vec<_>>())
            .map_err(|_| ())?;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(2);
        params.not_after = now + time::Duration::hours(24);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "AppRoute local debug");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&key).map_err(|_| ())?;
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .map_err(|_| ())?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            names,
            listener: TlsAcceptor::from(Arc::new(config)),
            public: cert.pem(),
        })
    }
}

impl Engine {
    pub fn start(&self, handle: &tokio::runtime::Handle, state: &Arc<State>) {
        jobs::Jobs::start(&self.jobs, handle, Arc::downgrade(state), self.fingerprint);
    }
    pub async fn web_request(
        &self,
        state: &Arc<State>,
        index: usize,
        body: serde_json::Value,
    ) -> Option<serde_json::Value> {
        let hosts = self.jobs.web_hosts(index, body["key"].as_str()?)?;
        Some(
            network::request(
                state,
                hosts,
                &self.fingerprint,
                body.get("request")?.clone(),
            )
            .await,
        )
    }
    pub fn panels(&self) -> serde_json::Value {
        self.jobs.snapshot()
    }
    pub fn trigger(&self, index: usize) -> Result<(), ()> {
        self.jobs.trigger(index)
    }
    pub fn active_http(&self) -> bool {
        self.groups.iter().any(|g| !g.rules.is_empty())
    }

    pub fn compile(
        modules: Vec<Module>,
        budget: &crate::platform::Budget,
    ) -> Result<Option<Arc<Self>>, String> {
        if modules.is_empty() {
            return Ok(None);
        }
        let limits = Limits::of(budget.modules.as_ref().ok_or("HTTP modules unavailable")?);
        let fingerprint =
            *blake3::hash(&serde_json::to_vec(&modules).map_err(|_| "module encoding")?).as_bytes();
        let mut jobs = jobs::Jobs::default();
        let mut groups = Vec::new();
        let mut names = BTreeSet::new();
        let mut count = 0;
        for m in modules {
            count += m.rules.len();
            if count > 128
                || (m.rules.is_empty() && m.jobs.is_empty())
                || m.http.len() + m.https.len() > 32
                || (!m.rules.is_empty() && m.http.is_empty() && m.https.is_empty())
            {
                return Err("invalid HTTP module size or scope".into());
            }
            for host in m.http.iter().chain(&m.https) {
                if wire::validate(host, 80).is_err()
                    || host.ends_with('.')
                    || host != &host.to_ascii_lowercase()
                    || host.contains('_')
                {
                    return Err("invalid HTTP module host".into());
                }
            }
            if !m.rules.is_empty() {
                names.extend(m.https.iter().cloned());
            }
            if m.network.len() > 8
                || m.network.iter().any(|x| !network::valid_host(x))
                || (!m.network.is_empty() && m.jobs.is_empty())
            {
                return Err("invalid module network scope".into());
            }
            let store = actions::Store::default();
            // Never give a network job a storage channel to captured proxy data.
            let tasks = if m.network.is_empty() {
                store.clone()
            } else {
                actions::Store::default()
            };
            for d in m.jobs {
                if jobs.items.len() >= 32 {
                    return Err("too many module jobs".into());
                }
                jobs.items.push(
                    jobs::Job::compile(d, tasks.clone(), m.network.clone(), limits)
                        .map_err(|_| "invalid module job")?,
                );
            }
            let rules = m
                .rules
                .into_iter()
                .map(|r| Rule::compile(r, store.clone(), limits).map(Arc::new))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "invalid HTTP module action")?;
            groups.push(Group {
                http: m.http,
                https: m.https,
                rules,
            });
        }
        if names.len() > 32 {
            return Err("too many debug hosts".into());
        }
        let tls = if names.is_empty() {
            None
        } else {
            Some(Identity::new(names).map_err(|_| "invalid debug identity")?)
        };
        Ok(Some(Arc::new(Self {
            limits,
            groups,
            tls,
            jobs: Arc::new(jobs),
            fingerprint,
        })))
    }

    fn actions(&self, host: &str, secure: bool) -> Vec<Arc<Rule>> {
        self.groups
            .iter()
            .filter(|m| {
                let hosts = if secure { &m.https } else { &m.http };
                hosts.iter().any(|h| h == host)
            })
            .flat_map(|m| m.rules.iter().cloned())
            .collect()
    }
}

fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}
fn status(code: u16) -> Reply {
    Response::builder()
        .status(code)
        .header(CACHE_CONTROL, "no-store")
        .body(full(""))
        .unwrap()
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub async fn serve(mut socket: TcpStream, state: Arc<State>, r: wire::Request) -> io::Result<()> {
    let mut changes = state.reload.subscribe();
    let engine = state
        .policy
        .read()
        .map_err(|_| invalid())?
        .http_modules
        .clone();
    let Some(engine) = engine.filter(|e| e.active_http()) else {
        socket.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
        return Ok(());
    };
    let _slot = CONNECTIONS.try_acquire().map_err(|_| invalid())?;
    let port = socket.local_addr()?.port();
    let peer = socket.peer_addr()?;
    let secure = r.debug;
    let tunnel = if secure {
        let name = r.host.to_ascii_lowercase();
        if r.port != 443 || !engine.tls.as_ref().is_some_and(|t| t.names.contains(&name)) {
            return wire::reply(&mut socket, false, 2).await;
        }
        wire::reply(&mut socket, false, 0).await?;
        Some(name)
    } else {
        None
    };
    let (reader, writer) = socket.into_split();
    let stream = tokio::io::join(std::io::Cursor::new(r.early).chain(reader), writer);
    let (io, h2): (crate::secure::Stream, bool) = if secure {
        let tls = timeout(
            Duration::from_secs(8),
            engine
                .tls
                .as_ref()
                .ok_or_else(invalid)?
                .listener
                .accept(stream),
        )
        .await??;
        let session = tls.get_ref().1;
        if !session
            .server_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(tunnel.as_deref().unwrap_or("")))
        {
            return Err(invalid());
        }
        let h2 = session.alpn_protocol() == Some(b"h2");
        (Box::new(tls), h2)
    } else {
        (Box::new(stream), false)
    };
    let cx = Arc::new(Connection {
        state,
        engine,
        tunnel,
        port,
        peer,
    });
    let service = service_fn(move |req| {
        let cx = cx.clone();
        async move {
            let reply = match timeout(Duration::from_secs(40), cx.process(req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(code)) => status(code),
                Err(_) => status(504),
            };
            Ok::<_, Infallible>(reply)
        }
    });
    let serve = async {
        if h2 {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(8)
                .max_header_list_size(MAX_HEADER as u32)
                .serve_connection(TokioIo::new(io), service)
                .await
        } else {
            hyper::server::conn::http1::Builder::new()
                .max_buf_size(MAX_HEADER)
                .serve_connection(TokioIo::new(io), service)
                .await
        }
    };
    tokio::select! {
        _=changes.changed()=>Ok(()),
        result=timeout(Duration::from_secs(300),serve)=>result?.map_err(|_|invalid()),
    }
}

struct Connection {
    state: Arc<State>,
    engine: Arc<Engine>,
    tunnel: Option<String>,
    port: u16,
    peer: SocketAddr,
}

fn strip_hop(headers: &mut HeaderMap) -> Result<(), u16> {
    let mut keys = vec![];
    for value in headers.get_all(CONNECTION) {
        for token in value.to_str().map_err(|_| 400u16)?.split(',') {
            let key = HeaderName::from_bytes(token.trim().as_bytes()).map_err(|_| 400u16)?;
            if key == HOST || key == CONTENT_LENGTH || key == TRANSFER_ENCODING {
                return Err(400);
            }
            keys.push(key);
        }
    }
    for key in keys {
        headers.remove(key);
    }
    for name in [
        "connection",
        "transfer-encoding",
        "proxy-connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "proxy-authorization",
        "proxy-authenticate",
        "x-approute-debug",
        "expect",
    ] {
        headers.remove(name);
    }
    Ok(())
}

impl Connection {
    async fn process(&self, req: Request<Incoming>) -> Result<Reply, u16> {
        let (parts, body) = req.into_parts();
        let mut headers = parts.headers;
        if headers.contains_key(UPGRADE)
            || parts.method == Method::CONNECT
            || parts.method == Method::TRACE
        {
            return Err(405);
        }
        let secure = self.tunnel.is_some();
        let host_header = headers
            .get(HOST)
            .map(|v| v.to_str())
            .transpose()
            .map_err(|_| 400u16)?;
        if headers.get_all(HOST).iter().count() > 1 {
            return Err(400);
        }
        let url = if let Some(host) = &self.tunnel {
            if parts
                .uri
                .authority()
                .is_some_and(|a| !matches_host(a.as_str(), host))
                || host_header.is_some_and(|h| !matches_host(h, host))
                || parts.uri.scheme_str().is_some_and(|s| s != "https")
            {
                return Err(421);
            }
            let path = parts.uri.path_and_query().ok_or(400u16)?.as_str();
            if !path.starts_with('/') {
                return Err(400);
            }
            format!("https://{host}{path}")
                .parse::<Uri>()
                .map_err(|_| 400u16)?
        } else {
            if parts.method == Method::GET
                && parts.uri == CERT_PATH
                && host_header == Some(&format!("127.0.0.1:{}", self.port))
            {
                let pem = &self.engine.tls.as_ref().ok_or(404u16)?.public;
                return Ok(Response::builder()
                    .header(CONTENT_TYPE, "application/x-pem-file")
                    .header(CACHE_CONTROL, "no-store")
                    .body(full(pem.clone()))
                    .unwrap());
            }
            if parts.uri.scheme_str() != Some("http") {
                return Err(400);
            }
            parts.uri
        };
        let authority = url.authority().ok_or(400u16)?;
        let host = authority
            .host()
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        let port = authority
            .port_u16()
            .unwrap_or(if secure { 443 } else { 80 });
        if authority.as_str().contains('@')
            || url.to_string().len() > 8192
            || !url.path().starts_with('/')
            || wire::validate(&host, port).is_err()
            || port == self.port && matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1")
        {
            return Err(400);
        }
        strip_hop(&mut headers)?;
        headers.insert(
            HOST,
            HeaderValue::from_str(authority.as_str()).map_err(|_| 400u16)?,
        );
        let plan = self
            .state
            .plan(Flow {
                host: &host,
                port,
                kind: "HTTP",
                in_name: "mixed",
                source: Some(self.peer),
                in_port: Some(self.port),
                process: "本地代理",
                path: "",
                user: "local-proxy",
                strict: false,
                udp: false,
            })
            .map_err(|_| 403u16)?;
        let plan = plan.resolve(port).await.map_err(|_| 502u16)?;
        if matches!(
            plan.exit,
            Exit::Reject | Exit::StrictDenied | Exit::Dns | Exit::Lookup
        ) {
            return Err(403);
        }
        let rules = self.engine.actions(&host, secure);
        let method = parts.method;
        let msg = Message {
            method: method.to_string(),
            url,
            headers,
            body: None,
            status: None,
            rewritten: false,
        };
        let (mut msg, body) = transform(msg, body, &rules, false, self.engine.limits.body).await?;
        if msg.status.is_some() {
            return respond(msg, body, &method);
        }
        if rules
            .iter()
            .any(|r| r.response && r.body && r.pattern.is_match(&msg.url.to_string()))
        {
            msg.headers
                .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }
        let remote = wire::dial(plan, port).await.map_err(|_| 502u16)?;
        let (client, pipe) = tokio::io::duplex(32768);
        let meters = self.state.meters.clone();
        let relay = Task(tokio::spawn(async move {
            let _ =
                crate::metrics::relay(tokio::io::split(pipe), remote, Vec::new(), &meters).await;
        }));
        let upstream: crate::secure::Stream = if secure {
            let (connector, name) = crate::secure::tls_client(&host, "").map_err(|_| 502u16)?;
            Box::new(connector.connect(name, client).await.map_err(|_| 502u16)?)
        } else {
            Box::new(client)
        };
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(upstream))
                .await
                .map_err(|_| 502u16)?;
        let driver = Task(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let mut request = Request::builder()
            .method(method.clone())
            .uri(msg.url.path_and_query().ok_or(400u16)?.as_str())
            .body(body)
            .map_err(|_| 400u16)?;
        *request.headers_mut() = msg.headers;
        let result = sender.send_request(request).await.map_err(|_| 502u16)?;
        let (parts, body) = result.into_parts();
        msg.headers = parts.headers;
        strip_hop(&mut msg.headers)?;
        msg.status = Some(parts.status.as_u16());
        msg.body = None;
        let (msg, body) = transform(msg, body, &rules, true, self.engine.limits.body).await?;
        let mut response = respond(msg, body, &method)?;
        let data = std::mem::take(response.body_mut());
        *response.body_mut() = WithTasks {
            data,
            _relay: relay,
            _driver: driver,
        }
        .boxed_unsync();
        Ok(response)
    }
}

fn matches_host(raw: &str, host: &str) -> bool {
    raw.strip_suffix(":443")
        .unwrap_or(raw)
        .eq_ignore_ascii_case(host)
}

fn respond(msg: Message, body: Body, method: &Method) -> Result<Reply, u16> {
    let code = msg.status.ok_or(502u16)?;
    let empty = method == Method::HEAD || matches!(code, 204 | 205 | 304);
    let mut reply = Response::builder()
        .status(code)
        .body(if empty { full("") } else { body })
        .map_err(|_| 502u16)?;
    *reply.headers_mut() = msg.headers;
    if empty {
        reply.headers_mut().remove(CONTENT_LENGTH);
    }
    Ok(reply)
}

async fn transform(
    mut msg: Message,
    body: Incoming,
    rules: &[Arc<Rule>],
    response: bool,
    limit: usize,
) -> Result<(Message, Body), u16> {
    let url = msg.url.to_string();
    let active: Vec<_> = rules
        .iter()
        .filter(|r| r.response == response && r.pattern.is_match(&url))
        .cloned()
        .collect();
    let mut body = body.boxed_unsync();
    if active.is_empty() {
        return Ok((msg, body));
    }
    // Reserve before buffering, including for multiplexed HTTP/2 streams.
    let slot = WORK.try_acquire().map_err(|_| 503u16)?;
    if active.iter().any(|r| r.body) {
        if msg
            .headers
            .get(CONTENT_ENCODING)
            .is_some_and(|v| v != "identity")
            || msg.headers.contains_key(CONTENT_RANGE)
        {
            return Err(415);
        }
        let bytes = Limited::new(body, limit)
            .collect()
            .await
            .map_err(|_| 413u16)?
            .to_bytes();
        msg.body = Some(String::from_utf8(bytes.to_vec()).map_err(|_| 415u16)?);
        body = full("");
    }
    let editing = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        for rule in active {
            rule.run(&mut msg)?;
            if !response && msg.status.is_some() {
                break;
            }
        }
        Ok::<_, ()>(msg)
    });
    let mut msg = editing.await.map_err(|_| 502u16)?.map_err(|_| 502u16)?;
    if let Some(text) = msg.body.take() {
        for key in [
            "content-length",
            "content-md5",
            "etag",
            "digest",
            "content-digest",
        ] {
            msg.headers.remove(key);
        }
        body = full(text);
    }
    if msg
        .headers
        .iter()
        .map(|(n, v)| n.as_str().len() + v.len() + 4)
        .sum::<usize>()
        > MAX_HEADER
    {
        return Err(431);
    }
    Ok((msg, body))
}

struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort()
    }
}
// Keep the transport alive while hyper streams an unmodified response, including SSE.
struct WithTasks {
    data: Body,
    _relay: Task,
    _driver: Task,
}
impl hyper::body::Body for WithTasks {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, hyper::Error>>> {
        std::pin::Pin::new(&mut self.data).poll_frame(cx)
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.data.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.data.is_end_stream()
    }
}
