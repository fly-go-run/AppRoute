// Only a live stream or association owns a session. A node can share the
// connection across worker runtimes without keeping idle transports alive.
mod hy_socket;
mod packets;
use crate::{
    platform::SocketPrep,
    policy::{Node, Protocol},
    secure, wire,
};
use bytes::Bytes;
pub use packets::Association;
use quinn::{
    crypto::rustls::QuicClientConfig, Connection, Endpoint, RecvStream, SendStream, VarInt,
};
use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::Mutex,
    task::JoinSet,
};

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}
fn closed<E>(_: E) -> io::Error {
    ErrorKind::ConnectionAborted.into()
}
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Hy2,
    TuicDatagrams,
    TuicStreams,
}

pub struct Client {
    mode: Mode,
    uuid: [u8; 16],
    password: String,
    sni: String,
    config: quinn::ClientConfig,
    socket: Option<Arc<hy_socket::Options>>,
    current: Mutex<(u64, Weak<Session>)>,
    epoch: std::sync::atomic::AtomicU64,
}
struct Session {
    conn: Connection,
    mode: Mode,
    udp: bool,
    routes: Arc<packets::Routes>,
    _tasks: JoinSet<()>,
}
struct Stream {
    _session: Arc<Session>,
    tx: SendStream,
    rx: RecvStream,
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.rx), cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.tx), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.tx), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.tx), cx)
    }
}

impl Client {
    pub fn compile(n: &Node, legacy_hy2: bool) -> Result<Self, String> {
        if n.password.is_empty()
            || n.password.len() > 4096
            || n.tls == Some(false)
            || n.network.is_some()
            || n.ws.is_some()
            || n.grpc.is_some()
            || !n.cipher.is_empty()
            || !n.username.is_empty()
        {
            return Err("invalid QUIC node options".into());
        }
        let (mode, uuid) = match n.kind {
            Protocol::Hysteria2 if n.uuid.is_empty() && n.udp_relay_mode.is_none() => {
                if http::HeaderValue::from_str(&n.password).is_err() {
                    return Err("invalid Hysteria2 credentials".into());
                }
                (Mode::Hy2, [0; 16])
            }
            Protocol::Tuic => {
                let id = uuid::Uuid::parse_str(&n.uuid).map_err(|_| "invalid TUIC UUID")?;
                if id.is_nil() {
                    return Err("empty TUIC UUID".into());
                }
                let mode = match n.udp_relay_mode.as_deref().unwrap_or("native") {
                    "native" => Mode::TuicDatagrams,
                    "quic" => Mode::TuicStreams,
                    _ => return Err("invalid TUIC UDP relay mode".into()),
                };
                (mode, *id.as_bytes())
            }
            _ => return Err("invalid QUIC configuration".into()),
        };
        let sni = if n.server_name.is_empty() {
            &n.server
        } else {
            &n.server_name
        };
        let (tls, _) = secure::tls_client(sni, &n.ca_der)?;
        let mut tls = tls.config().as_ref().clone();
        if let Some(pin) = &n.fingerprint {
            tls = secure::pin::connector(pin)?.config().as_ref().clone();
        }
        if legacy_hy2 {
            if mode != Mode::Hy2 || !n.ca_der.is_empty() || n.fingerprint.is_some() {
                return Err("invalid local TLS setting".into());
            }
            secure::pin::local_exception(&mut tls);
        }
        if n.alpn.len() > 8
            || n.alpn
                .iter()
                .any(|v| v.is_empty() || v.len() > 255 || !v.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err("invalid QUIC ALPN".into());
        }
        tls.alpn_protocols = if mode == Mode::Hy2 || n.alpn.is_empty() {
            if !n.alpn.is_empty() && !n.alpn.iter().any(|s| s == "h3") {
                return Err("Hysteria2 requires h3".into());
            }
            vec![b"h3".to_vec()]
        } else {
            n.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let crypto =
            QuicClientConfig::try_from(tls).map_err(|_| "invalid QUIC TLS configuration")?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        // Match the desktop receive budgets without increasing the mobile
        // connection limit (the tunnel shares memory with the packet stack).
        let (stream_window, connection_window) = match (std::env::consts::OS, mode) {
            ("macos", Mode::Hy2) => (8 << 20, 20 << 20),
            ("macos", _) => (15 << 20, 64 << 20),
            ("ios", _) => (2 << 20, 4 << 20),
            _ => (512 << 10, 4 << 20),
        };
        transport
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(64u32.into())
            .stream_receive_window(VarInt::from_u32(stream_window))
            .receive_window(VarInt::from_u32(connection_window))
            .send_window(4 * 1024 * 1024)
            .datagram_receive_buffer_size(Some(512 * 1024))
            .datagram_send_buffer_size(512 * 1024)
            .keep_alive_interval(Some(Duration::from_secs(10)));
        match n.congestion.as_deref().unwrap_or("cubic") {
            "cubic" => {}
            "bbr" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
            "new_reno" | "new-reno" | "reno" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            _ => return Err("unsupported QUIC congestion controller".into()),
        }
        config.transport_config(Arc::new(transport));
        Ok(Self {
            mode,
            uuid,
            password: n.password.clone(),
            sni: sni.clone(),
            config,
            current: Mutex::new((0, Weak::new())),
            epoch: Default::default(),
            socket: hy_socket::Options::parse(n)?,
        })
    }

    async fn connect(&self, prep: &SocketPrep, addr: SocketAddr) -> io::Result<Arc<Session>> {
        let local = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let local = local.parse().map_err(|_| invalid())?;
        let ep = match &self.socket {
            Some(opts) => opts.endpoint(prep, local, addr)?,
            None => {
                // As quinn's Endpoint::client, plus the instance's socket
                // preparation.
                let socket = socket2::Socket::new(
                    socket2::Domain::for_address(local),
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                if local.is_ipv6() {
                    let _ = socket.set_only_v6(false);
                }
                socket.bind(&local.into())?;
                let socket = std::net::UdpSocket::from(socket);
                prep.prepare(&socket, addr)?;
                socket.set_nonblocking(true)?;
                Endpoint::new(
                    quinn::EndpointConfig::default(),
                    None,
                    socket,
                    Arc::new(quinn::TokioRuntime),
                )?
            }
        };
        let conn = ep
            .connect_with(self.config.clone(), addr, &self.sni)
            .map_err(closed)?
            .await
            .map_err(closed)?;
        let mut tasks = JoinSet::new();
        let udp = if self.mode == Mode::Hy2 {
            let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(closed)?;
            let request = http::Request::post("https://hysteria/auth")
                .header("hysteria-auth", &self.password)
                .header("hysteria-cc-rx", "0")
                .body(())
                .map_err(|_| invalid())?;
            let mut stream = sender.send_request(request).await.map_err(closed)?;
            stream.finish().await.map_err(closed)?;
            let response = stream.recv_response().await.map_err(closed)?;
            if response.status().as_u16() != 233 {
                return Err(ErrorKind::PermissionDenied.into());
            }
            // The H3 control streams live for the whole QUIC session.
            tasks.spawn(async move {
                let _sender = sender;
                let _ = driver.wait_idle().await;
            });
            response
                .headers()
                .get("hysteria-udp")
                .is_some_and(|v| v == "true")
        } else {
            let mut auth = vec![5, 0];
            auth.extend(self.uuid);
            let mut token = [0u8; 32];
            conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
                .map_err(|_| invalid())?;
            auth.extend(token);
            let mut tx = conn.open_uni().await.map_err(closed)?;
            tx.write_all(&auth).await.map_err(closed)?;
            tx.finish().map_err(closed)?;
            true
        };
        let routes = Arc::new(packets::Routes::default());
        if udp {
            packets::start(self.mode, &conn, &routes, &mut tasks);
        }
        Ok(Arc::new(Session {
            conn,
            mode: self.mode,
            udp,
            routes,
            _tasks: tasks,
        }))
    }

    pub fn reset_path(&self) {
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
    async fn session(
        &self,
        prep: &SocketPrep,
        servers: &[SocketAddr],
        share: bool,
    ) -> io::Result<Arc<Session>> {
        let mut guard = if share {
            Some(self.current.lock().await)
        } else {
            None
        };
        let epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        if let Some(session) = guard
            .as_ref()
            .filter(|v| v.0 == epoch)
            .and_then(|w| w.1.upgrade())
        {
            if session.conn.close_reason().is_none()
                && servers.contains(&session.conn.remote_address())
            {
                return Ok(session);
            }
        }
        let mut error = invalid();
        for &addr in servers.iter().take(3) {
            match tokio::time::timeout(Duration::from_secs(4), self.connect(prep, addr)).await {
                Ok(Ok(session)) => {
                    if let Some(slot) = guard.as_mut() {
                        **slot = (epoch, Arc::downgrade(&session));
                    }
                    return Ok(session);
                }
                Ok(Err(e)) if e.kind() == ErrorKind::PermissionDenied => return Err(e),
                Ok(Err(e)) => error = e,
                Err(_) => error = ErrorKind::TimedOut.into(),
            }
        }
        Err(error)
    }

    pub async fn stream(
        &self,
        prep: &SocketPrep,
        servers: &[SocketAddr],
        host: &str,
        port: u16,
        share: bool,
    ) -> io::Result<wire::Link> {
        let session = self.session(prep, servers, share).await?;
        let (mut tx, mut rx) = session.conn.open_bi().await.map_err(closed)?;
        let target = address(self.mode, host, port)?;
        let mut header = Vec::new();
        if self.mode == Mode::Hy2 {
            header.extend([0x44, 1]); // QUIC varint 0x401
            header.extend(target);
            header.push(0);
            tx.write_all(&header).await.map_err(closed)?;
            let status = rx.read_u8().await?;
            for bound in [2048, 4096] {
                let first = rx.read_u8().await?;
                let mut len = u64::from(first & 63);
                for _ in 1..1usize << (first >> 6) {
                    len = (len << 8) | u64::from(rx.read_u8().await?);
                }
                if len > bound {
                    return Err(invalid());
                }
                rx.read_exact(&mut vec![0; len as usize])
                    .await
                    .map_err(closed)?;
            }
            if status != 0 {
                return Err(ErrorKind::ConnectionRefused.into());
            }
        } else {
            header.extend([5, 1]);
            header.extend(target);
            tx.write_all(&header).await.map_err(closed)?;
        }
        Ok(wire::Link::Secure(
            Box::new(Stream {
                _session: session,
                tx,
                rx,
            }),
            false,
        ))
    }
    pub async fn packets(
        &self,
        prep: &SocketPrep,
        servers: &[SocketAddr],
        host: &str,
        port: u16,
    ) -> io::Result<Association> {
        let session = self.session(prep, servers, true).await?;
        Association::open(session, address(self.mode, host, port)?)
    }
}

fn address(mode: Mode, host: &str, port: u16) -> io::Result<Vec<u8>> {
    wire::validate(host, port)?;
    if mode == Mode::Hy2 {
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut v = Vec::new();
        if target.len() < 64 {
            v.push(target.len() as u8)
        } else {
            v.extend((0x4000 | target.len() as u16).to_be_bytes());
        }
        v.extend(target.as_bytes());
        Ok(v)
    } else {
        let mut v = wire::encode(host, port);
        v[0] = match v[0] {
            1 => 1,
            4 => 2,
            _ => 0,
        };
        Ok(v)
    }
}
