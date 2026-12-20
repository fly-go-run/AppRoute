// Client framing for Trojan and VLESS. TLS is verified, including when
// the caller supplies an explicit private root certificate.
use crate::{
    policy::{Node, Protocol},
    wire,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha224};
use std::{
    io::{self, ErrorKind},
    sync::{Arc, OnceLock},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};
use tokio_rustls::{
    rustls::{
        pki_types::{CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};

pub(crate) mod pin;
pub(crate) mod xhttp;

pub trait Channel: AsyncRead + AsyncWrite + Send + Sync + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> Channel for T {}
pub type Stream = Box<dyn Channel>;

pub(crate) struct ProxyTls(TlsConnector, ServerName<'static>);

impl ProxyTls {
    pub(crate) fn compile(n: &Node) -> Result<Self, String> {
        let sni = if n.server_name.is_empty() {
            &n.server
        } else {
            &n.server_name
        };
        let (mut tls, name) = tls_client(sni, &n.ca_der)?;
        if let Some(fingerprint) = &n.fingerprint {
            tls = pin::connector(fingerprint)?;
        }
        if !n.alpn.is_empty()
            && (!matches!(n.kind, Protocol::Http) || !n.alpn.iter().any(|p| p == "http/1.1"))
        {
            return Err("invalid proxy ALPN".into());
        }
        if !n.alpn.is_empty() {
            let mut config = tls.config().as_ref().clone();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            tls = Arc::new(config).into();
        }
        Ok(Self(tls, name))
    }
    pub(crate) async fn connect(&self, stream: Stream) -> io::Result<Stream> {
        Ok(Box::new(self.0.connect(self.1.clone(), stream).await?))
    }
}

pub struct Settings {
    tls: Option<(TlsConnector, ServerName<'static>)>,
    identity: Vec<u8>,
    vless: bool,
    vision: Option<[u8; 16]>,
    xudp: bool,
    reality: Option<crate::reality::Client>,
    anytls: Option<crate::anytls::Client>,
    vmess: Option<crate::vmess::Client>,
    ws: Option<crate::websocket::WebSocket>,
    grpc: Option<crate::grpc::Grpc>,
    xhttp: Option<xhttp::Client>,
}
fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

fn client(roots: RootCertStore) -> TlsConnector {
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config).into()
}
pub fn tls_client(sni: &str, ca: &str) -> Result<(TlsConnector, ServerName<'static>), String> {
    let name = ServerName::try_from(sni.to_owned()).map_err(|_| "invalid serverName")?;
    let connector = if ca.is_empty() {
        static DEFAULT: OnceLock<TlsConnector> = OnceLock::new();
        DEFAULT
            .get_or_init(|| {
                if crate::platform::sys::SYSTEM_TRUST {
                    pin::system_connector()
                } else {
                    client(RootCertStore::from_iter(
                        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                    ))
                }
            })
            .clone()
    } else {
        if ca.len() > 65536 {
            return Err("CA too large".into());
        }
        let cert = STANDARD.decode(ca).map_err(|_| "invalid caDer encoding")?;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(cert))
            .map_err(|_| "invalid root")?;
        client(roots)
    };
    Ok((connector, name))
}

impl Settings {
    pub fn compile(n: &Node, local_exception: bool) -> Result<Self, String> {
        let vless = matches!(n.kind, Protocol::Vless);
        let vmess = matches!(n.kind, Protocol::Vmess);
        let sni = if n.server_name.is_empty() {
            n.ws.as_ref()
                .and_then(|ws| ws.server_name())
                .unwrap_or(&n.server)
        } else {
            &n.server_name
        };
        let reality = match &n.reality {
            Some(opts)
                if vless
                    && n.tls != Some(false)
                    && n.ca_der.is_empty()
                    && !n.server_name.is_empty()
                    && n.network.as_deref() != Some("ws") =>
            {
                Some(crate::reality::Client::compile(opts, sni)?)
            }
            Some(_) => return Err("invalid REALITY combination".into()),
            None => None,
        };
        let grpc = match (n.network.as_deref(), n.grpc.as_ref()) {
            (Some("grpc"), Some(opts)) if n.ws.is_none() => Some(crate::grpc::Grpc::compile(
                opts,
                sni,
                n.port,
                n.tls.unwrap_or(true),
            )?),
            (Some("grpc"), _) | (_, Some(_)) => return Err("invalid gRPC options".into()),
            _ => None,
        };
        let tls = if n.tls.unwrap_or(true) {
            let (mut connector, name) = tls_client(sni, &n.ca_der)?;
            if local_exception {
                if !matches!(n.kind, Protocol::Anytls)
                    || n.fingerprint.is_some()
                    || !n.ca_der.is_empty()
                {
                    return Err("invalid local TLS setting".into());
                }
                let mut config = connector.config().as_ref().clone();
                pin::local_exception(&mut config);
                connector = Arc::new(config).into();
            }
            if let Some(pin) = &n.fingerprint {
                connector = pin::connector(pin)?;
            }
            let required = match n.network.as_deref() {
                Some("grpc" | "xhttp") => Some("h2"),
                Some("ws") => Some("http/1.1"),
                _ => None,
            };
            if n.alpn.len() > 8
                || n.alpn.iter().any(|v| {
                    v.is_empty() || v.len() > 255 || !v.bytes().all(|b| b.is_ascii_graphic())
                })
            {
                return Err("invalid ALPN list".into());
            }
            let trojan = matches!(n.kind, Protocol::Trojan);
            if required.is_some() || !n.alpn.is_empty() || trojan {
                let mut config = connector.config().as_ref().clone();
                config.alpn_protocols = if let Some(protocol) = required {
                    if !n.alpn.is_empty() && !n.alpn.iter().any(|p| p == protocol) {
                        return Err("ALPN conflicts with transport".into());
                    }
                    vec![protocol.as_bytes().to_vec()]
                } else if trojan && n.alpn.is_empty() {
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                } else {
                    n.alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
                };
                connector = Arc::new(config).into();
            }
            Some((connector, name))
        } else {
            if !(vless || vmess)
                || !n.server_name.is_empty()
                || !n.ca_der.is_empty()
                || !n.alpn.is_empty()
            {
                return Err("invalid TLS parameters".into());
            }
            None
        };
        if (!vmess && !n.cipher.is_empty()) || !n.username.is_empty() {
            return Err("unexpected node credentials".into());
        }
        let anytls = matches!(n.kind, Protocol::Anytls);
        let mut vision = None;
        let identity = if vmess {
            if !n.password.is_empty() {
                return Err("invalid VMess credentials".into());
            }
            Vec::new()
        } else if anytls {
            if n.password.is_empty()
                || !n.uuid.is_empty()
                || n.ws.is_some()
                || n.network.as_deref().is_some_and(|v| v != "tcp")
            {
                return Err("invalid AnyTLS configuration".into());
            }
            Vec::new()
        } else if vless {
            let id = uuid::Uuid::parse_str(&n.uuid).map_err(|_| "invalid VLESS UUID")?;
            if !n.password.is_empty() || id.is_nil() {
                return Err("invalid VLESS credentials".into());
            }
            let mut data = vec![0];
            data.extend(id.as_bytes());
            if n.flow.is_empty() {
                data.push(0);
            } else {
                vision = Some(*id.as_bytes());
                let flow = crate::vision::FLOW.as_bytes();
                data.extend([flow.len() as u8 + 2, 10, flow.len() as u8]);
                data.extend(flow);
            }
            data
        } else {
            if n.password.is_empty() || !n.uuid.is_empty() {
                return Err("invalid Trojan credentials".into());
            }
            format!("{:x}\r\n", Sha224::digest(n.password.as_bytes())).into_bytes()
        };
        let xhttp = if n.network.as_deref() == Some("xhttp") {
            Some(xhttp::Client::compile(
                n.xhttp.as_ref(),
                sni,
                tls.is_some(),
                reality.is_some(),
            )?)
        } else {
            None
        };
        let ws = match n.network.as_deref().unwrap_or("tcp") {
            "tcp" | "raw" | "grpc" | "xhttp" if n.ws.is_none() => None,
            "ws" => Some(crate::websocket::WebSocket::compile(
                n.ws.as_ref(),
                sni,
                tls.is_some(),
            )?),
            _ => return Err("unsupported transport options".into()),
        };
        Ok(Self {
            xhttp,
            grpc,
            vmess: if vmess {
                Some(crate::vmess::Client::new(
                    &n.uuid,
                    &n.cipher,
                    n.global_padding,
                )?)
            } else {
                None
            },
            anytls: anytls.then(|| crate::anytls::Client::new(&n.password)),
            ws,
            tls,
            identity,
            vision,
            xudp: vision.is_some() || n.encoding.as_deref() == Some("xudp"),
            reality,
            vless,
        })
    }

    fn request(&self, host: &str, port: u16, udp: bool) -> Vec<u8> {
        let mut buf = self.identity.clone();
        let mut addr = wire::encode(host, port);
        if self.vless {
            if udp && self.xudp {
                buf.push(3);
                return buf;
            }
            buf.push(if udp { 2 } else { 1 });
            buf.extend(port.to_be_bytes());
            addr[0] = match addr[0] {
                1 => 1,
                4 => 3,
                _ => 2,
            };
            buf.extend(&addr[..addr.len() - 2]);
        } else {
            buf.push(if udp { 3 } else { 1 });
            buf.extend(addr);
            buf.extend(b"\r\n");
        }
        buf
    }
    pub async fn connect(&self, s: Stream, host: &str, port: u16, udp: bool) -> io::Result<Stream> {
        // Keep the largest handshake variant out of every dial, including
        // nested proxy chains and concurrent probes on extension threads.
        Box::pin(self.connect_inner(s, host, port, udp)).await
    }

    async fn connect_inner(
        &self,
        s: Stream,
        host: &str,
        port: u16,
        udp: bool,
    ) -> io::Result<Stream> {
        if let Some(id) = self.vision {
            let (connector, name) = self.tls.as_ref().ok_or_else(invalid)?;
            let records = crate::vision::Records::new(s);
            let tls = match &self.reality {
                Some(client) => {
                    Box::pin(client.connect(
                        records,
                        name.clone(),
                        &connector.config().alpn_protocols,
                    ))
                    .await?
                }
                None => connector.connect(name.clone(), records).await?,
            };
            return crate::vision::open(tls, self.request(host, port, udp), id).await;
        }
        let mut io: Stream = if let Some((connector, name)) = &self.tls {
            let tls = match &self.reality {
                Some(client) => {
                    Box::pin(client.connect(s, name.clone(), &connector.config().alpn_protocols))
                        .await?
                }
                None => connector.connect(name.clone(), s).await?,
            };
            if (self.grpc.is_some() || self.xhttp.is_some())
                && tls.get_ref().1.alpn_protocol() != Some(b"h2")
            {
                return Err(invalid());
            }
            Box::new(tls)
        } else {
            Box::new(s)
        };
        if let Some(client) = &self.anytls {
            return client.open(io, host, port, udp).await;
        }
        let (request, vmess) = match &self.vmess {
            Some(client) => {
                let (request, session) = client.request(host, port, udp, self.xudp)?;
                (request, Some(Box::new(session)))
            }
            None => (self.request(host, port, udp), None),
        };
        let stream = if let Some(grpc) = &self.grpc {
            Box::pin(grpc.open(io, request)).await?
        } else if let Some(xhttp) = &self.xhttp {
            Box::pin(xhttp.open(io, request)).await?
        } else if let Some(ws) = &self.ws {
            Box::pin(ws.open(io, request)).await?
        } else {
            io.write_all(&request).await?;
            io.flush().await?;
            io
        };
        Ok(if let Some(session) = vmess {
            session.wrap(stream)
        } else {
            stream
        })
    }
}

pub async fn reply(input: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut header = [0; 2];
    input.read_exact(&mut header).await?;
    if header[0] != 0 {
        return Err(invalid());
    }
    input
        .read_exact(&mut [0; 255][..header[1] as usize])
        .await?;
    Ok(())
}

pub(crate) struct PacketStream {
    read: Mutex<(ReadHalf<Stream>, bool)>,
    write: Mutex<(WriteHalf<Stream>, bool)>,
    xudp: bool,
    trojan: bool,
    address: Vec<u8>,
}
impl PacketStream {
    pub async fn open(node: &Node, socket: Stream, host: &str, port: u16) -> io::Result<Self> {
        let settings = node.secure.as_ref().ok_or_else(invalid)?;
        let stream = settings.connect(socket, host, port, true).await?;
        let (read, write) = tokio::io::split(stream);
        Ok(Self {
            read: Mutex::new((read, settings.vless && settings.vision.is_none())),
            write: Mutex::new((write, true)),
            xudp: settings.xudp,
            trojan: matches!(node.kind, Protocol::Trojan),
            address: if settings.xudp {
                crate::xudp::address(host, port)
            } else {
                wire::encode(host, port)
            },
        })
    }
    pub async fn send(&self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let len = u16::try_from(payload.len()).map_err(|_| invalid())?;
        out.clear();
        let mut guard = self.write.lock().await;
        let (writer, first) = &mut *guard;
        if self.xudp {
            crate::xudp::header(out, &self.address, *first, payload.len())?;
        }
        if self.trojan {
            out.extend(&self.address)
        }
        out.extend(len.to_be_bytes());
        if self.trojan {
            out.extend(b"\r\n")
        }
        out.extend_from_slice(payload);
        writer.write_all(out).await?;
        *first = false;
        writer.flush().await
    }
    pub async fn recv(&self, buf: &mut Vec<u8>, offset: usize) -> io::Result<usize> {
        let mut guard = self.read.lock().await;
        let (reader, first) = &mut *guard;
        if *first {
            reply(reader).await?;
            *first = false;
        }
        if self.trojan {
            let atyp = reader.read_u8().await?;
            let host = wire::address(reader, atyp).await?;
            let port = reader.read_u16().await?;
            wire::validate(&host, port)?;
        }
        if self.xudp {
            crate::xudp::receive(reader, &self.address).await?;
        }
        let n = reader.read_u16().await? as usize;
        if self.trojan && reader.read_u16().await? != 0x0d0a {
            return Err(invalid());
        }
        buf.resize(offset + n, 0);
        reader.read_exact(&mut buf[offset..]).await?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_uses_websocket_host_without_port_unless_explicitly_overridden() {
        crate::init_tls();
        let mut node: Node = serde_json::from_value(serde_json::json!({
            "name":"test","type":"trojan","server":"127.0.0.1","port":443,
            "password":"test","network":"ws","ws-opts":{"headers":{"Host":"edge.test:443"}}
        }))
        .unwrap();
        let name = |n: &Node| {
            Settings::compile(n, false)
                .unwrap()
                .tls
                .unwrap()
                .1
                .to_str()
                .into_owned()
        };
        assert_eq!(name(&node), "edge.test");
        node.server_name = "sni.test".into();
        assert_eq!(name(&node), "sni.test");
    }

    #[test]
    fn handshake_state_stays_small_for_nested_dials() {
        crate::init_tls();
        let node: Node = serde_json::from_value(serde_json::json!({
            "name":"test","type":"trojan","server":"example.test","port":443,"password":"test"
        }))
        .unwrap();
        let settings = Settings::compile(&node, false).unwrap();
        let stream = || Box::new(tokio::io::duplex(64).0) as Stream;
        let outer = std::mem::size_of_val(&settings.connect(stream(), "host.test", 80, false));
        let inner =
            std::mem::size_of_val(&settings.connect_inner(stream(), "host.test", 80, false));
        assert!(outer < 512 && inner < 8192, "outer {outer} inner {inner}");
    }

    #[tokio::test]
    async fn tls_proxy_honors_pin_and_rejects_mismatch() {
        crate::init_tls();
        let cert = rcgen::generate_simple_self_signed(vec!["host.test".into()]).unwrap();
        let key = tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
            cert.signing_key.serialize_der(),
        );
        let der = cert.cert.der().clone();
        let pin = format!("{:x}", sha2::Sha256::digest(der.as_ref()));
        let cfg = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![der], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        for kind in ["http", "socks5"] {
            for valid in [true, false] {
                let mut node: Node = serde_json::from_value(serde_json::json!({
                    "name":"test","type":kind,"server":"host.test","port":443,"tls":true
                }))
                .unwrap();
                node.fingerprint = Some(if valid { pin.clone() } else { "00".repeat(32) });
                let tls = ProxyTls::compile(&node).unwrap();
                let (client, server) = tokio::io::duplex(65536);
                let (connect, accept) =
                    tokio::join!(tls.connect(Box::new(client)), acceptor.accept(server));
                assert_eq!(connect.is_ok(), valid);
                assert_eq!(accept.is_ok(), valid);
            }
        }
    }
}
