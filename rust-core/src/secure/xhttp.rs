// HTTP/2 SplitHTTP with path-based session/sequence IDs and request bodies.
// No cross-flow connection pooling, alternate upload hosts or header payloads.
use super::{invalid, Stream};
use crate::transport;
use bytes::Bytes;
use h2::{client::SendRequest, SendStream};
use http::{Method, Request, Uri};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use std::{future::poll_fn, io};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct Options {
    path: String,
    host: String,
    mode: String,
    no_grpc_header: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    One,
    Stream,
    Packet,
}
#[derive(Clone)]
pub(super) struct Client {
    base: String,
    query: String,
    mode: Mode,
    grpc_header: bool,
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0; N];
    SystemRandom::new().fill(&mut b).map_err(|_| invalid())?;
    Ok(b)
}

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Client {
    pub(super) fn compile(
        options: Option<&Options>,
        sni: &str,
        tls: bool,
        reality: bool,
    ) -> Result<Self, String> {
        let defaults = Options::default();
        let o = options.unwrap_or(&defaults);
        let mode = match o.mode.as_str() {
            "" | "auto" if reality => Mode::One,
            "" | "auto" | "packet-up" => Mode::Packet,
            "stream-one" => Mode::One,
            "stream-up" => Mode::Stream,
            _ => return Err("unsupported XHTTP mode".into()),
        };
        let host = if o.host.is_empty() { sni } else { &o.host };
        let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let host = authority
            .parse::<http::uri::Authority>()
            .map_err(|_| "invalid XHTTP host")?;
        let port = if host.as_str() == host.host() {
            if tls {
                443
            } else {
                80
            }
        } else {
            host.port_u16().ok_or("invalid XHTTP port")?
        };
        if authority.contains('@')
            || crate::wire::validate(host.host().trim_matches(['[', ']']), port).is_err()
            || o.path.len() > 4096
            || o.path.contains(['#', '\\'])
            || !o.path.bytes().all(|v| v.is_ascii_graphic())
        {
            return Err("invalid XHTTP host or path".into());
        }
        let (path, query) = o
            .path
            .split_once('?')
            .map_or((o.path.as_str(), String::new()), |(path, q)| {
                (path, format!("?{q}"))
            });
        let scheme = if tls { "https" } else { "http" };
        let mut base = format!("{scheme}://{authority}/{}", path.trim_start_matches('/'));
        if !base.ends_with('/') {
            base.push('/');
        }
        format!("{base}{query}")
            .parse::<Uri>()
            .map_err(|_| "invalid XHTTP URI")?;
        Ok(Self {
            base,
            query,
            mode,
            grpc_header: !o.no_grpc_header,
        })
    }

    fn request(
        &self,
        method: Method,
        suffix: &str,
        length: Option<usize>,
    ) -> io::Result<Request<()>> {
        let uri = format!("{}{}{}", self.base, suffix, self.query);
        let pad = 100 + usize::from(u16::from_be_bytes(random()?)) % 901;
        let sep = if self.query.is_empty() { '?' } else { '&' };
        let referer = format!(
            "{}{}{sep}x_padding={}",
            self.base,
            self.query,
            "X".repeat(pad)
        );
        let mut request = Request::builder()
            .version(http::Version::HTTP_2)
            .uri(uri)
            .method(method.clone())
            .header("referer", referer);
        if let Some(n) = length {
            request = request.header("content-length", n);
        } else if method == Method::POST && self.grpc_header {
            request = request.header("content-type", "application/grpc");
        }
        request.body(()).map_err(|_| invalid())
    }

    pub(super) async fn open(&self, io: Stream, first: Vec<u8>) -> io::Result<Stream> {
        let (client, connection) = h2::client::Builder::new()
            .max_header_list_size(16384)
            .max_send_buffer_size(65536)
            .enable_push(false)
            .handshake(io)
            .await
            .map_err(|_| invalid())?;
        let driver = Driver(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let mut client = client.ready().await.map_err(|_| invalid())?;
        let session = if self.mode == Mode::One {
            String::new()
        } else {
            uuid::Builder::from_random_bytes(random()?)
                .into_uuid()
                .to_string()
        };
        let one = self.mode == Mode::One;
        let request = self.request(if one { Method::POST } else { Method::GET }, &session, None)?;
        let (down, stream) = client.send_request(request, !one).map_err(|_| invalid())?;
        let cfg = self.clone();
        Ok(transport::adapt(move |app| async move {
            let _driver = driver;
            let (mut input, mut output) = tokio::io::split(app);
            let upload = async move {
                let mut data = first;
                if cfg.mode == Mode::Packet {
                    let mut seq = 0u64;
                    loop {
                        tokio::time::timeout(
                            RESPONSE_TIMEOUT,
                            cfg.packet(&mut client, &session, seq, &data),
                        )
                        .await??;
                        seq = seq.checked_add(1).ok_or_else(invalid)?;
                        data.resize(16384, 0);
                        let n = input.read(&mut data).await?;
                        if n == 0 {
                            return Ok(());
                        }
                        data.truncate(n);
                    }
                }
                let (mut up, ack) = if one {
                    (stream, None)
                } else {
                    let mut client = client.ready().await.map_err(|_| invalid())?;
                    let req = cfg.request(Method::POST, &session, None)?;
                    let (ack, up) = client.send_request(req, false).map_err(|_| invalid())?;
                    (up, Some(ack))
                };
                let write = async {
                    loop {
                        send(&mut up, &data).await?;
                        data.resize(16384, 0);
                        let n = input.read(&mut data).await?;
                        if n == 0 {
                            return up.send_data(Bytes::new(), true).map_err(|_| invalid());
                        }
                        data.truncate(n);
                    }
                };
                if let Some(ack) = ack {
                    let check = async {
                        let response = ack.await.map_err(|_| invalid())?;
                        if !response.status().is_success() {
                            return Err(invalid());
                        }
                        drain(response.into_body(), &mut tokio::io::sink()).await
                    };
                    tokio::try_join!(write, check)?;
                    Ok(())
                } else {
                    write.await
                }
            };
            let download = async {
                let response = tokio::time::timeout(RESPONSE_TIMEOUT, down)
                    .await?
                    .map_err(|_| invalid())?;
                if response.status() != http::StatusCode::OK {
                    return Err(invalid());
                }
                drain(response.into_body(), &mut output).await
            };
            transport::drain_response(upload, download).await
        }))
    }

    async fn packet(
        &self,
        client: &mut SendRequest<Bytes>,
        session: &str,
        seq: u64,
        data: &[u8],
    ) -> io::Result<()> {
        poll_fn(|cx| client.poll_ready(cx))
            .await
            .map_err(|_| invalid())?;
        let req = self.request(Method::POST, &format!("{session}/{seq}"), Some(data.len()))?;
        let (ack, mut stream) = client.send_request(req, false).map_err(|_| invalid())?;
        send(&mut stream, data).await?;
        stream
            .send_data(Bytes::new(), true)
            .map_err(|_| invalid())?;
        let response = ack.await.map_err(|_| invalid())?;
        if !response.status().is_success() {
            return Err(invalid());
        }
        drain(response.into_body(), &mut tokio::io::sink()).await
    }
}

async fn send(stream: &mut SendStream<Bytes>, data: &[u8]) -> io::Result<()> {
    let mut bytes = Bytes::copy_from_slice(data);
    while !bytes.is_empty() {
        stream.reserve_capacity(bytes.len());
        while stream.capacity() == 0 {
            poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .ok_or_else(invalid)?
                .map_err(|_| invalid())?;
        }
        let n = bytes.len().min(stream.capacity());
        stream
            .send_data(bytes.split_to(n), false)
            .map_err(|_| invalid())?;
    }
    Ok(())
}
async fn drain(
    mut stream: h2::RecvStream,
    out: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> io::Result<()> {
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(|_| invalid())?;
        out.write_all(&chunk).await?;
        stream
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| invalid())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn split_and_single_h2_streams_exchange_raw_bodies() {
        for mode in ["packet-up", "stream-one", "stream-up"] {
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                let o = Options {
                    mode: mode.to_owned(),
                    path: "/endpoint?foo=bar".to_owned(),
                    ..Default::default()
                };
                let c = Client::compile(Some(&o), "node.test", true, false).unwrap();
                let (client, server) = tokio::io::duplex(32768);
                let serve = tokio::spawn(async move {
                    let mut h2 = h2::server::handshake(server).await.unwrap();
                    let (first, mut service) = h2.accept().await.unwrap().unwrap();
                    let path = first.uri().path().to_owned();
                    assert_eq!(first.uri().query(), Some("foo=bar"));
                    assert!(first.headers()["referer"]
                        .to_str()
                        .unwrap()
                        .contains("&x_padding="));
                    let mut down = service
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    let upload = if mode == "stream-one" {
                        assert_eq!(first.method(), Method::POST);
                        assert_eq!(path, "/endpoint/");
                        first
                    } else {
                        assert_eq!(first.method(), Method::GET);
                        assert!(
                            uuid::Uuid::parse_str(path.strip_prefix("/endpoint/").unwrap()).is_ok()
                        );
                        let (post, mut responder) = h2.accept().await.unwrap().unwrap();
                        assert_eq!(post.method(), Method::POST);
                        if mode == "packet-up" {
                            assert_eq!(post.uri().path(), format!("{path}/0"));
                        } else {
                            assert_eq!(post.uri().path(), path);
                        }
                        responder
                            .send_response(http::Response::new(()), true)
                            .unwrap();
                        post
                    };
                    let mut upload = upload.into_body();
                    tokio::select! {
                        data=upload.data()=>assert_eq!(data.unwrap().unwrap(),b"request"[..]),
                        _=h2.accept()=>panic!("unexpected stream")
                    }
                    down.send_data(Bytes::from_static(b"answer"), true).unwrap();
                    while h2.accept().await.is_some() {}
                });
                let mut stream = c.open(Box::new(client), b"request".to_vec()).await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"answer");
                drop(stream);
                serve.await.unwrap();
            })
            .await
            .unwrap();
        }
    }
}
