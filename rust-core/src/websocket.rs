use crate::{secure::Stream, transport, wire};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::io::{self, ErrorKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        handshake::{client::generate_request, derive_accept_key},
        protocol::{Role, WebSocketConfig},
        Message,
    },
    WebSocketStream,
};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Options {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: Headers,
    #[serde(default, rename = "max-early-data")]
    early: u16,
    #[serde(default, rename = "early-data-header-name")]
    early_header: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Headers {
    #[serde(rename = "Host", alias = "host")]
    host: Option<String>,
}

impl Options {
    pub(crate) fn server_name(&self) -> Option<&str> {
        let host = self.headers.host.as_deref()?;
        if let Some(bracketed) = host.strip_prefix('[') {
            return bracketed.split_once(']').map(|(ip, _)| ip);
        }
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            return Some(host);
        }
        Some(host.split_once(':').map_or(host, |(name, _)| name))
    }
}

pub struct WebSocket {
    uri: String,
    early: usize,
    header: http::HeaderName,
}

impl WebSocket {
    pub fn compile(options: Option<&Options>, sni: &str, tls: bool) -> Result<Self, String> {
        let path = options.and_then(|o| o.path.as_deref()).unwrap_or("/");
        let host = options
            .and_then(|o| o.headers.host.as_deref())
            .unwrap_or(sni);
        if path.len() > 4096
            || !path.starts_with('/')
            || !path.bytes().all(|b| b.is_ascii_graphic())
            || path.contains(['#', '\\'])
        {
            return Err("unsupported WebSocket path".into());
        }
        let mut early = options.map_or(0, |o| o.early);
        let explicit_header = options.and_then(|o| o.early_header.as_deref());
        let header = explicit_header.unwrap_or("Sec-WebSocket-Protocol");
        let mut path_early = false;
        let mut path = path.to_owned();
        if let Some((base, query)) = path.split_once('?') {
            let mut keep = Vec::new();
            for item in query.split('&') {
                if let Some(n) = item.strip_prefix("ed=") {
                    if path_early {
                        return Err("duplicate ed".into());
                    }
                    path_early = true;
                    let amount = n.parse().map_err(|_| "invalid ed")?;
                    if (early != 0 && early != amount)
                        || !header.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
                    {
                        return Err("conflicting WebSocket early data parameters".into());
                    }
                    early = amount;
                } else {
                    keep.push(item);
                }
            }
            path = if keep.is_empty() {
                base.into()
            } else {
                format!("{base}?{}", keep.join("&"))
            };
        }
        if early > 0 && !path_early && explicit_header.is_none() {
            return Err("missing WebSocket early data header".into());
        }
        let header: http::HeaderName = header
            .parse()
            .map_err(|_| "invalid WebSocket early data header")?;
        if header != http::header::SEC_WEBSOCKET_PROTOCOL && !header.as_str().starts_with("x-") {
            return Err("unsupported WebSocket early data header".into());
        }
        let authority = if let Ok(addr) = host.parse::<std::net::SocketAddr>() {
            if addr.port() == 0 {
                return Err("invalid WebSocket port".into());
            }
            addr.to_string()
        } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
            format!("[{ip}]")
        } else {
            let (domain, port) = match host.rsplit_once(':') {
                Some((d, p)) => (d, p.parse().map_err(|_| "invalid WebSocket port")?),
                None => (host, if tls { 443 } else { 80 }),
            };
            wire::validate(domain, port).map_err(|_| "invalid WebSocket Host")?;
            host.to_owned()
        };
        let scheme = if tls { "wss" } else { "ws" };
        let uri = format!("{scheme}://{authority}{path}");
        uri.parse::<tokio_tungstenite::tungstenite::http::Uri>()
            .map_err(|_| "invalid WebSocket request")?;
        Ok(Self {
            uri,
            early: usize::from(early),
            header,
        })
    }

    // Xray puts raw URL-safe base64 in the subprotocol header, but its server
    // need not echo it. Tungstenite's standard handshake requires the echo.
    async fn upgrade(
        &self,
        mut io: Stream,
        data: &[u8],
        config: WebSocketConfig,
    ) -> io::Result<WebSocketStream<Stream>> {
        let bad = || io::Error::from(ErrorKind::InvalidData);
        let mut request = self.uri.as_str().into_client_request().map_err(|_| bad())?;
        let value = URL_SAFE_NO_PAD.encode(data);
        request
            .headers_mut()
            .insert(self.header.clone(), value.parse().map_err(|_| bad())?);
        let (request, key) = generate_request(request).map_err(|_| bad())?;
        io.write_all(&request).await?;
        io.flush().await?;
        let mut bytes = Vec::new();
        let mut buf = [0; 2048];
        let consumed = loop {
            let n = io.read(&mut buf).await?;
            if n == 0 || bytes.len() + n > 16384 {
                return Err(bad());
            }
            bytes.extend_from_slice(&buf[..n]);
            let mut slots = [httparse::EMPTY_HEADER; 64];
            let mut res = httparse::Response::new(&mut slots);
            let httparse::Status::Complete(end) = res.parse(&bytes).map_err(|_| bad())? else {
                continue;
            };
            if res.code != Some(101) || res.version != Some(1) {
                return Err(bad());
            }
            let (mut upgrade, mut connection, mut accept) = (false, false, false);
            for field in res.headers.iter() {
                let token = |s: &str| {
                    std::str::from_utf8(field.value)
                        .is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(s)))
                };
                match field.name.to_ascii_lowercase().as_str() {
                    "connection" => connection |= token("upgrade"),
                    "upgrade" => upgrade |= token("websocket"),
                    "sec-websocket-accept" => {
                        if accept || field.value != derive_accept_key(key.as_bytes()).as_bytes() {
                            return Err(bad());
                        }
                        accept = true;
                    }
                    "sec-websocket-protocol"
                        if self.header != http::header::SEC_WEBSOCKET_PROTOCOL
                            || field.value != value.as_bytes() =>
                    {
                        return Err(bad())
                    }
                    "sec-websocket-extensions" => return Err(bad()),
                    _ => {}
                }
            }
            if !(upgrade && connection && accept) {
                return Err(bad());
            }
            break end;
        };
        Ok(WebSocketStream::from_partially_read(
            io,
            bytes.split_off(consumed),
            Role::Client,
            Some(config),
        )
        .await)
    }

    pub async fn open(&self, io: Stream, first: Vec<u8>) -> io::Result<Stream> {
        // The default 128 KiB read and write buffers are excessive per idle mobile flow.
        let config = WebSocketConfig::default()
            .read_buffer_size(8192)
            .write_buffer_size(0)
            .max_write_buffer_size(65536)
            .max_frame_size(Some(1 << 20))
            .max_message_size(Some(1 << 20));
        let n = self.early.min(first.len());
        let mut ws = if n == 0 {
            let (ws, response) = client_async_with_config(&self.uri, io, Some(config))
                .await
                .map_err(|_| ErrorKind::InvalidData)?;
            if response.headers().contains_key("sec-websocket-extensions") {
                return Err(ErrorKind::InvalidData.into());
            }
            ws
        } else {
            self.upgrade(io, &first[..n], config).await?
        };
        if n < first.len() {
            ws.send(Message::Binary(bytes::Bytes::from(first).slice(n..)))
                .await
                .map_err(|_| ErrorKind::BrokenPipe)?;
        }
        Ok(transport::adapt(move |local| async move {
            let (mut sink, mut source) = ws.split();
            let (mut input, mut output) = tokio::io::split(local);
            let upload = async {
                let mut buf = vec![0; 16384];
                loop {
                    let n = input.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    sink.send(Message::binary(buf[..n].to_vec()))
                        .await
                        .map_err(|_| ErrorKind::BrokenPipe)?;
                }
            };
            let download = async {
                while let Some(msg) = source.next().await {
                    match msg.map_err(|_| ErrorKind::InvalidData)? {
                        Message::Binary(bytes) => output.write_all(&bytes).await?,
                        Message::Ping(_) | Message::Pong(_) => continue, // tungstenite queues the reply
                        Message::Close(_) => break,
                        _ => return Err(ErrorKind::InvalidData.into()),
                    }
                }
                Ok(())
            };
            transport::drain_response(upload, download).await?;
            // A received Close queues the peer's acknowledgment in tungstenite.
            let _ = sink.flush().await;
            Ok(())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn early_data_is_sent_once_and_the_query_is_preserved() {
        let (wire, peer) = tokio::io::duplex(65536);
        let options = Options {
            path: Some("/ws?a=b&ed=3&z=1".into()),
            ..Default::default()
        };
        let ws = WebSocket::compile(Some(&options), "example.test", false).unwrap();
        let (client, server) = tokio::join!(
            ws.open(Box::new(wire), b"abcdef".to_vec()),
            tokio_tungstenite::accept_hdr_async(
                peer,
                |req: &tokio_tungstenite::tungstenite::handshake::server::Request, response| {
                    assert_eq!(req.uri(), "/ws?a=b&z=1");
                    assert_eq!(req.headers()["sec-websocket-protocol"], "YWJj");
                    Ok(response)
                }
            )
        );
        let _client = client.unwrap();
        assert_eq!(
            server.unwrap().next().await.unwrap().unwrap(),
            Message::binary(b"def".to_vec())
        );
    }
    #[tokio::test]
    async fn half_close_waits_for_late_binary_response_and_handles_ping() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (wire, peer) = tokio::io::duplex(65536);
            let ws = WebSocket::compile(None, "example.test", false).unwrap();
            let (local, peer) = tokio::join!(
                ws.open(Box::new(wire), vec![1]),
                tokio_tungstenite::accept_async(peer)
            );
            let mut local = local.unwrap();
            let mut peer = peer.unwrap();
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::binary(vec![1])
            );
            local.write_all(b"request").await.unwrap();
            local.shutdown().await.unwrap();
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::binary(b"request".to_vec())
            );
            peer.send(Message::Ping(vec![42].into())).await.unwrap();
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::Pong(vec![42].into())
            );
            peer.send(Message::binary(b"response".to_vec()))
                .await
                .unwrap();
            peer.close(None).await.unwrap();
            let mut response = Vec::new();
            local.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response");
        })
        .await
        .unwrap();
    }
}
