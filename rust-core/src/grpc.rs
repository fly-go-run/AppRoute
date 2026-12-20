// V2Ray single-stream gRPC transport. Each HTTP/2 request carries a stream
// of uncompressed protobuf Hunk { bytes data = 1 } messages.
use crate::{secure::Stream, transport};
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use serde::Deserialize;
use std::{
    future::poll_fn,
    io::{self, ErrorKind},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIMIT: usize = 1 << 20;
fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    #[serde(rename = "grpc-service-name", alias = "serviceName")]
    service: String,
}

pub struct Grpc(http::Uri);

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Grpc {
    pub fn compile(options: &Options, host: &str, port: u16, tls: bool) -> Result<Self, String> {
        let service = &options.service;
        if service.is_empty()
            || service.len() > 256
            || !service
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || matches!(service.as_str(), "." | "..")
        {
            return Err("invalid gRPC service name".into());
        }
        let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let scheme = if tls { "https" } else { "http" };
        let uri = format!("{scheme}://{host}:{port}/{service}/Tun")
            .parse()
            .map_err(|_| "invalid gRPC authority")?;
        Ok(Self(uri))
    }

    pub async fn open(&self, io: Stream, first: Vec<u8>) -> io::Result<Stream> {
        let (client, conn) = h2::client::Builder::new()
            .max_header_list_size(16384)
            .initial_window_size(128 * 1024)
            .initial_connection_window_size(128 * 1024)
            .max_send_buffer_size(64 * 1024)
            .enable_push(false)
            .handshake(io)
            .await
            .map_err(|_| invalid())?;
        let driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let mut client = client.ready().await.map_err(|_| invalid())?;
        let request = http::Request::post(self.0.clone())
            .version(http::Version::HTTP_2)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("user-agent", "AppRoute/1")
            .body(())
            .map_err(|_| invalid())?;
        let (response, mut writer) = client.send_request(request, false).map_err(|_| invalid())?;
        send(&mut writer, &first).await?;
        // Some servers do not flush response headers until the target sends
        // data. Let the upload proceed while waiting for response metadata.
        Ok(transport::adapt(move |local| async move {
            let _driver = driver;
            let (mut input, output) = tokio::io::split(local);
            let upload = async {
                let mut buf = vec![0; 16384];
                loop {
                    let n = input.read(&mut buf).await?;
                    if n == 0 {
                        writer
                            .send_data(Bytes::new(), true)
                            .map_err(|_| invalid())?;
                        return Ok::<_, io::Error>(());
                    }
                    send(&mut writer, &buf[..n]).await?;
                }
            };
            let download = async {
                let response = response.await.map_err(|_| invalid())?;
                let headers = response.headers();
                let content = headers
                    .get("content-type")
                    .and_then(|s| s.to_str().ok())
                    .unwrap_or_default()
                    .split(';')
                    .next()
                    .unwrap_or_default();
                if response.status() != http::StatusCode::OK
                    || !matches!(content, "application/grpc" | "application/grpc+proto")
                    || headers.get("grpc-status").is_some_and(|s| s != "0")
                    || headers
                        .get("grpc-encoding")
                        .is_some_and(|s| s != "identity")
                {
                    return Err(invalid());
                }
                let reader = response.into_body();
                receive(reader, output).await
            };
            tokio::pin!(download);
            tokio::select! {
                result=upload=>{result?;download.await}
                result=&mut download=>result
            }
        }))
    }
}

fn encode(payload: &[u8]) -> io::Result<Bytes> {
    if payload.len() > LIMIT - 4 {
        return Err(invalid());
    }
    let mut buf = Vec::with_capacity(payload.len() + 10);
    buf.extend([0, 0, 0, 0, 0, 10]);
    let mut len = payload.len();
    while len >= 128 {
        buf.push(128 | (len & 127) as u8);
        len >>= 7;
    }
    buf.push(len as u8);
    let size = (buf.len() - 5 + payload.len()) as u32;
    buf[1..5].copy_from_slice(&size.to_be_bytes());
    buf.extend(payload);
    Ok(buf.into())
}

async fn send(writer: &mut SendStream<Bytes>, payload: &[u8]) -> io::Result<()> {
    let mut bytes = encode(payload)?;
    while !bytes.is_empty() {
        writer.reserve_capacity(bytes.len());
        while writer.capacity() == 0 {
            poll_fn(|cx| writer.poll_capacity(cx))
                .await
                .ok_or_else(invalid)?
                .map_err(|_| invalid())?;
        }
        let n = writer.capacity().min(bytes.len());
        writer
            .send_data(bytes.split_to(n), false)
            .map_err(|_| invalid())?;
    }
    Ok(())
}

// gRPC records may be fragmented or coalesced across HTTP/2 DATA frames.
fn take(buf: &mut BytesMut) -> io::Result<Option<Bytes>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let size = u32::from_be_bytes(buf[1..5].try_into().map_err(|_| invalid())?) as usize;
    if buf[0] != 0 || size > LIMIT {
        return Err(invalid());
    }
    if buf.len() < size + 5 {
        return Ok(None);
    }
    let mut msg = buf.split_to(5 + size).freeze();
    msg.advance(5);
    if msg.is_empty() {
        return Ok(Some(msg));
    }
    if msg.get_u8() != 10 {
        return Err(invalid());
    }
    let mut len = 0usize;
    for shift in [0, 7, 14] {
        if msg.is_empty() {
            return Err(invalid());
        }
        let b = msg.get_u8();
        len |= usize::from(b & 127) << shift;
        if b < 128 {
            if len != msg.len() {
                return Err(invalid());
            }
            return Ok(Some(msg));
        }
    }
    Err(invalid())
}

async fn receive(
    mut reader: RecvStream,
    mut writer: impl tokio::io::AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut buf = BytesMut::new();
    while let Some(frame) = reader.data().await {
        let bytes = frame.map_err(|_| invalid())?;
        buf.extend_from_slice(&bytes);
        while let Some(chunk) = take(&mut buf)? {
            writer.write_all(&chunk).await?;
        }
        reader
            .flow_control()
            .release_capacity(bytes.len())
            .map_err(|_| invalid())?;
    }
    if !buf.is_empty()
        || reader
            .trailers()
            .await
            .map_err(|_| invalid())?
            .is_some_and(|t| t.get("grpc-status").is_some_and(|v| v != "0"))
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handles_split_and_multiple_messages() {
        for len in [0, 1, 127, 128, 16383, 16384, 65535] {
            let data = vec![42; len];
            let bytes = encode(&data).unwrap();
            let mut buf = BytesMut::from(&bytes[..bytes.len() - 1]);
            assert!(take(&mut buf).unwrap().is_none());
            buf.extend_from_slice(&bytes[bytes.len() - 1..]);
            buf.extend_from_slice(&bytes);
            for _ in 0..2 {
                assert_eq!(take(&mut buf).unwrap().unwrap(), data);
            }
            assert!(buf.is_empty());
        }
    }
    #[test]
    fn rejects_compression_oversize_and_malformed_varints() {
        for input in [
            &[1, 0, 0, 0, 0][..],
            &[0, 0, 16, 0, 1],
            &[0, 0, 0, 0, 2, 10, 1],
            &[0, 0, 0, 0, 4, 10, 255, 255, 255],
            &[0, 0, 0, 0, 2, 18, 0],
        ] {
            assert!(take(&mut BytesMut::from(input)).is_err());
        }
    }
}
